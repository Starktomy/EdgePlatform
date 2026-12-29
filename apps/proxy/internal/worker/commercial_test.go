package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func writeWorkerSettings(t *testing.T, dir string, document settingsDocument) {
	t.Helper()
	raw, err := json.Marshal(document)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, settingsFile), raw, 0600))
}

func policyDocument(id []byte, record policyRecord) settingsDocument {
	return settingsDocument{Version: settingsVersion, Policies: map[string]policyRecord{hex.EncodeToString(id): record}}
}

func requestFromLocal(t *testing.T, f *fixture, local netip.Addr, method, pass string) (int, string) {
	t.Helper()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	if local.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: local.AsSlice()}
	}
	conn, err := dialer.Dial("tcp4", f.http.String())
	must(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	must(t, conn.SetDeadline(time.Now().Add(12*time.Second)))
	path := "http://" + f.target + "/test"
	if method == "CONNECT" {
		path = f.target
	}
	auth := base64.StdEncoding.EncodeToString([]byte("test:" + pass))
	_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", method, path, f.target, auth)
	must(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	must(t, err)
	body, err := io.ReadAll(response.Body)
	must(t, err)
	return response.StatusCode, string(body)
}

func waitActive(t *testing.T, w *Worker, owner string, want uint32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if w.limitTable.Active(owner) == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("active connections = %d, want %d", w.limitTable.Active(owner), want)
}

func TestQuotaPersistsAcrossRestartAndNeverReplenishes(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	password := hash(t, "quota-pass")
	plan := f.plan(1, 1, password)
	grant := plan.Access.Grants[0]
	grant.ReservedUnits = 4096
	w := f.open()
	result, err := w.Execute(context.Background(), f.request(plan))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("execute result = %v", result)
	}
	f.requestHTTP("GET", f.target, "quota-pass", http.StatusOK).Close()
	grantID := [16]byte(grant.Id)
	w.mu.Lock()
	consumedRemaining := w.quotas[grantID].Remaining()
	w.mu.Unlock()
	if consumedRemaining >= 4096 || consumedRemaining == 0 {
		t.Fatalf("remaining after traffic = %d", consumedRemaining)
	}
	w.Close()

	restarted, err := Open(f.dir, f.target)
	must(t, err)
	t.Cleanup(restarted.Close)
	restarted.mu.Lock()
	restored := restarted.quotas[grantID].Remaining()
	restarted.mu.Unlock()
	if restored != consumedRemaining {
		t.Fatalf("restored remaining = %d, want %d", restored, consumedRemaining)
	}

	// A stale publisher may still carry the original larger allowance.
	stale := f.plan(2, 1, password)
	stale.Access.Grants = []*access.Grant{proto.Clone(grant).(*access.Grant)}
	stale.Access.Grants[0].ReservedUnits = 1 << 30
	result, err = restarted.Execute(context.Background(), f.request(stale))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("stale reload result = %v", result)
	}
	restarted.mu.Lock()
	afterStale := restarted.quotas[grantID].Remaining()
	restarted.mu.Unlock()
	if afterStale != restored {
		t.Fatalf("stale reload replenished quota: %d -> %d", restored, afterStale)
	}

	// A newer server value is authoritative when it is lower.
	lower := restored - 100
	tightened := f.plan(3, 1, password)
	tightened.Access.Grants = []*access.Grant{proto.Clone(grant).(*access.Grant)}
	tightened.Access.Grants[0].ReservedUnits = lower
	result, err = restarted.Execute(context.Background(), f.request(tightened))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("tightened reload result = %v", result)
	}
	restarted.mu.Lock()
	afterTighten := restarted.quotas[grantID].Remaining()
	restarted.mu.Unlock()
	if afterTighten != lower {
		t.Fatalf("tightened remaining = %d, want %d", afterTighten, lower)
	}
}

func TestForwardConnectionAndDeviceLimits(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	t.Run("connection limit", func(t *testing.T) {
		f := newFixture(t, origin.Listener.Addr().String())
		policyID := id()
		plan := f.plan(1, 1, hash(t, "limited"))
		plan.Access.Upsert[0].AccessPolicy = &access.AccessPolicy{MaxConnections: 1, MaxDevices: 1}
		plan.Access.Upsert[0].AccessPolicyId = policyID
		w := f.open()
		w.limitTable.SetLeaseAcquirer(nil) // Isolate process-local policy enforcement.
		result, err := w.Execute(context.Background(), f.request(plan))
		must(t, err)
		if result.State != control.ResultState_VERIFIED {
			t.Fatalf("execute result = %v", result)
		}
		tunnel := f.requestHTTP("CONNECT", f.target, "limited", http.StatusOK)
		status, _ := requestFromLocal(t, f, netip.Addr{}, "GET", "limited")
		if status != http.StatusTooManyRequests {
			t.Fatalf("over-limit status = %d", status)
		}
		_ = tunnel.Close()
		waitActive(t, w, hex.EncodeToString(f.principal), 0)
		status, body := requestFromLocal(t, f, netip.Addr{}, "GET", "limited")
		if status != http.StatusOK || body != "ok" {
			t.Fatalf("released connection = %d %q", status, body)
		}
	})

	t.Run("device limit", func(t *testing.T) {
		f := newFixture(t, origin.Listener.Addr().String())
		policyID := id()
		plan := f.plan(1, 1, hash(t, "device"))
		plan.Access.Upsert[0].AccessPolicy = &access.AccessPolicy{MaxConnections: 2, MaxDevices: 1}
		plan.Access.Upsert[0].AccessPolicyId = policyID
		w := f.open()
		w.limitTable.SetLeaseAcquirer(nil) // Isolate process-local policy enforcement.
		_, err := w.Execute(context.Background(), f.request(plan))
		must(t, err)
		tunnel := f.requestHTTP("CONNECT", f.target, "device", http.StatusOK)
		status, _ := requestFromLocal(t, f, netip.MustParseAddr("127.0.0.2"), "GET", "device")
		if status != http.StatusTooManyRequests {
			t.Fatalf("second device status = %d", status)
		}
		_ = tunnel.Close()
		waitActive(t, w, hex.EncodeToString(f.principal), 0)
		status, body := requestFromLocal(t, f, netip.MustParseAddr("127.0.0.2"), "GET", "device")
		if status != http.StatusOK || body != "ok" {
			t.Fatalf("released device = %d %q", status, body)
		}
	})

	t.Run("signed policy without local mirror", func(t *testing.T) {
		f := newFixture(t, origin.Listener.Addr().String())
		policyID := id()
		plan := f.plan(1, 1, hash(t, "signed-policy"))
		plan.Access.Upsert[0].AccessPolicyId = policyID
		plan.Access.Upsert[0].AccessPolicy = &access.AccessPolicy{MaxConnections: 1, MaxDevices: 1}
		w := f.open()
		w.limitTable.SetLeaseAcquirer(nil) // Isolate process-local policy enforcement.
		result, err := w.Execute(context.Background(), f.request(plan))
		must(t, err)
		if result.State != control.ResultState_VERIFIED {
			t.Fatalf("execute result = %v", result)
		}
		first := f.requestHTTP("CONNECT", f.target, "signed-policy", http.StatusOK)
		f.requestHTTP("CONNECT", f.target, "signed-policy", http.StatusTooManyRequests)
		_ = first.Close()
	})
}

func TestPolicyUpdateClosesExistingForwardTunnels(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	policyID := id()
	writeWorkerSettings(t, f.dir, policyDocument(policyID, policyRecord{}))
	w := f.open()
	w.limitTable.SetLeaseAcquirer(nil) // Isolate process-local policy enforcement.
	verifier := hash(t, "policy-update")
	plan := f.plan(1, 1, verifier)
	binding := plan.Access.Upsert[0]
	binding.AccessPolicyId = policyID
	if result, err := w.Execute(t.Context(), f.request(plan)); err == nil && result.State == control.ResultState_VERIFIED {
		t.Fatal("local policy accepted without a signed definition")
	}
	binding.AccessPolicy = &access.AccessPolicy{MaxConnections: 2}
	result, err := w.Execute(t.Context(), f.request(plan))
	if err != nil || result.State != control.ResultState_VERIFIED {
		t.Fatalf("initial apply: %v %v", result, err)
	}
	tunnel := f.requestHTTP("CONNECT", f.target, "policy-update", http.StatusOK)
	defer tunnel.Close()
	plan.Access.Revision++
	binding.AccessPolicyId = id()
	binding.AccessPolicy.Sources = []string{"192.0.2.0/24"}
	result, err = w.Execute(t.Context(), f.request(plan))
	if err != nil || result.State != control.ResultState_VERIFIED || len(result.Access.Changed) != 1 || result.Access.Changed[0].ClosedConnections != 1 {
		t.Fatalf("updated policy did not evict old tunnel: %v %v", result, err)
	}
	waitActive(t, w, hex.EncodeToString(f.principal), 0)
}

func TestForwardConnectionRateLimit(t *testing.T) {
	payload := bytes.Repeat([]byte{'r'}, 32<<10)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	policyID := id()
	plan := f.plan(1, 1, hash(t, "paced"))
	plan.Access.Upsert[0].AccessPolicy = &access.AccessPolicy{MaxConnections: 1, MaxDevices: 1, RateBps: 160000}
	plan.Access.Upsert[0].AccessPolicyId = policyID
	w := f.open()
	w.limitTable.SetLeaseAcquirer(nil) // Isolate process-local policy enforcement.
	_, err := w.Execute(context.Background(), f.request(plan))
	must(t, err)

	started := time.Now()
	status, body := requestFromLocal(t, f, netip.Addr{}, "GET", "paced")
	elapsed := time.Since(started)
	if status != http.StatusOK || len(body) != len(payload) {
		t.Fatalf("response = %d bytes=%d", status, len(body))
	}
	if elapsed < 350*time.Millisecond {
		t.Fatalf("32 KiB at 160 kbit/s completed in %v", elapsed)
	}
}

func TestConfiguredEgressSelection(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.RemoteAddr)
	}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	egressID := id()
	writeWorkerSettings(t, f.dir, settingsDocument{
		Version: settingsVersion,
		Egress:  map[string]egressRecord{hex.EncodeToString(egressID): {IPv4: "127.0.0.2", IPv6: "::1"}},
	})
	plan := f.plan(1, 1, hash(t, "egress"))
	plan.EgressPolicyRef = append([]byte(nil), egressID...)
	w := f.open()
	result, err := w.Execute(context.Background(), f.request(plan))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("execute result = %v", result)
	}
	status, body := requestFromLocal(t, f, netip.Addr{}, "GET", "egress")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(body))
	must(t, err)
	if host != "127.0.0.2" {
		t.Fatalf("origin source = %q, want 127.0.0.2", body)
	}

	unconfigured := f.plan(2, 1, hash(t, "egress"))
	unconfigured.EgressPolicyRef = append([]byte(nil), id()...)
	result, err = w.Execute(context.Background(), f.request(unconfigured))
	must(t, err)
	if result.ErrorCode != "invalid_artifact" {
		t.Fatalf("unconfigured egress result = %v", result)
	}
}

func TestSettingsAcceptIPv4AndIPv6EgressSources(t *testing.T) {
	dir := t.TempDir()
	id := id()
	writeWorkerSettings(t, dir, settingsDocument{
		Version: settingsVersion,
		Egress:  map[string]egressRecord{hex.EncodeToString(id): {IPv4: "192.0.2.10", IPv6: "2001:db8::10"}},
	})
	loaded, err := loadSettings(dir)
	must(t, err)
	ipv4, err := loaded.egressFor(id, netip.MustParseAddr("127.0.0.1"))
	must(t, err)
	ipv6, err := loaded.egressFor(id, netip.MustParseAddr("::1"))
	must(t, err)
	if ipv4 != netip.MustParseAddr("192.0.2.10") || ipv6 != netip.MustParseAddr("2001:db8::10") {
		t.Fatalf("selected sources = %v / %v", ipv4, ipv6)
	}
}

func TestConflictingGrantsFailClosed(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18095")
	w := f.open()
	original := f.plan(1, 1, hash(t, "conflict"))
	original.Access.Grants = append(original.Access.Grants, proto.Clone(original.Access.Grants[0]).(*access.Grant))
	result, err := w.Execute(context.Background(), f.request(original))
	must(t, err)
	if result.ErrorCode != "invalid_artifact" {
		t.Fatalf("duplicate grant result = %v", result)
	}

	valid := f.plan(1, 1, hash(t, "conflict"))
	grant := valid.Access.Grants[0]
	result, err = w.Execute(context.Background(), f.request(valid))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("valid result = %v", result)
	}
	changed := f.plan(2, 1, hash(t, "conflict"))
	grant = proto.Clone(grant).(*access.Grant)
	grant.PeriodId[0] ^= 0xff
	changed.Access.Grants = []*access.Grant{grant}
	result, err = w.Execute(context.Background(), f.request(changed))
	must(t, err)
	if result.ErrorCode != "stale_revision" {
		t.Fatalf("conflicting grant identity result = %v", result)
	}

	ambiguous := f.plan(1, 1, hash(t, "conflict"))
	second := proto.Clone(ambiguous.Access.Grants[0]).(*access.Grant)
	second.Id = id()
	ambiguous.Access.Grants = append(ambiguous.Access.Grants, second)
	result, err = w.Execute(context.Background(), f.request(ambiguous))
	must(t, err)
	if result.ErrorCode != "invalid_artifact" {
		t.Fatalf("overlapping grants result = %v", result)
	}
}

func TestManagedPoolRequiresApprovedSourcePair(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.RemoteAddr) }))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	writeWorkerSettings(t, f.dir, settingsDocument{Version: settingsVersion, AllowedSources: []string{"127.0.0.2", "::1"}})
	w := f.open()
	plan := f.plan(1, 1, hash(t, "managed"))
	plan.EgressPolicyRef = id()
	plan.Egress = &artifact.ProxyEgress{Ipv4: []byte{127, 0, 0, 2}, Ipv6: netip.IPv6Loopback().AsSlice()}
	for _, bad := range []*artifact.ProxyEgress{
		{}, {Ipv4: []byte{127, 0, 0, 3}}, {Ipv6: []byte{127, 0, 0, 2}},
		{Ipv4: []byte{127, 0, 0, 2}, Ipv6: netip.MustParseAddr("::ffff:127.0.0.2").AsSlice()},
	} {
		if _, err := w.settings.planSources(&artifact.ProxyPlan{EgressPolicyRef: plan.EgressPolicyRef, Egress: bad}, false); err == nil {
			t.Fatal("accepted incomplete or unapproved member")
		}
	}
	if _, err := w.settings.planSources(plan, true); err == nil {
		t.Fatal("public worker accepted loopback source")
	}
	if _, err := w.settings.planSources(&artifact.ProxyPlan{Egress: plan.Egress}, false); err == nil {
		t.Fatal("accepted a missing reference")
	}
	result, err := w.Execute(t.Context(), f.request(plan))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatal(result.ErrorCode)
	}
	status, body := requestFromLocal(t, f, netip.Addr{}, "GET", "managed")
	if status != http.StatusOK || !strings.HasPrefix(body, "127.0.0.2:") {
		t.Fatal("worker did not bind the managed address")
	}
	bad := f.plan(2, 1, hash(t, "managed"))
	bad.EgressPolicyRef = plan.EgressPolicyRef
	bad.Egress = &artifact.ProxyEgress{Ipv4: []byte{127, 0, 0, 3}}
	result, err = w.Execute(t.Context(), f.request(bad))
	must(t, err)
	if result.ErrorCode != "invalid_artifact" {
		t.Fatal("unapproved change was accepted")
	}
	status, body = requestFromLocal(t, f, netip.Addr{}, "GET", "managed")
	if status != http.StatusOK || !strings.HasPrefix(body, "127.0.0.2:") {
		t.Fatal("failed update replaced active binding")
	}
}
