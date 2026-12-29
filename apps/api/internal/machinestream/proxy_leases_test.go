package machinestream

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/subscription"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestConnectionLeaseSubscriptionAcrossReplicas(t *testing.T) {
	f := newFixture(t)
	data := seedProvisionTenant(t, f)
	other := &fixture{t: t, ctx: f.ctx, db: f.db, org: f.org, machine: random(16), cert: random(32)}
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'second','remote','enrolled',5,'[]')`, other.machine, f.org)
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,?,?,X'01',?,?,5,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, other.cert, other.machine, random(32), random(16), random(32))
	nodes := []*fixture{f, other}
	secret := random(32)
	sub, err := subscription.New(f.db, secret)
	must(t, err)
	issued, err := sub.CreateSubscription(f.ctx, data.customer, data.project, "lease-subscription", subscription.CreateInput{EntitlementID: data.entitlement, Name: "primary", Format: "sing-box"})
	must(t, err)
	principal := mustHexID(t, issued.ID)
	f.exec(`INSERT INTO proxy_policies(id,principal_id,revision,protocols,sources,destinations,max_sessions,max_devices,rate_bps)
 VALUES(?,?,1,'["vless"]','[]','[]',2,1,0)`, random(16), principal)
	prov, err := provision.New(f.db, secret)
	must(t, err)
	svc, err := prov.CreateService(f.ctx, data.staff, "lease-svc", provision.CreateServiceInput{Name: "vless-leases", Protocol: "vless", MinReady: 1, TemplateID: hex.EncodeToString(random(16)), LinkTransport: "tcp", SecurityMode: "none", ClientOptions: json.RawMessage(`{}`)})
	must(t, err)
	var endpoints []string
	for i, n := range nodes {
		installMachineCert(t, n)
		ep, err := prov.CreateEndpoint(f.ctx, data.staff, fmt.Sprintf("lease-ep-%d", i), provision.CreateEndpointInput{ServiceID: svc.ID, Host: fmt.Sprintf("127.0.0.%d", i+1), Port: 443, MachineID: hex.EncodeToString(n.machine), ListenAddress: "127.0.0.1", ListenPort: 18443, Weight: 1})
		must(t, err)
		endpoints = append(endpoints, ep.ID)
	}
	group, err := prov.CreateGroup(f.ctx, data.staff, "lease-group", provision.CreateGroupInput{Name: "lease-group", Region: "local", EndpointIDs: endpoints})
	must(t, err)
	_, err = prov.GrantRight(f.ctx, data.staff, data.entitlement, "lease-right", provision.GrantRightInput{GroupID: group.ID})
	must(t, err)

	var apis []*Service
	var sessions []*session
	var bindings [][]byte
	for i, n := range nodes {
		_, err := prov.PublishRelease(f.ctx, data.staff, hex.EncodeToString(n.machine), fmt.Sprintf("lease-release-%d", i), provision.ReleaseInput{ExpiresInSeconds: 60})
		must(t, err)
		api := NewWithSecret(f.db, random(16), nil, time.Second, 20*time.Second, secret)
		s, err := api.acquire(f.ctx, n.machine, n.cert)
		must(t, err)
		s.singbox = true
		inst, err := nextInstruction(api, n, s)
		must(t, err)
		ack, err := api.proxyReceipt(f.ctx, s, verifiedSingboxResult(inst, s.wire.Epoch))
		must(t, err)
		if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
			t.Fatal("subscription not verified")
		}
		var digest []byte
		must(t, f.db.QueryRow(`SELECT binding_digest FROM proxy_lease_bindings WHERE assignment_id=? AND principal_id=? AND endpoint_id=UNHEX(?)`, n.machine, principal, endpoints[i]).Scan(&digest))
		apis = append(apis, api)
		sessions = append(sessions, s)
		bindings = append(bindings, digest)
	}
	acquire := func(i int, source byte, binding []byte) (*pb.ConnectionLease, error) {
		n := nodes[i]
		return apis[i].AcquireConnectionLease(f.ctx, n.machine, n.cert, &pb.ConnectionLeaseRequest{Session: sessions[i].wire, PrincipalId: principal, AssignmentId: n.machine, BindingDigest: binding, SourceDigest: bytes.Repeat([]byte{source}, 32)})
	}
	if _, err = acquire(0, 1, bindings[1]); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("foreign endpoint admitted: %v", err)
	}
	first, err := acquire(0, 1, bindings[0])
	must(t, err)
	if _, err = acquire(1, 2, bindings[1]); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("another device admitted: %v", err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i := range nodes {
		go func() { <-start; _, err := acquire(i, 1, bindings[i]); results <- err }()
	}
	close(start)
	a, b := <-results, <-results
	if a == nil {
		a, b = b, a
	}
	if status.Code(a) != codes.ResourceExhausted || b != nil {
		t.Fatalf("last connection race: %v, %v", a, b)
	}
	f.count(2, "SELECT COUNT(*) FROM connection_leases WHERE principal_id=?", principal)
	renewal := &pb.ConnectionLeaseRenewal{Session: sessions[0].wire, LeaseId: first.LeaseId}
	renew := func() (*pb.ConnectionLease, error) {
		return apis[0].RenewConnectionLease(f.ctx, f.machine, f.cert, renewal)
	}
	repeated, err := renew()
	must(t, err)
	if repeated.ExpiresAtUnixMs != first.ExpiresAtUnixMs {
		t.Fatal("renewal extended beyond release")
	}
	if _, err = apis[1].RenewConnectionLease(f.ctx, other.machine, other.cert, &pb.ConnectionLeaseRenewal{Session: sessions[1].wire, LeaseId: first.LeaseId}); status.Code(err) != codes.NotFound {
		t.Fatalf("foreign lease renewed: %v", err)
	}
	current, err := apis[0].acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	if _, err = renew(); status.Code(err) != codes.Aborted {
		t.Fatalf("old session renewed: %v", err)
	}
	renewal.Session = current.wire
	for _, change := range []struct{ name, disable, restore string }{
		{"placement", "UPDATE proxy_endpoint_placements SET enabled=0", "UPDATE proxy_endpoint_placements SET enabled=1"},
		{"rights", "UPDATE proxy_group_rights SET valid_until=UTC_TIMESTAMP(6)", "UPDATE proxy_group_rights SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 1 DAY"},
		{"grant", "UPDATE quota_grants SET consumed=reserved", "UPDATE quota_grants SET consumed=0"},
		{"contract", "UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)", "UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 1 DAY"},
		{"credential", "UPDATE credential_versions SET revoked_at=UTC_TIMESTAMP(6)", "UPDATE credential_versions SET revoked_at=NULL"},
		{"assignment", "UPDATE assignments SET retired_at=UTC_TIMESTAMP(6)", "UPDATE assignments SET retired_at=NULL"},
	} {
		f.exec(change.disable)
		if _, err = renew(); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s bypassed: %v", change.name, err)
		}
		f.exec(change.restore)
		_, err = renew()
		must(t, err)
	}
	f.exec(`INSERT INTO proxy_policies(id,principal_id,revision,protocols,sources,destinations,max_sessions,max_devices,rate_bps)
 VALUES(?,?,2,'["vless"]','[]','[]',1,1,0)`, random(16), principal)
	if _, err = renew(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("old policy renewed: %v", err)
	}
}
