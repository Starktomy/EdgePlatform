package cdn

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestGeoSelectorsAreProviderSpecific(t *testing.T) {
	zero, invalid := 0.0, 91.0
	line := GeoRule{Region: "west", Line: "Europe"}
	coord := GeoRule{Region: "east", Latitude: &zero, Longitude: &zero}
	for _, c := range []struct {
		provider string
		rules    []GeoRule
		ok       bool
	}{
		{"dnspod", []GeoRule{line}, true}, {"bunny", []GeoRule{coord}, true},
		{"bunny", []GeoRule{line}, false}, {"dnspod", []GeoRule{coord}, false},
		{"rfc2136", []GeoRule{line}, false}, {"cloudflare", nil, true},
		{"dnspod", []GeoRule{line, {Region: "east", Line: "EUROPE"}}, false},
		{"dnspod", []GeoRule{{Region: "east", Line: "default"}}, false},
		{"bunny", []GeoRule{coord, coord}, false},
		{"bunny", []GeoRule{{Region: "east", Latitude: &invalid, Longitude: &zero}}, false},
		{"bunny", []GeoRule{{Region: "east", Longitude: &zero}}, false},
	} {
		if ok := validateGeoRules(c.provider, c.rules) == nil; ok != c.ok {
			t.Fatalf("validation %s %+v: %v", c.provider, c.rules, ok)
		}
	}
}

func TestGeoDNSPlacementHealthAndReplicaCleanup(t *testing.T) {
	for _, kind := range []string{"dnspod", "bunny"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.svc.secret = []byte("01234567890123456789012345678901")
			rr := &dnsFixture{entries: []map[string]any{}}
			provider := rr.provider(t, kind)
			f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return provider, nil }
			const host = "www.example.com"
			site := f.verifiedSite("geo-site", host, origin(18092))
			cred := json.RawMessage(`{"token":"12,secret"}`)
			if kind == "bunny" {
				cred = json.RawMessage(`{"token":"test-key"}`)
			}
			connection, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "geo-dns", DNSConnectionInput{Zone: "example.com", Provider: kind, Credentials: cred})
			if err != nil {
				t.Fatal(err)
			}
			cert := f.certificate("geo-cert")
			west := liveSteeringMachine(t, f, site.Site.ID, "geo-west", "192.0.2.10:443", cert)
			east := liveSteeringMachine(t, f, site.Site.ID, "geo-east", "[2001:db8::10]:443", cert)
			f.exec("UPDATE machines SET fault_domain='west' WHERE id=UNHEX(?)", west)
			f.exec("UPDATE machines SET fault_domain='east' WHERE id=UNHEX(?)", east)
			claim := site.Challenge.ClaimID
			configure := func(key string, rules []GeoRule) error {
				_, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, claim, key, SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 300, GeoRules: rules})
				return err
			}
			reconcile := func() (SteeringClaim, error) {
				return f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, claim)
			}
			rules := []GeoRule{{Region: "west", Line: "Western"}, {Region: "east", Line: "Eastern"}}
			lat1, lon1, lat2, lon2 := 36.17, -115.14, 29.76, -95.37
			if kind == "bunny" {
				rules = []GeoRule{{Region: "west", Latitude: &lat1, Longitude: &lon1}, {Region: "east", Latitude: &lat2, Longitude: &lon2}}
			}
			bad := rules[0]
			bad.Region = "unplaced"
			if err = configure("geo-invalid", []GeoRule{bad}); !errors.Is(err, ErrConflict) {
				t.Fatalf("unknown placement: %v", err)
			}
			if err = configure("geo-first", rules); err != nil {
				t.Fatal(err)
			}
			if err = configure("geo-first", rules[:1]); !errors.Is(err, ErrConflict) {
				t.Fatal("idempotency ignored geo rules")
			}
			got, err := reconcile()
			if err != nil || got.State != "active" || !reflect.DeepEqual(got.GeoRules, rules) {
				t.Fatalf("initial apply %v %v", got, err)
			}
			view, err := f.svc.Steering(f.ctx, f.actor, f.project, site.Site.ID)
			if err != nil || len(view.Claims) != 1 || !reflect.DeepEqual(got.Desired, view.Claims[0].Desired) {
				t.Fatalf("inconsistent view %v %v", view, err)
			}
			read := func() map[dnsScope]map[string]string {
				t.Helper()
				set, err := provider.(externalDNS).records(f.ctx, host)
				if err != nil {
					t.Fatal(err)
				}
				result := map[dnsScope]map[string]string{}
				for _, entry := range set.records {
					if result[entry.scope] == nil {
						result[entry.scope] = map[string]string{}
					}
					result[entry.scope][entry.kind] = entry.value
				}
				return result
			}
			live := read()
			if len(live[rules[0].scope()]) != 1 || len(live[rules[1].scope()]) != 1 || live[rules[0].scope()]["A"] != "192.0.2.10" || live[rules[1].scope()]["AAAA"] != "2001:db8::10" {
				t.Fatalf("wrong regional targets %v", live)
			}
			if kind == "dnspod" && len(live[dnsScope{}]) != 2 || kind == "bunny" && len(live[dnsScope{}]) != 0 {
				t.Fatalf("wrong fallback %v", live)
			}
			// Leave an unrelated, manually managed geographic selector at the same name.
			rr.mu.Lock()
			if kind == "dnspod" {
				rr.entries = append(rr.entries, map[string]any{"id": 999, "type": "A", "name": "www", "line": "Unmanaged", "ttl": 90, "value": "192.0.2.44"})
			} else {
				rr.entries = append(rr.entries, map[string]any{"Id": 999, "Type": 0, "Name": "www", "SmartRoutingType": 2, "GeolocationLatitude": 1, "GeolocationLongitude": 2, "Ttl": 90, "Value": "192.0.2.44"})
			}
			rr.failMutation = true
			rr.mu.Unlock()
			if err = configure("geo-second", rules[:1]); err != nil {
				t.Fatal(err)
			}
			if _, err = reconcile(); !errors.Is(err, ErrConflict) {
				t.Fatalf("missed provider failure %v", err)
			}
			rr.mu.Lock()
			rr.failMutation = false
			rr.mu.Unlock()
			replica := NewWithSecret(f.db, f.resolver, f.svc.secret)
			replica.providers = f.svc.providers
			// A fresh replica must honor the failed update's retry window.
			f.count(1, `SELECT COUNT(*) FROM cdn_steering_policies
 WHERE claim_id=UNHEX(?) AND state='failed' AND error_code='dns_update_failed'
 AND checked_at IS NOT NULL AND lease_until IS NULL`, claim)
			if batches, err := replica.steeringBatchesDue(f.ctx, 4); err != nil || len(batches) != 0 {
				t.Fatalf("failed update retried during backoff: %v, %v", batches, err)
			}
			f.exec(`UPDATE cdn_steering_policies SET checked_at=UTC_TIMESTAMP(6)-INTERVAL 15 SECOND
 WHERE claim_id=UNHEX(?)`, claim)
			if err = replica.reconcileSteeringDue(f.ctx, 4); err != nil {
				t.Fatal(err)
			}
			f.count(1, `SELECT COUNT(*) FROM cdn_steering_policies
 WHERE claim_id=UNHEX(?) AND state='active' AND error_code IS NULL AND lease_until IS NULL`, claim)
			live = read()
			if live[rules[1].scope()] != nil || live[dnsScope{}]["AAAA"] != "2001:db8::10" {
				t.Fatalf("stale scope or missing fallback %v", live)
			}
			f.exec("UPDATE machine_worker_health SET ready=0 WHERE machine_id=UNHEX(?)", west)
			got, err = reconcile()
			if err != nil || got.State != "degraded" || read()[rules[0].scope()] != nil {
				t.Fatalf("failed to withdraw unhealthy region %+v %v", got, err)
			}
			if _, err = f.svc.DisableSteering(f.ctx, f.actor, f.project, site.Site.ID, claim, "geo-disable"); err != nil {
				t.Fatal(err)
			}
			set, err := provider.Lookup(f.ctx, host)
			if err != nil || len(set) != 1 || set[0].Data[0] != "192.0.2.44" || set[0].TTL != 90 {
				t.Fatalf("unmanaged record affected %v %v", set, err)
			}
		})
	}
}

func TestDisableBeforeFirstReconciliationPreservesExistingRecords(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	claim := site.Challenge.ClaimID
	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, claim, "configure-never-applied", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.DisableSteering(f.ctx, f.actor, f.project, site.Site.ID, claim, "disable-never-applied"); err != nil {
		t.Fatal(err)
	}
	if _, calls := provider.snapshot(); calls != 0 {
		t.Fatalf("unexpected provider mutations: %d", calls)
	}
}
