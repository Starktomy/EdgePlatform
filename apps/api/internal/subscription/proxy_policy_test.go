package subscription

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

func TestSubscriptionAccessPolicyUpdatesSignedDesiredRevision(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("policy-subscription")
	endpoint, _ := f.addEndpoint(f.ent, f.group, "vless", "tcp", "none", "", `{}`, true, true)
	f.exec(`INSERT INTO proxy_endpoint_placements
 (endpoint_id,machine_id,listen_ip,listen_port,tls_certificate_sha256,weight,enabled,created_at,updated_at)
 VALUES(UNHEX(?),UNHEX(?),X'7F000001',18555,NULL,1,TRUE,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, endpoint, f.machine)
	f.exec(`INSERT INTO singbox_controls(machine_id,revision,active_revision,ttl_seconds,created_at,updated_at)
 VALUES(UNHEX(?),5,5,120,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, f.machine)
	input := proxycontrol.PolicyUpdate{MaxConnections: 2, MaxDevices: 1, RateBps: "16000000",
		Sources: []string{"198.51.100.7/24", "198.51.100.0/24"}}
	if _, err := f.svc.UpdateAccessPolicy(f.ctx, f.actor, f.project, "bad-policy", issued.ID, 0,
		proxycontrol.PolicyUpdate{RateBps: "not-a-rate"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid policy = %v", err)
	}
	first, err := f.svc.UpdateAccessPolicy(f.ctx, f.actor, f.project, "policy-1", issued.ID, 0, input)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != "1" || first.ID == "" || !slices.Equal(first.Sources, []string{"198.51.100.0/24"}) {
		t.Fatalf("saved policy = %+v", first)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE revision=6 AND active_revision=5")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='subscription.policy.set'")
	replay, err := f.svc.UpdateAccessPolicy(f.ctx, f.actor, f.project, "policy-1", issued.ID, 0, input)
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatalf("policy replay = %+v, %v", replay, err)
	}
	if _, err = f.svc.UpdateAccessPolicy(f.ctx, f.actor, f.project, "policy-stale", issued.ID, 0, input); !errors.Is(err, proxycontrol.ErrPolicyRevision) {
		t.Fatalf("stale policy update = %v", err)
	}
	listed, err := f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 10)
	if err != nil || len(listed) != 1 || !reflect.DeepEqual(listed[0].AccessPolicy, first) {
		t.Fatalf("listed policy = %+v, %v", listed, err)
	}
	cleared, err := f.svc.UpdateAccessPolicy(f.ctx, f.actor, f.project, "policy-clear", issued.ID, 1,
		proxycontrol.PolicyUpdate{RateBps: "0"})
	if err != nil || cleared.Revision != "2" || cleared.ID == first.ID || len(cleared.Sources) != 0 {
		t.Fatalf("cleared policy = %+v, %v", cleared, err)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE revision=7 AND active_revision=5")
	f.count(2, "SELECT COUNT(*) FROM proxy_policies WHERE principal_id=UNHEX(?)", issued.ID)
	noChange, err := f.svc.UpdateAccessPolicy(f.ctx, f.actor, f.project, "policy-noop", issued.ID, 2,
		proxycontrol.PolicyUpdate{RateBps: "0"})
	if err != nil || !reflect.DeepEqual(noChange, cleared) {
		t.Fatalf("unchanged policy = %+v, %v", noChange, err)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE revision=7")
	if _, err = f.svc.UpdateAccessPolicy(f.ctx, f.other, f.otherProject, "foreign", issued.ID, 0, input); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-project policy update = %v", err)
	}
}
