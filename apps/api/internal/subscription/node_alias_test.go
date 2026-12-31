package subscription

import (
	"errors"
	"testing"
)

func TestNodeAliasFollowsPrimaryGrantAndNeverAddsCapacity(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("alias")
	endpoint, service := f.addEndpointWith(f.ent, f.group, "vless", "tcp", "none", "", "{}", "127.0.0.1", 443, "tcp", true, true)
	node := testID(t)
	f.exec(`INSERT INTO proxy_endpoint_placements
 (endpoint_id,machine_id,listen_ip,listen_port,weight,enabled,created_at,updated_at)
 VALUES(UNHEX(?),UNHEX(?),X'7F000001',18443,1,TRUE,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, endpoint, f.machine)
	f.exec("INSERT INTO proxy_nodes(id,endpoint_id,machine_id,name) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'primary')", node, endpoint, f.machine)
	f.exec("INSERT INTO proxy_node_aliases(node_id,host,port) VALUES(UNHEX(?),'127.0.0.2',445),(UNHEX(?),'public.example',445)", node, node)
	cfg, err := f.svc.RenderToken(f.ctx, issued.Value)
	var parsed struct{ Outbounds []map[string]any }
	if err != nil || jsonUnmarshal(cfg, &parsed) != nil || len(parsed.Outbounds) != 2 || parsed.Outbounds[1]["server"] != "127.0.0.2" || parsed.Outbounds[1]["uuid"] != parsed.Outbounds[0]["uuid"] {
		t.Fatalf("alias missing or identity changed, err=%v", err)
	}
	f.exec("UPDATE proxy_services SET min_ready=2 WHERE id=UNHEX(?)", service)
	if _, err = f.svc.RenderToken(f.ctx, issued.Value); !errors.Is(err, ErrNoReadyEndpoints) {
		t.Fatal(err)
	}
	f.exec("UPDATE proxy_services SET min_ready=1 WHERE id=UNHEX(?)", service)
	f.exec("DELETE FROM proxy_group_rights WHERE group_id=UNHEX(?)", f.group)
	if _, err = f.svc.RenderToken(f.ctx, issued.Value); !errors.Is(err, ErrNoReadyEndpoints) {
		t.Fatal(err)
	}
}
