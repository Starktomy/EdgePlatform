#!/usr/bin/env bash
set -euo pipefail
# Run only on a disposable MariaDB test instance with a supplied local socket.
cd "$(dirname "$0")/.."
D=$(mktemp -d)
client=("${MARIADB_BIN:-mariadb}" --no-defaults --socket="${TEST_DB_SOCKET:?provide a scratch MariaDB socket}" -NB)
if [[ -n ${TEST_DB_USER:-} ]]; then client+=(--user="$TEST_DB_USER"); fi
db="edge_model_$(date +%s)_${RANDOM}"
"${client[@]}" -e "CREATE DATABASE $db"
trap '"${client[@]}" -e "DROP DATABASE $db"; rm -f "$D/sql_out"; rmdir "$D"' EXIT
run_query(){ "${client[@]}" "$db" -e "$1"; }
reject_query(){
 if run_query "$2" >"$D/sql_out" 2>&1; then echo "unexpected success $1"; exit 1; fi
 grep -E "ERROR ($3) " "$D/sql_out" >/dev/null || { cat "$D/sql_out"; exit 1; }
 echo "rejected $1 $3"
}
"${client[@]}" "$db" < db/schema.sql
run_query "SELECT VERSION(),COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()"
run_query "INSERT INTO organizations VALUES ('a','a'),('b','b');
 INSERT INTO projects VALUES ('p','a','x'),('q','b','y');
 INSERT INTO products VALUES('sku','name','active',0,NOW());
 INSERT INTO payment_channels VALUES('merchant','test','test','reference','ok');
 INSERT INTO proxy_realms VALUES('realm','test','[]',1);
 INSERT INTO quota_pools VALUES('pool','p','transfer','bytes','hash');
 INSERT INTO orders VALUES ('o','a','p','key','digest','pending',100,'USD','{}',NULL);
 INSERT INTO payments VALUES ('pay','o','merchant','tx',100,'USD','verified');
 INSERT INTO machines VALUES ('m','ops','m','f','online',1,1,'{}');
 INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state) VALUES ('as','ops','m',4,'rs',1,'active');
 INSERT INTO usage_batches VALUES ('batch','as','epoch',1,'digest',1,0,10,NOW(),NULL);
 INSERT INTO plan_versions VALUES('v','sku',1,'{}');
 INSERT INTO plan_items VALUES('v',1,'forward','{}'),('v',2,'cdn','{}');
 INSERT INTO order_items VALUES('i','o','p','v',100,'new');
 INSERT INTO contracts VALUES('c','p','i','v',NULL,'active');
 INSERT INTO entitlements VALUES('en','p','c','v',1,'forward',1,'active'),('ec','p','c','v',2,'cdn',1,'active');
 INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,login_key,policy) VALUES ('u','p','en','forward','realm','sub','{}');
 INSERT INTO cdn_sites(id,project_id,entitlement_id,kind,revision,config_ref) VALUES ('site','p','ec','cdn',1,'config');
 INSERT INTO machine_worker_health VALUES ('m',3,1,1,'build','[]',NULL,NULL,NULL,NULL,'',100,NOW());"
reject_query 'duplicate payment' "INSERT INTO payments VALUES('other','o','merchant','tx',100,'USD','verified')" 1062
reject_query 'duplicate meter sequence' "INSERT INTO usage_batches VALUES('different','as','epoch',1,'digest',1,0,10,NOW(),NULL)" 1062
reject_query 'cross-org order' "INSERT INTO orders VALUES('ord','a','q','key2','digest','pending',100,'USD','{}',NULL)" 1452
reject_query 'cross-project site' "INSERT INTO cdn_sites(id,project_id,entitlement_id,kind,revision,config_ref) VALUES ('site2','q','ec','cdn',1,'config')" 1452
reject_query 'wrong product site' "INSERT INTO cdn_sites(id,project_id,entitlement_id,kind,revision,config_ref) VALUES ('site3','p','en','cdn',1,'config')" 1452
reject_query 'invalid worker module' "INSERT INTO machine_worker_health VALUES ('m',5,1,1,'build','[]',NULL,NULL,NULL,NULL,'',100,NOW())" 4025
reject_query 'partial worker version' "INSERT INTO machine_worker_health VALUES ('m2',4,1,1,'build','[]',UNHEX('11111111111111111111111111111111'),NULL,NULL,NULL,'',100,NOW())" 4025
reject_query 'zero worker probe' "INSERT INTO machine_worker_health VALUES ('m',4,1,1,'build','[]',NULL,NULL,NULL,NULL,'',0,NOW())" 4025
reject_query 'orphan worker health' "INSERT INTO machine_worker_health VALUES ('missing',3,1,1,'build','[]',NULL,NULL,NULL,NULL,'',100,NOW())" 1452
reject_query 'same login' "INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,login_key,policy) VALUES ('u2','p','en','forward','realm','sub','{}')" 1062
reject_query 'BGP catalog' "INSERT INTO plan_items VALUES('v',3,'bgp','{}')" 4025
reject_query 'quota overgrant' "INSERT INTO quota_periods VALUES ('qp','pool','p','transfer','2026-01-01','2026-02-01',100,70,40)" 4025
run_query "INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES('u','customer','user@example.test',0),('s','staff','staff@example.test',0);
INSERT INTO staff_roles VALUES('sr','s','staff','network','ops',NULL);
INSERT INTO machines VALUES('m2','ops','m2','g','online',1,1,'{}');
INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state) VALUES('r1','ops','m',2,'router',1,'active'),('r2','ops','m2',2,'router',1,'active');
INSERT INTO router_plans VALUES('a','r1',1,1,'bird',1,64512,UNHEX('C0000201'),'full',2),('b','r2',1,1,'bird',0,64512,UNHEX('C0000202'),'default',2),('c','r2',2,1,'bird',1,64512,UNHEX('C0000202'),'default',2);
INSERT INTO backbone_links VALUES('l','a','c',1,1,1380,10,1);
INSERT INTO domain_claims VALUES('domain','site','example.test','hash',NOW(),NULL,NULL,DEFAULT);
INSERT INTO assistant_runs VALUES('ai','customer','u','p','local','policy',100,'queued',NULL,NOW());
INSERT INTO change_sets VALUES('change','bgp','a',1,'digest','high','s','planned',NOW(),NULL,'staff');"
reject_query 'customer as staff' "INSERT INTO staff_roles VALUES('cs','u','staff','network','ops',NULL)" 1452
reject_query 'customer permission' "INSERT INTO role_permissions VALUES('perm','customer','owner','staff.network.apply')" 4025
reject_query 'customer AI with staff tool' "INSERT INTO assistant_tools VALUES('tool','customer','network',1,'staff.network.read','{}',1)" 4025
reject_query 'customer AI proposal' "INSERT INTO assistant_proposals VALUES('prop','ai','a',1,'diff','digest',NOW(),'draft','staff')" 1452
reject_query 'mismatched approval' "INSERT INTO change_approvals VALUES('ap','change','s','different','approved',NOW(),'staff')" 1452
reject_query 'customer router intent' "INSERT INTO change_sets VALUES('ch','bgp','a',1,'digest','high','u','draft',NOW(),NULL,'staff')" 1452
reject_query 'non-router assignment' "INSERT INTO router_plans VALUES('p1','as',1,1,'bird',1,64512,UNHEX('C0000201'),'full',2)" 1452
reject_query 'second router' "INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state) VALUES('rx','ops','m',2,'different',1,'active')" 1062
reject_query 'BGP off with tunnel' "INSERT INTO backbone_links VALUES('l2','a','b',1,1,1380,10,1)" 1452
reject_query 'wrong WG endpoint' "INSERT INTO wireguard_ends VALUES('we','l','b','fixture',UNHEX('C0000201'),12345,UNHEX('C0000201'),'[]','a','c')" 4025
reject_query 'second domain owner' "INSERT INTO domain_claims VALUES('dup','site','example.test','other',NOW(),NULL,NULL,DEFAULT)" 1062
run_query "UPDATE domain_claims SET released_at=NOW() WHERE id=CAST('domain' AS BINARY(16));
INSERT INTO domain_claims VALUES('new','site','example.test','other',NOW(),NULL,NULL,DEFAULT);"
run_query "INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key) VALUES ('ps','ops','normal','vless','ref',1,'tcp','tls','');"
reject_query 'unsupported transport' "INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key) VALUES ('px','ops','reject','vless','ref',1,'xhttp','tls','')" 4025
reject_query 'unsupported transport alias' "INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key) VALUES ('py','ops','reject','vmess','ref',1,'splithttp','tls','')" 4025
reject_query 'unknown flow' "INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key) VALUES ('pz','ops','reject','vless','ref',1,'tcp','tls','unsupported')" 4025
