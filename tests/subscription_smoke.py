"""Exercise subscription credentials and public sing-box delivery on the dev stack."""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess


def _dev_db_execute(sql):
    database = os.environ.get("EDGE_DEV_DB", "")
    socket = os.environ.get("TEST_DB_SOCKET", "")
    if not re.fullmatch(r"edge_dev_[a-f0-9]{16}", database) or not socket:
        raise AssertionError("development database identity unavailable")
    command = [
        os.environ.get("MARIADB_BIN", "mariadb"), "--no-defaults", "--socket=" + socket,
        "-u", os.environ.get("EDGE_DEV_DB_USER", "root"), "-NB", database, "-e", sql,
    ]
    subprocess.run(command, check=True, timeout=10)


def _ready_endpoint(entitlement):
    """Add a disposable ready line; this is fixture setup, not a production fake."""
    service, endpoint, group, member, right = (secrets.token_hex(16) for _ in range(5))
    machine, assignment, session, cert = (secrets.token_hex(16) for _ in range(4))
    grant = secrets.token_hex(16)
    order = "00000000000000000000000000000001"
    # The production path only selects endpoints with an authorized SCR realm,
    # a published revision, and a live assignment/session/credential target.
    sql = f"""
INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
VALUES(UNHEX('{machine}'),UNHEX('{order}'),'sub-{machine[:8]}','local','online',1,1,'["vless"]');
INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
VALUES(UNHEX('{cert * 2}'),UNHEX('{machine}'),UNHEX('{cert * 2}'),'test',UNHEX('{secrets.token_hex(16)}'),UNHEX('{secrets.token_hex(32)}'),1,UTC_TIMESTAMP(6)+INTERVAL 1 DAY);
INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
VALUES(UNHEX('{machine}'),UNHEX('{session}'),1,UNHEX('{secrets.token_hex(16)}'),UNHEX('{cert * 2}'),UTC_TIMESTAMP(6)+INTERVAL 1 DAY);
INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
VALUES(UNHEX('{assignment}'),UNHEX('{order}'),UNHEX('{machine}'),4,UNHEX('{secrets.token_hex(16)}'),1,1,'active');
INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key,client_options)
VALUES(UNHEX('{service}'),UNHEX('{order}'),'subscription-vless-{service[:8]}','vless','ref',1,'ws','tls','','{{"server_name":"edge.example","ws_path":"/ws"}}');
INSERT INTO proxy_endpoints(id,service_id,host,port,transport,catalog_revision,published_revision)
VALUES(UNHEX('{endpoint}'),UNHEX('{service}'),'edge.example',443,'tcp',1,1);
INSERT INTO endpoint_realms(id,endpoint_id,realm_id)
VALUES(UNHEX('{secrets.token_hex(16)}'),UNHEX('{endpoint}'),UNHEX('a7f2e0b1c3d44e5f8a9b0c1d2e3f4a5b'));
INSERT INTO proxy_groups(id,name,revision,region) VALUES(UNHEX('{group}'),'subscription-smoke-{group[:8]}',1,'local');
INSERT INTO proxy_group_members(id,group_id,endpoint_id) VALUES(UNHEX('{member}'),UNHEX('{group}'),UNHEX('{endpoint}'));
INSERT INTO proxy_group_rights(id,entitlement_id,group_id,valid_until)
VALUES(UNHEX('{right}'),UNHEX('{entitlement}'),UNHEX('{group}'),UTC_TIMESTAMP(6)+INTERVAL 1 DAY);
INSERT INTO proxy_endpoint_targets(endpoint_id,assignment_id,weight,ready_until)
VALUES(UNHEX('{endpoint}'),UNHEX('{assignment}'),1,UTC_TIMESTAMP(6)+INTERVAL 1 DAY);
"""
    # Use the current shared project pool created by the preceding forward
    # deployment. A live target by itself cannot serve an unbound identity.
    sql += f"""
START TRANSACTION;
SELECT qp.id,e.project_id INTO @period,@project FROM entitlements e
JOIN quota_periods qp ON qp.project_id=e.project_id AND qp.metric='proxy_transfer'
WHERE e.id=UNHEX('{entitlement}') AND qp.start_at<=UTC_TIMESTAMP(6) AND qp.end_at>UTC_TIMESTAMP(6) FOR UPDATE;
INSERT IGNORE INTO quota_members(project_id,entitlement_id,period_id) VALUES(@project,UNHEX('{entitlement}'),@period);
UPDATE quota_periods SET outstanding=outstanding+1 WHERE id=@period;
INSERT INTO quota_grants(id,project_id,entitlement_id,assignment_id,period_id,reserved,consumed,expires_at,state)
VALUES(UNHEX('{grant}'),@project,UNHEX('{entitlement}'),UNHEX('{assignment}'),@period,1,0,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,'active');
COMMIT;
"""
    _dev_db_execute(sql)
    return assignment, endpoint, grant


def _publish_binding(target, principal, generation):
    assignment, endpoint, grant = target
    _dev_db_execute(f"""
START TRANSACTION;
UPDATE assignments SET active_rev={generation},desired_rev={generation} WHERE id=UNHEX('{assignment}');
INSERT INTO proxy_release_bindings(assignment_id,revision,principal_id,credential_id,generation,endpoint_id,grant_id,valid_until)
VALUES(UNHEX('{assignment}'),{generation},UNHEX('{principal}'),UNHEX('{principal}'),{generation},
       UNHEX('{endpoint}'),UNHEX('{grant}'),UTC_TIMESTAMP(6)+INTERVAL 1 HOUR);
COMMIT;
""")


def exercise_subscriptions(portal, customer, other, grants, public_get):
    right = next(grant for grant in grants if grant["kind"] == "subscription")
    base = f"/projects/{customer.project}/proxy/subscriptions"
    created = customer.request(base, {
        "entitlement_id": right["id"], "name": "smoke subscription", "format": "sing-box",
    }, key="sub-create")
    assert re.fullmatch(r"[0-9a-f]{32}", created["id"])
    assert len(created["value"]) == 43 and created["expires_at"]
    assert customer.request(base, {
        "entitlement_id": right["id"], "name": "smoke subscription", "format": "sing-box",
    }, key="sub-create", want=409)
    other.request(base, want=404)
    listed = customer.request(base)
    assert len(listed["items"]) == 1 and listed["items"][0]["ready_endpoints"] == 0
    assert listed["items"][0]["state"] == "active" and "value" not in listed["items"][0]

    target = _ready_endpoint(right["id"])
    assert customer.request(base)["items"][0]["ready_endpoints"] == 0
    _publish_binding(target, created["id"], 1)
    listed = customer.request(base)
    assert listed["items"][0]["ready_endpoints"] == 1
    config = public_get("/s/" + created["value"])
    assert [out["type"] for out in config["outbounds"]] == ["vless"]
    outbound = config["outbounds"][0]
    assert outbound["server"] == "edge.example" and outbound["server_port"] == 443
    assert outbound["tls"]["server_name"] == "edge.example" and outbound["tls"]["enabled"] is True
    assert outbound["transport"]["path"] == "/ws" and re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", outbound["uuid"])
    assert config["route"]["final"] == outbound["tag"]

    rotated = customer.request(base + "/" + created["id"] + "/rotations", {"rotate_identity": False},
                               key="sub-rotate-token")
    assert rotated["value"] != created["value"]
    public_get("/s/" + created["value"], want=404)
    same = public_get("/s/" + rotated["value"])
    assert same["outbounds"][0]["uuid"] == outbound["uuid"]
    changed = customer.request(base + "/" + created["id"] + "/rotations", {"rotate_identity": True},
                               key="sub-rotate-identity")
    assert customer.request(base)["items"][0]["ready_endpoints"] == 0
    _publish_binding(target, created["id"], 2)
    new_config = public_get("/s/" + changed["value"])
    assert new_config["outbounds"][0]["uuid"] != outbound["uuid"]
    assert customer.request(base)["items"][0]["credential_generation"] == "2"

    customer.request(base + "/" + created["id"], method="DELETE", headers={"If-Match": "*"},
                     key="sub-revoke")
    assert customer.request(base)["items"][0]["state"] == "revoked"
    public_get("/s/" + changed["value"], want=404)
    customer.request(base + "/" + created["id"], method="DELETE", headers={"If-Match": "*"},
                     key="sub-revoke")
    print("OK  Subscription issuance, token/identity rotation, public sing-box delivery and revocation")
