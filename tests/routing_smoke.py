"""Run routing API operations on disposable database rows with no network devices."""
from datetime import datetime, timedelta, timezone
import secrets

from cdn_service_smoke import _dev_db_execute


def exercise_routing(directory, console, browser, code):
    def staff(name):
        b = browser(console)
        email = name + "@example.test"
        login = b.request("/admin/auth/sessions", {
            "email": email, "password": (directory / "staff-password").read_text().strip()})
        b.request("/admin/auth/mfa", {
            "challenge_id": login["challenge_id"], "code": code(email, "staff_mfa")})
        assert b.profile()["roles"] == ["superadmin" if name == "superadmin" else "network"]
        return b

    author, first, second = (staff(name) for name in ("network", "reviewer-one", "reviewer-two"))
    base = "/admin/bgp"
    admin = staff("superadmin")
    policy = base + "/approval-policy"
    assert author.request(policy) == dict(required=True, revision="1", can_manage=False, can_publish_directly=False)
    assert admin.request(policy) == dict(required=True, revision="1", can_manage=True, can_publish_directly=True)
    version = {"If-Match": '"1"'}
    first.request(policy, {"required": False}, headers=version, method="PUT", want=403)
    admin.request(policy, {"required": False}, method="PUT", want=428)
    admin.request(policy, {}, headers=version, method="PUT", want=400)
    author.request(base + "/machines")
    assert author.request(base + "/topology")["links"] == []
    org = secrets.token_hex(16)
    _dev_db_execute(f"INSERT INTO organizations(id,name) VALUES(UNHEX('{org}'),'routing-fixture')")
    machines = []
    changes = []
    for index in (1, 2, 3):
        machine = secrets.token_hex(16)
        _dev_db_execute("INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities) "
                        f"VALUES(UNHEX('{machine}'),UNHEX('{org}'),'fixture-{index}','local','enrolled',1,'[]')")
        prefix = f"2001:db8:{index}00::/48"
        first.request(base + "/authorizations", {
            "prefix": prefix, "max_len": 48, "origin_asn": 64512, "purpose": "smoke",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()})
        config = {"enabled": True, "bgp_enabled": True, "local_asn": 64512,
                  "router_id": f"192.0.2.{index}", "fib_mode": "filtered", "origin_prefixes": [prefix],
                  "peers": [{"peer_asn": 64513, "local_ip": f"2001:db8:{index}::1",
                             "peer_ip": f"2001:db8:{index}::2", "multihop": 2, "max_prefixes": 10000,
                             "password": secrets.token_hex(12), "import_full_table": True,
                             "export_prefixes": [prefix], "bfd": True}]}
        change = author.request(base + "/changes", {"machine_id": machine, "config": config})
        peer, = change["config"]["peers"]
        assert peer["password_set"] and "password" not in peer
        changes.append(change)
        machines.append(machine)

    sec = "/admin/security"
    author.request(sec, want=403)
    current = admin.request(sec)
    assert len(current["public_key"]) == 64
    version_sec = {"If-Match": '"'+current["revision"]+'"'}
    item = dict(operation="deny", reason="isolated integration", source="192.0.2.5/32",
                services=["cdn", "proxy"], machines=machines[:2], ttl=600)
    author.request(sec, item, headers=version_sec, want=403)
    admin.request(sec, dict(item, source="127.0.0.1/32"), headers=version_sec, want=400)
    key = secrets.token_hex(16)
    result = admin.request(sec, item, headers=version_sec, key=key)
    assert admin.request(sec, item, headers=version_sec, key=key) == result
    admin.request(sec, item, headers=version_sec, want=412)
    info = admin.request(sec)
    row = info["rules"][0]
    assert row["rule"]["id"] == result["id"] and sorted(row["machines"]) == sorted(machines[:2])
    admin.request(sec, dict(operation="revoke", id=result["id"], reason="fixture complete"),
                  headers={"If-Match": '"'+info["revision"]+'"'})
    assert admin.request(sec)["rules"][0]["revoked"]
    print("OK  Security permissions, multi-machine policy, stale revisions, replay and withdrawal")

    routers = [change["machine_id"] for change in changes]
    url = base + "/topology/preview"
    request = dict(asn=64512, routers=routers, transport="full", ibgp="rr", reflectors=routers[:2])
    preview = author.request(url, request)
    assert len(preview["links"]) == 3 and len(preview["sessions"]) == 3
    assert not preview["bridges"] and not preview["cut_routers"]
    assert {item["reflector"] for item in preview["sessions"] if "reflector" in item} == set(routers[:2])
    assert any(item["code"] == "rr_failure_domain" for item in preview["warnings"])
    author.request(url, dict(request, transport="partial"), want=422)
    author.request(url, dict(request, reflectors=[routers[0]] * 2), want=400)
    assert not author.request(base + "/topology")["links"]
    vips = [
        dict(region="eu", prefix="2001:db8:101::/48", address="2001:db8:101::1",
             announcers=routers[:2], ready=routers[:1]),
        dict(region="am", prefix="2001:db8:202::/48", address="2001:db8:202::2",
             announcers=routers[2:], ready=routers[2:])]
    scenario = dict(provider="dnspod", geo_rules=[dict(region="eu", line="欧洲"), dict(region="am", line="北美洲")],
                    fallback_order=["eu","am"], vips=vips)
    target = base + "/anycast/preview"
    result = admin.request(target,scenario)
    assert result["simulation"] and result["unavailable"] == [vips[0]["address"]]
    assert len(result["records"]) == 2 and all(r["values"] == [vips[1]["address"]] for r in result["records"])
    vips[1].update(prefix=vips[0]["prefix"], address="2001:db8:101::2")
    admin.request(target, scenario, want=422)
    left, right, standalone = changes
    link = author.request(base + "/links", {
        "left_plan": left["plan_id"], "right_plan": right["plan_id"],
        "left_endpoint_ip": "198.51.100.1", "right_endpoint_ip": "198.51.100.2",
        "left_port": 51820, "right_port": 51821, "left_tunnel": "10.20.0.1/32",
        "right_tunnel": "10.20.0.2/32", "left_allowed_prefixes": ["2001:db8:200::/48"],
        "right_allowed_prefixes": ["2001:db8:100::/48"], "mtu": 1400})
    assert author.request(base + "/topology")["links"] == [link]
    assert len(author.request(base + "/peers")["items"]) == 3
    assert len(author.request(base + "/routes")["announcements"]) == 3
    assert len(author.request(base + "/authorizations")["items"]) == 3
    assert len(author.request(base + "/changes")["items"]) == 3
    path = base + "/changes/" + standalone["id"]
    preview = first.request(path + "/plans", {"base_revision": standalone["base_revision"]})
    assert preview["digest"] == standalone["digest"]
    vote = {"digest": preview["digest"], "decision": "approve", "reason": "reviewed"}
    author.request(path + "/approvals", vote, want=409)
    assert first.request(path + "/approvals", vote)["approval_count"] == 1
    assert second.request(path + "/approvals", vote)["state"] == "approved"
    release = first.request(path + "/releases", {"digest": preview["digest"], "expires_in_seconds": 300})
    assert release["state"] == "pending" and not release["verified"]
    assert len(author.request(base + "/health")["items"]) == 3
    # Simulate a verified receipt only for the rollback API contract test.
    _dev_db_execute("UPDATE routing_releases SET verified=1,receipt_id=RANDOM_BYTES(16),"
                    "executed_under_epoch=1,received_at=UTC_TIMESTAMP(6) "
                    f"WHERE operation_id=UNHEX('{release['operation_id']}');"
                    f"UPDATE change_sets SET state='committed' WHERE id=UNHEX('{standalone['id']}')")
    rollback = first.request(path + "/rollbacks", {"target_revision": "1", "reason": "restore"})
    assert rollback["state"] == "planned" and rollback["approval_count"] == 0
    pair = base + "/changes/" + link["left"]["change_id"] + "/releases"
    body = dict(digest=link["left"]["digest"], peer_digests={link["right"]["change_id"]: link["right"]["digest"]})
    author.request(pair, body, want=409)
    changed = admin.request(policy, {"required": False}, headers=version, method="PUT")
    assert changed["revision"] == "2" and not changed["required"]
    assert author.request(policy)["can_publish_directly"]
    admin.request(policy, {"required": True}, headers=version, method="PUT", want=412)
    author.request(pair, {"digest": body["digest"]}, want=409)
    bad = dict(body, peer_digests={link["right"]["change_id"]: "0" * 64})
    author.request(pair, bad, want=409)
    assert len(author.request(pair, body)["members"]) == 2
    settings = admin.request(policy, {"required": True}, method="PUT", headers={"If-Match": '"2"'})
    assert settings["required"] and settings["revision"] == "3"
    restore = base + "/changes/" + rollback["id"] + "/releases"
    first.request(restore, {"digest": rollback["digest"]}, want=409)
    assert admin.request(restore, {"digest": rollback["digest"]})["pending"]
    for operator in (author, first, second, admin):
        operator.logout()
    print("OK  Routing approvals, policy revision, direct pair release and superadmin rollback")
