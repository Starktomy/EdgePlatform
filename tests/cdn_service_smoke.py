"""Exercise the customer-facing CDN configuration API on the disposable stack."""
from datetime import datetime, timedelta, timezone
import os
import re
import secrets
import subprocess


def _dev_db_execute(sql):
    """Test-only mutation of the disposable development database."""
    database = os.environ.get('EDGE_DEV_DB', '')
    socket = os.environ.get('TEST_DB_SOCKET', '')
    if not re.fullmatch(r'edge_dev_[a-f0-9]{16}', database) or not socket:
        raise AssertionError('development database identity unavailable')
    command = [os.environ.get('MARIADB_BIN', 'mariadb'), '--no-defaults', '--socket=' + socket,
               '-u', os.environ.get('EDGE_DEV_DB_USER', 'root'), '-NB', database, '-e', sql]
    subprocess.run(command, check=True, timeout=10)


def exercise_cdn(customer, other, grants, staff, finance, machine_operator):
    right, = [grant for grant in grants if grant["kind"] == "cdn"]
    base = f"/projects/{customer.project}/cdn/sites"
    suffix = secrets.token_hex(4)
    domain = f"site-{suffix}.example.test"
    second = f"alt-{suffix}.example.test"
    origin = {"scheme": "http", "host": "93.184.216.2", "host_header": "origin.test",
              "port": 18090, "weight": 1}

    create = {"entitlement_id": right["id"], "domain": domain, "origins": [origin]}
    created = customer.request(base, create, key="cdn-site-create")
    site = created["site"]["id"]
    first_claim = created["challenge"]["claim_id"]
    assert created["site"]["domain"] == domain and created["site"]["revision"] == "1"
    assert created["challenge"]["record_name"] == "_edge-challenge." + domain
    assert created["challenge"]["value"].startswith("edge-verify=")
    replay = customer.request(base, create, key="cdn-site-create")
    assert replay["site"]["id"] == site and "challenge" not in replay
    customer.request(base, create, key="cdn-site-create-changed", want=409)

    other.request(base, want=404)
    other.request(base + "/" + site, want=404)
    listed = customer.request(base)
    assert [item["id"] for item in listed["items"]] == [site]
    detail = customer.request(base + "/" + site)
    assert detail["origins"] == [origin]
    assert detail["enabled"] is True and detail["state"] == "pending_domain"
    deployment = customer.request(base + "/" + site + "/deployment")
    assert deployment["state"] == "not_placed" and deployment["site_revision"] == detail["revision"]

    patched = customer.request(base + "/" + site, {
        "label": "Primary site", "enabled": False,
    }, method="PATCH", headers={"If-Match": detail["revision"]}, key="cdn-site-patch")
    assert patched["revision"] == "2"
    customer.request(base + "/" + site, {"enabled": True}, method="PATCH",
                     headers={"If-Match": "1"}, key="cdn-site-stale", want=412)
    updated = customer.request(base + "/" + site)
    assert updated["label"] == "Primary site" and updated["enabled"] is False

    changed = dict(origin, port=18091, weight=2)
    origin_result = customer.request(base + "/" + site + "/origins", {"origins": [changed]},
                                     method="PUT", headers={"If-Match": updated["revision"]},
                                     key="cdn-origin-update")
    assert origin_result["revision"] == "3"
    assert customer.request(base + "/" + site)["origins"][0]["port"] == 18091

    challenge = customer.request(base + "/" + site + "/domains", {"domain": second},
                                 key="cdn-domain-add")
    assert challenge["record_name"] == "_edge-challenge." + second
    verification = customer.request(base + "/" + site + "/verifications",
                                    {"claim_id": challenge["claim_id"]}, key="cdn-verify")
    assert verification["domain"] == second and verification["verified"] is False
    assert verification["state"] == "pending"

    versions = customer.request(base + "/" + site + "/versions?limit=2")
    assert [item["revision"] for item in versions["items"]] == ["1", "2"]
    tail = customer.request(base + "/" + site + "/versions?limit=2&cursor=" + versions["next_cursor"])
    assert tail["items"][0]["revision"] == "3" and "next_cursor" not in tail

    finance.request("/admin/cdn/sites", want=403)
    finance.request("/admin/cdn/pools", want=403)
    finance.request("/admin/cdn/certificates", want=403)
    pool = staff.request("/admin/cdn/pools", {"name": "edge-cdn-" + suffix, "region": "local"},
                         key="cdn-pool-create")
    assert pool["name"] == "edge-cdn-" + suffix
    assert pool["id"] in {item["id"] for item in staff.request("/admin/cdn/pools")["items"]}
    assert site in {item["id"] for item in staff.request("/admin/cdn/sites")["items"]}

    # The smoke database is disposable. Direct SQL models a domain verification
    # already observed by DNS and an enrolled node that has advertised its CDN
    # capability; this API-focused smoke does not run a second DNS/TLS server.
    assert re.fullmatch(r'[a-f0-9]{32}', site)
    _dev_db_execute("UPDATE domain_claims SET verified_at=UTC_TIMESTAMP(6) "
                    f"WHERE canonical_name='{domain}' AND released_at IS NULL")
    verified = customer.request(base + "/" + site + "/verifications",
                                {"claim_id": first_claim}, key="cdn-verify-record")
    assert verified["verified"] is True and verified["state"] == "verified"
    before_release = customer.request(base + "/" + site)
    customer.request(base + "/" + site, {"enabled": True}, method="PATCH",
                     headers={"If-Match": before_release["revision"]}, key="cdn-enable-for-release")

    machine_receipt = machine_operator.request("/admin/machines", {
        "name": "cdn-smoke-" + suffix, "fault_domain": "local-cdn", "forward_proxy": False,
    }, key="cdn-smoke-machine")
    machine = machine_receipt["resource_id"]
    assert re.fullmatch(r'[a-f0-9]{32}', machine)
    _dev_db_execute("UPDATE machines SET lifecycle='online',capabilities='[\"cdn_https_v1\"]' "
                    f"WHERE id=UNHEX('{machine}')")
    finance.request("/admin/cdn/machines", want=403)
    eligible = staff.request("/admin/cdn/machines?limit=100")
    candidate, = [item for item in eligible["items"] if item["id"] == machine]
    assert {"id", "name", "fault_domain", "lifecycle"} <= set(candidate)
    assert set(candidate) <= {"id", "name", "fault_domain", "lifecycle", "inventory", "capacity"}
    assert not ({"owner_api", "lease_until", "session_epoch", "forward_proxy"} & set(candidate))
    first_candidate = staff.request("/admin/cdn/machines?limit=1")["items"][0]
    assert set(first_candidate) <= {"id", "name", "fault_domain", "lifecycle", "inventory", "capacity"}

    admin = "/admin/cdn/sites/" + site
    staff.request("/admin/cdn/entitlements?search=" + customer.project)
    for suffix_path in ("", "/versions", "/deployment", "/cache-jobs"):
        staff.request(admin + suffix_path)
    clusters = "/admin/cdn/clusters"
    assert pool["id"] in {item["id"] for item in staff.request(clusters)["items"]}
    member = dict(machine_id=machine, listeners=["127.0.0.1:18443"], weight=1,
                  priority=1, site_limit=10, enabled=True, drain=False)
    cluster = staff.request("/admin/cdn/pools/" + pool["id"] + "/cluster", dict(members=[member]),
                            method="PUT", headers={"If-Match": "0"})
    assert cluster["members"] == [member] and cluster["revision"] == "1"
    target = admin + "/clusters"
    empty = staff.request(target)
    assert empty["phase"] == "unconfigured" and empty["targets"] == []
    fingerprint = secrets.token_hex(32)
    now = datetime.now(timezone.utc)
    certificate = staff.request("/admin/cdn/certificates", {
        "sha256": fingerprint, "label": "smoke-node-cert",
        "not_before": (now - timedelta(minutes=1)).isoformat(),
        "not_after": (now + timedelta(hours=1)).isoformat(),
    }, key="cdn-smoke-certificate")
    assert certificate["sha256"] == fingerprint and certificate["hosts"] == []
    assert fingerprint in {item["sha256"] for item in staff.request("/admin/cdn/certificates")["items"]}

    # This simulated machine has no session or verified worker. A preview
    # can explain the blocker but must never schedule it or allow a drain.
    selection = dict(empty["input"], pools=[pool["id"]], certificate_sha256=fingerprint)
    plan = staff.request(target + "/preview", selection)
    assert plan["blockers"] and plan["replicas"] == 0
    staff.request(target + "/apply", dict(input=selection, digest=plan["digest"]), want=409)
    staff.request(target + "/drain", dict(revision=empty["revision"]), want=409)
    assert staff.request(target)["phase"] == "unconfigured"
    placement_body = {"machine_id": machine, "certificate_sha256": fingerprint,
                      "public_cache_ttl_seconds": 60, "denied_paths": ["/denied"]}
    placement = staff.request("/admin/cdn/sites/" + site + "/placement", placement_body,
                              method="PUT", headers={"If-Match": "0"}, key="cdn-smoke-placement")
    assert placement["machine_id"] == machine and placement["revision"] == "1"
    assert staff.request("/admin/cdn/sites/" + site + "/placement") == placement
    assert customer.request(base + "/" + site + "/deployment")["state"] == "pending"
    staff.request("/admin/cdn/sites/" + site + "/placement", placement_body, method="PUT",
                  headers={"If-Match": "0"}, key="cdn-smoke-stale", want=412)

    release = staff.request("/admin/cdn/machines/" + machine + "/releases", {
        "listen": "127.0.0.1:18443", "expires_in_seconds": 300,
    }, key="cdn-smoke-release")
    assert release["revision"] == "1" and release["pending"] is True and release["state"] == "pending"
    assert staff.request("/admin/cdn/machines/" + machine + "/releases") == release
    replicas = "/admin/cdn/sites/" + site + "/replicas"
    second_id = machine_operator.request("/admin/machines", {
        "name": "cdn-region-" + suffix, "fault_domain": "local-cdn-2", "forward_proxy": False,
    }, key="cdn-region-machine")["resource_id"]
    assert re.fullmatch(r'[a-f0-9]{32}', second_id)
    _dev_db_execute("UPDATE machines SET lifecycle='online',capabilities=JSON_ARRAY('cdn_https_v1') "
                    f"WHERE id=UNHEX('{second_id}')")
    replica = staff.request(replicas, dict(placement_body, machine_id=second_id,
                           listen="127.0.0.1:18444", expires_in_seconds=300), key="cdn-replica-add")
    assert replica["machine_id"] == second_id
    assert len(staff.request(replicas)["items"]) == 2
    for _ in range(2):
        result = staff.request(replicas + "/publish", {"expires_in_seconds": 300}, key="cdn-replica-pub")
        assert len(result["items"]) == 2 and all(r["revision"] == "2" for r in result["items"])
    print("OK  Two regional placements, fanout and idempotent publication")
    print("OK  CDN site, domain challenge, origin revisions, deployment and role isolation")
    return site
