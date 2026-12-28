"""Exercise the customer-facing CDN configuration API on the disposable stack."""
import secrets


def exercise_cdn(customer, other, grants, staff, finance):
    right, = [grant for grant in grants if grant["kind"] == "cdn"]
    base = f"/projects/{customer.project}/cdn/sites"
    suffix = secrets.token_hex(4)
    domain = f"site-{suffix}.example.test"
    second = f"alt-{suffix}.example.test"
    origin = {"scheme": "http", "host": "127.0.0.1", "port": 18090, "weight": 1}

    create = {"entitlement_id": right["id"], "domain": domain, "origins": [origin]}
    created = customer.request(base, create, key="cdn-site-create")
    site = created["site"]["id"]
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
    pool = staff.request("/admin/cdn/pools", {"name": "edge-cdn-" + suffix, "region": "local"},
                         key="cdn-pool-create")
    assert pool["name"] == "edge-cdn-" + suffix
    assert pool["id"] in {item["id"] for item in staff.request("/admin/cdn/pools")["items"]}
    assert site in {item["id"] for item in staff.request("/admin/cdn/sites")["items"]}
    print("OK  CDN site, domain challenge, origin revisions, pool and role isolation")
