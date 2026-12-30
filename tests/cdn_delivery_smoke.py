"""Optional end-to-end CDN delivery through the real control plane and Rust worker."""
import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
from time import monotonic, sleep

from cdn_service_smoke import _dev_db_execute
from cdn_smoke import ORIGIN_IP, isolated_origin, provision, quic_origin


def _wait_for(label, read, done, timeout=30):
    deadline = monotonic() + timeout
    last = None
    while monotonic() < deadline:
        last = read()
        if done(last):
            return last
        sleep(0.15)
    raise AssertionError(f"timed out waiting for {label}: {last!r}")


def _stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def _free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _live_control_endpoint(directory):
    addresses = [(directory / f"control-{i}.addr").read_text().strip() for i in (1, 2)]
    deadline = monotonic() + 8
    while monotonic() < deadline:
        for address in addresses:
            host, port = address.rsplit(":", 1)
            try:
                with socket.create_connection((host, int(port)), timeout=0.25):
                    return address
            except OSError:
                pass
        sleep(0.1)
    raise AssertionError("no live local control endpoint")


def _origin(stack, label):
    server = isolated_origin()
    server.label = label
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def close():
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    stack.callback(close)
    return server


class _RustWorker:
    def __init__(self, state, machine, port, origins, ca):
        self.ca = ca
        self.state = state
        self.machine = machine
        self.port = port
        self.origins = origins
        self.process = None

    def start(self):
        assert self.process is None
        args = [
            os.environ["EDGE_CDN_BIN"], "--state", str(self.state),
            "--machine", self.machine, "--http3", "--listen", f"127.0.0.1:{self.port}",
            "--cache-dir", str(self.state / "cache"), "--cache-bytes", str(1024 * 1024),
        ]
        for origin in self.origins:
            args.extend(["--allow-origin", f"{ORIGIN_IP}:{origin.server_port}"])
        self.process = subprocess.Popen(args, env=dict(os.environ, SSL_CERT_FILE=str(self.ca)))
        deadline = monotonic() + 10
        while monotonic() < deadline:
            assert self.process.poll() is None, "edge-cdn exited during startup"
            if (self.state / "worker.sock").exists():
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.25):
                        return
                except OSError:
                    pass
            sleep(0.05)
        _stop(self.process)
        self.process = None
        raise AssertionError("edge-cdn did not open its listener")

    def stop(self):
        _stop(self.process)
        self.process = None

    def restart(self):
        self.stop()
        self.start()


def _curl(cert, domain, port, *, path="/", expect_ok=True, anonymous=False,
          data=None, headers=(), http2=False, source=None):
    command = [
        "curl", "--noproxy", "*", "--http2" if http2 else "--http1.1", "--silent", "--show-error", "--include",
        "--max-time", "5", "--cacert", str(cert),
        "--resolve", f"{domain}:{port}:127.0.0.1", f"https://{domain}:{port}{path}",
    ]
    if source:
        command.extend(["--interface", source])
    if anonymous:
        # Match the anonymous Accept: */* variant warmed by the node.
        command.extend(["--header", "User-Agent:"])
    if data is not None:
        command.extend(["--data-binary", "@-"])
    for header in headers:
        command.extend(["--header", header])
    result = subprocess.run(command, input=data, capture_output=True, timeout=10)
    if not expect_ok:
        assert result.returncode != 0, "disabled site still accepted TLS"
        return result
    assert result.returncode == 0, (result.returncode, result.stderr)
    head, body = result.stdout.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    if http2:
        assert lines[0].startswith(b"HTTP/2 "), lines[0]
    status = int(lines[0].split()[1])
    cache = None
    for line in lines[1:]:
        if line.lower().startswith(b"x-edge-cache:"):
            cache = line.split(b":", 1)[1].strip().lower()
    return status, body, cache


def _exercise_waf(cert, domain, port, customer, site, staff, admin, policy):
    def call(path, **kwargs):
        return _curl(cert, domain, port, path=path, **kwargs)

    for h2 in (False, True):
        result = call("/listing", http2=h2)
        assert result[0] == 403 and b"Index of" not in result[1] and result[2] != b"hit", result
    assert call("/limited")[0] == 200
    assert call("/limited", headers=["X-Forwarded-For: 192.0.2.99"])[0] == 429
    assert call("/puzzle", anonymous=True)[0] == 200
    status, page, _ = call("/puzzle")
    verify = "/.well-known/edge-waf/verify"
    assert status == 403 and b"<svg" in page and verify.encode() in page
    assert call(verify, data=b"0" * 48 + b"=99999")[0] == 403
    assert call("/puzzle", data=b"write")[0] == 403
    assert call("/search?q=union+select")[0] == 403
    assert call("/search?q=%3Cscript%3E")[0] == 403

    headers = ["Content-Type: application/json", "Cookie: keep=yes; __Host-EdgeClearance=invalid"]
    body = b' { "user": {"id": 41}, "note": "sensitive-test-marker" }\n'
    for http2 in (False, True):
        def post(data, extra=()):
            return call("/echo", data=data, headers=headers + list(extra), http2=http2)
        assert post(body)[:2] == (200, body)
        maximum = body.ljust(65536)
        assert post(maximum)[:2] == (200, maximum)
        assert post(b'{"user":{"id":42}}')[0] == 403
        assert post(b'{"note":"blocked-marker"}')[0] == 403
        assert post(br'{"note":"\u003cscript\u003e"}')[0] == 403
        assert post(b'{"user":{"id":42,"id":41}}')[0] == 400
        assert post(body, ["Content-Encoding: gzip"])[0] == 415
        assert post(maximum + b" ")[0] == 413
    print("OK  Pingora HTTP/1.1 and HTTP/2 preserve inspected bodies through 64 KiB and enforce JSON, rules and limits")

    events = _wait_for("WAF events", lambda: customer.request(site + "/waf-events?limit=100")["items"],
                       lambda rows: sum(x["decision"] == "reject_body" for x in rows) == 6)
    assert all(row["policy_id"] == policy and "?" not in row["path"] for row in events)
    assert "sensitive-test-marker" not in str(events)
    assert events == staff.request(admin + "/waf-events?limit=100")["items"]
    stats = customer.request(site + "/waf-stats?limit=100")["items"]
    assert stats == staff.request(admin + "/waf-stats?limit=100")["items"]
    counts = {(row["priority"], row["decision"]): int(row["hits"]) for row in stats}
    for k, count in {(2, "rate_limit"): 1, (3, "challenge"): 2, (4, "observe"): 4,
                     (4, "uninspected"): 6, (5, "block"): 4, (5, "reject_body"): 6,
                     (6, "block"): 1, (7, "block"): 3, (8, "block"): 2}.items():
        assert counts.get(k) == count, counts
    print("OK  Site WAF events and 24h rule statistics agree across customer and staff APIs")
    import cdn_http3
    asyncio.run(cdn_http3.waf(cert, domain, port))
    logs = _wait_for("QUIC access log", lambda: customer.request(site + "/access-logs")["items"],
                     lambda rows: any(row["path"] == "/quic-logged" for row in rows))
    row, = [row for row in logs if row["path"] == "/quic-logged"]
    assert row["status"] == 200 and int(row["delivered_bytes"]) == len(b"alpha/quic-logged?omit=sensitive")
    assert "omit=sensitive" not in str(logs)


def _create_site(customer, grants, origin_port, suffix):
    right, = [grant for grant in grants if grant["kind"] == "cdn" and grant["state"] == "active"]
    base = f"/projects/{customer.project}/cdn/sites"
    domain = f"delivery-{suffix}.test"
    origin = {
        "scheme": "http", "host": ORIGIN_IP, "host_header": "origin.test",
        "port": origin_port, "weight": 1,
    }
    created = customer.request(base, {
        "entitlement_id": right["id"], "domain": domain, "origins": [origin],
    }, key=f"cdn-delivery-create-{suffix}")
    site = created["site"]["id"]
    claim = created["challenge"]["claim_id"]
    assert created["challenge"]["record_name"] == "_edge-challenge." + domain

    # This disposable smoke has no authoritative DNS zone. Mark the exact
    # challenge verified in the test database, then let the real API verify it.
    _dev_db_execute(
        "UPDATE domain_claims SET verified_at=UTC_TIMESTAMP(6) "
        f"WHERE canonical_name='{domain}' AND released_at IS NULL"
    )
    verified = customer.request(
        base + "/" + site + "/verifications", {"claim_id": claim},
        key=f"cdn-delivery-verify-{suffix}",
    )
    assert verified["verified"] is True and verified["state"] == "verified"
    detail = customer.request(base + "/" + site)
    assert detail["state"] == "configured" and detail["origins"] == [origin]
    return base, site, domain, detail


def _enroll_node(directory, operator, work, suffix):
    machine = operator.request("/admin/machines", {
        "name": "cdn-delivery-" + suffix, "fault_domain": "local-cdn", "forward_proxy": False,
    }, key=f"cdn-delivery-machine-{suffix}")["resource_id"]
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    issued = operator.request(
        "/admin/machines/" + machine + "/enrollments", {"expires_at": expires.isoformat()},
        key=f"cdn-delivery-enroll-{suffix}",
    )
    assert issued["id"] == machine
    token = work / "enroll-token"
    token.write_text(issued["value"])
    token.chmod(0o600)
    enrollment = subprocess.run([
        str(directory / "edge-node"), "enroll", "--ca", str(directory / "machine-ca.pem"),
        "--token-file", str(token), "--state", str(work / "node-state"),
        "--endpoints", _live_control_endpoint(directory),
    ], capture_output=True, text=True, timeout=20)
    token.unlink()
    assert enrollment.returncode == 0, enrollment.stderr
    assert enrollment.stdout.strip() == machine
    return machine


def _publish(cdn_staff, machine, listen, key, *, revision, renew=False, memory=1, disk=1, expect_error=False):
    limits = {"memory_mib": memory, "disk_mib": disk}
    initial = cdn_staff.request(
        f"/admin/cdn/machines/{machine}/releases",
        {"listen": listen, "expires_in_seconds": 300, "auto_renew": renew, "cache_limits": limits}, key=key,
    )
    assert initial["revision"] == str(revision) and initial["auto_renew"] is renew, initial
    release = _wait_for(
        "CDN release receipt",
        lambda: cdn_staff.request(f"/admin/cdn/machines/{machine}/releases"),
        lambda value: not value["pending"] and value["revision"] == str(revision),
    )
    assert release["cache_limits"] == limits and release["listen"] == listen, release
    assert release.get("renew_seconds", 0) == (300 if renew else 0)
    if expect_error:
        assert release["state"] == "failed" and release["error_code"] and not release["verified"], release
        return release
    assert release["state"] == "verified" and release["verified"] and not release["expired"], release
    assert not release.get("error_code"), release
    return release


def exercise_cdn_delivery(directory, customer, grants, cdn_staff, machine_operator, security_admin):
    """Deliver a customer CDN site through EdgeAPI, EdgeNode and Rust HTTPS."""
    if not os.environ.get("EDGE_CDN_BIN"):
        return
    suffix = secrets.token_hex(4)
    with ExitStack() as stack:
        alpha = _origin(stack, "alpha")
        beta = _origin(stack, "beta")
        base, site, domain, detail = _create_site(customer, grants, alpha.server_port, suffix)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="edge-cdn-delivery-")))
        machine = _enroll_node(directory, machine_operator, work, suffix)

        listen_port = _free_port()
        listen = f"127.0.0.1:{listen_port}"
        cdn_state = work / "cdn-state"
        cdn_state.mkdir(mode=0o700)
        cdn_state.chmod(0o700)
        certs = cdn_state / "certs"
        certs.mkdir(mode=0o700)
        certs.chmod(0o700)
        fingerprint = provision(certs, domain)
        cert = certs / (fingerprint + ".crt")
        assert cert.stat().st_mode & 0o777 == 0o600
        assert (certs / (fingerprint + ".key")).stat().st_mode & 0o777 == 0o600

        upstream_key = provision(work, "origin.test")
        quic = quic_origin(work, upstream_key, beta.server_port)
        stack.callback(_stop, quic)
        rust = _RustWorker(cdn_state, machine, listen_port, [alpha, beta], work / (upstream_key + ".crt"))
        stack.callback(rust.stop)
        rust.start()
        node = subprocess.Popen([
            str(directory / "edge-node"), "run", "--state", str(work / "node-state"),
            "--cdn-state", str(cdn_state),
        ])
        stack.callback(_stop, node)

        def node_state():
            assert node.poll() is None, "edge-node exited before CDN delivery"
            return machine_operator.request("/admin/machines/" + machine)

        online = _wait_for(
            "EdgeNode CDN capability",
            node_state,
            lambda value: value["lifecycle"] == "online" and "cdn_https_v1" in value.get("capabilities", []),
        )
        assert "telemetry_v1" in online["capabilities"]
        assert machine in {
            item["id"] for item in cdn_staff.request("/admin/cdn/machines?limit=100")["items"]
        }

        now = datetime.now(timezone.utc)
        certificate = cdn_staff.request("/admin/cdn/certificates", {
            "sha256": fingerprint, "label": "delivery-preprovisioned",
            "not_before": (now - timedelta(minutes=5)).isoformat(),
            "not_after": (now + timedelta(hours=20)).isoformat(),
        }, key=f"cdn-delivery-cert-{suffix}")
        assert certificate["sha256"] == fingerprint

        site_path = base + "/" + site
        admin_site = "/admin/cdn/sites/" + site
        policy = cdn_staff.request("/admin/cdn/waf-templates", {
            "name": "delivery-" + suffix, "mode": "enforce",
            "rules": [
                {"priority": 1, "kind": "path_prefix", "expression": "/private", "action": "block"},
                {"priority": 2, "kind": "path_prefix", "expression": "/limited", "action": "block",
                 "rate_limit": {"requests": 1, "window_seconds": 60}},
                {"priority": 3, "kind": "all", "action": "challenge", "conditions": [
                    {"kind": "bot", "expression": "automated"},
                    {"kind": "path_prefix", "expression": "/puzzle"}]},
                {"priority": 4, "kind": "all", "action": "log", "conditions": [
                    {"kind": "method", "expression": "POST"},
                    {"kind": "body_contains", "expression": "sensitive-test-marker"}]},
                {"priority": 5, "kind": "any", "action": "block", "conditions": [
                    {"kind": "json_pair", "expression": "/user/id=42"},
                    {"kind": "body_contains", "expression": "blocked-marker"}]},
                {"priority": 6, "kind": "managed", "expression": "sqli-v1", "action": "block"},
                {"priority": 7, "kind": "managed", "expression": "xss-v1", "action": "block"},
                {"priority": 8, "kind": "managed", "expression": "crs-v4-pl1", "action": "block"},
            ],
        }, key=f"cdn-waf-policy-{suffix}")
        binding = customer.request(site_path + "/waf", {
            "policy_id": policy["id"], "mode": "enforce",
        }, method="PUT", headers={"If-Match": detail["revision"]}, key=f"cdn-waf-bind-{suffix}")
        detail = customer.request(site_path)
        assert detail["revision"] == binding["revision"]
        for client, prefix in ((customer, site_path), (cdn_staff, admin_site)):
            active = client.request(prefix + "/waf")
            assert active["policy_id"] == policy["id"] and active["mode"] == "enforce"
        placement = cdn_staff.request(admin_site + "/placement", {
            "machine_id": machine, "certificate_sha256": fingerprint,
            "public_cache_ttl_seconds": 60, "denied_paths": ["/denied"],
        }, method="PUT", headers={"If-Match": "0"}, key=f"cdn-delivery-placement-{suffix}")
        assert placement["machine_id"] == machine
        assert customer.request(site_path + "/deployment")["state"] == "pending"

        first = _publish(cdn_staff, machine, listen, f"cdn-delivery-release-1-{suffix}", revision=1, memory=0)
        deployment = customer.request(site_path + "/deployment")
        assert deployment["state"] == "verified" and deployment["release_revision"] == first["revision"]
        assert _curl(cert, domain, listen_port) == (200, b"alpha/", b"miss")
        assert _curl(cert, domain, listen_port) == (200, b"alpha/", b"hit")

        epoch = int(node_state()["session_epoch"])
        _stop(node)
        assert rust.process.poll() is None
        assert _curl(cert, domain, listen_port) == (200, b"alpha/", b"hit")
        assert _curl(cert, domain, listen_port, path="/offline") == (200, b"alpha/offline", b"miss")
        assert _curl(cert, domain, listen_port, path="/private")[0] == 403
        node = subprocess.Popen(node.args)
        stack.callback(_stop, node)
        _wait_for("new CDN control session", node_state, lambda value:
                  value["lifecycle"] == "online" and int(value["session_epoch"]) > epoch)
        assert _curl(cert, domain, listen_port, path="/offline") == (200, b"alpha/offline", b"hit")
        print("OK  Pingora kept serving cached and fresh HTTPS requests and enforcing WAF across EdgeNode restart")

        assert _curl(cert, domain, listen_port, path="/private")[0] == 403
        assert _curl(cert, domain, listen_port, path="/pr%69vate")[0] == 403
        assert _curl(cert, domain, listen_port, path="/de%6Eied")[0] == 403
        assert _curl(cert, domain, listen_port, path="/al%6Cowed")[0] == 200
        assert _curl(cert, domain, listen_port, path="/al%6Cowed")[2] == b"hit"
        print("OK  WAF template and site binding block plain and encoded paths on Pingora")
        rust.restart()
        assert rust.process.poll() is None
        assert _curl(cert, domain, listen_port) == (200, b"alpha/", b"hit")

        def features():
            return next((set(row["features"]) for row in node_state().get("modules", [])
                         if row["module"] == "cdn" and row["ready"]), set())
        _wait_for("disk-only cache and QUIC", features, lambda value:
                  {"http2", "http3", "cache_disk"} <= value and "cache_memory" not in value)
        assert _curl(cert, domain, listen_port, path="/other") == (200, b"alpha/other", b"miss")
        def metrics():
            return next((row.get("cdn_cache", {}) for row in node_state().get("modules", [])
                         if row["module"] == "cdn" and row["ready"]), {})
        sample = _wait_for("real CDN cache counters", metrics, lambda c:
                           c.get("disk_hits", 0) >= 1 and c["misses"] >= 1 and c["disk_writes"] >= 1)
        assert sample["memory_bytes"] == sample["memory_limit"] == 0
        assert 0 < sample["disk_bytes"] <= sample["disk_limit"] == 1 << 20
        expected_units = {"cdn_request": "requests", "cdn_delivery": "bytes",
                          "cdn_bandwidth_sample": "bytes_per_second"}
        _wait_for("CDN delivery metering",
                  lambda: customer.request(f"/projects/{customer.project}/usage")["items"],
                  lambda items: all(any(row["metric"] == metric and row["unit"] == unit
                                        and int(row["raw"]) > 0 for row in items)
                                    for metric, unit in expected_units.items()))
        print("OK  HTTPS traffic produces requests, delivered bytes and bandwidth samples")
        purge_key = f"cdn-targeted-{suffix}"
        def purge():
            return customer.request(site_path + "/purges", {"paths": ["/", "/allowed"]}, key=purge_key)
        job = purge()
        completed = _wait_for("all purge receipts", purge, lambda result: result["state"] == "completed")
        assert completed["id"] == job["id"]
        assert _curl(cert, domain, listen_port, path="/al%6Cowed")[2] == b"miss"
        assert _curl(cert, domain, listen_port, path="/other") == (200, b"alpha/other", b"hit")
        assert _curl(cert, domain, listen_port) == (200, b"alpha/", b"miss")
        assert _curl(cert, domain, listen_port) == (200, b"alpha/", b"hit")
        rust.restart()
        assert _curl(cert, domain, listen_port, path="/other")[2] == b"hit"
        print("OK  Targeted purge preserves unrelated cache entries across restart")
        def prefetch():
            return customer.request(site_path + "/prefetches", {"paths": ["/warm"]},
                                    key=f"cdn-warm-{suffix}", want=202)

        job = prefetch()
        completed = _wait_for("prefetch receipt", prefetch, lambda result: result["state"] in ("completed", "failed"))
        assert completed["id"] == job["id"] and completed["state"] == "completed", completed
        assert _curl(cert, domain, listen_port, path="/warm", anonymous=True) == (200, b"alpha/warm", b"hit")
        logs = _wait_for("authenticated client access log",
                         lambda: customer.request(site_path + "/access-logs")["items"],
                         lambda items: any(row["path"] == "/warm" for row in items))
        warm = [row for row in logs if row["path"] == "/warm"]
        assert len(warm) == 1 and warm[0]["cache"] == "HIT" and warm[0]["status"] == 200, warm
        assert warm[0] in cdn_staff.request(admin_site + "/access-logs")["items"]
        assert _curl(cert, domain, listen_port, path="/uncached", headers=["Cookie: session=test"],
                     http2=True) == (200, b"alpha/uncached", b"bypass")
        logs = _wait_for("uncached request log", lambda: customer.request(site_path + "/access-logs")["items"],
                         lambda items: any(row["path"] == "/uncached" for row in items))
        assert [row["cache"] for row in logs if row["path"] == "/uncached"] == ["BYPASS"]
        print("OK  Customer prefetch warms the first hit and both sites report only the external request")
        _exercise_waf(cert, domain, listen_port, customer, site_path, cdn_staff, admin_site, policy["id"])
        # Both addresses are assigned by cdn_netns.sh on an isolated veth.
        admin = security_admin()
        sec = "/admin/security"
        def change(**fields):
            current = admin.request(sec)
            return admin.request(sec, dict(reason="isolated delivery test", **fields),
                                 headers={"If-Match": '"' + current["revision"] + '"'})
        info = admin.request(sec)
        assert "security_v1" in online["capabilities"]
        hit = next(x for x in info["waf"] if x["priority"] == 8 and x["machine"] == machine)
        assert hit["crs_phase"] == 4 and hit["crs_rule_ids"]
        change(operation="review", id=hit["id"], priority=8)
        assert any(x["review"] for x in admin.request(sec)["waf"] if x["id"] == hit["id"])
        change(operation="unreview", id=hit["id"], priority=8)
        def from_veth():
            return _curl(cert, domain, listen_port, path="/warm", source="93.184.216.1", http2=True)[0]
        assert from_veth() == 200
        decision = change(operation="deny", source="93.184.216.1/32", machines=[machine], services=["cdn"], ttl=120)
        _wait_for("signed CDN filter", from_veth, lambda status: status == 403)
        assert _curl(cert, domain, listen_port, path="/warm")[0] == 200
        def receipt():
            row = next(x for x in admin.request(sec)["machines"] if x["id"] == machine)
            return row["report"] or {}
        _wait_for("security receipt", receipt, lambda r: r.get("revision") == decision["revision"] and r["cdn"] == "ready", timeout=40)
        change(operation="revoke", id=decision["id"])
        _wait_for("CDN withdrawal", from_veth, lambda status: status == 200)
        admin.logout()
        print("OK  Signed security filters reach HTTP/2, report adoption and withdraw without restarting the worker")
        changed_origin = {
            "scheme": "http", "host": ORIGIN_IP, "host_header": "origin.test",
            "port": beta.server_port, "weight": 1,
        }
        changed = customer.request(site_path + "/origins", {"origins": [changed_origin]}, method="PUT",
                                   headers={"If-Match": detail["revision"]},
                                   key=f"cdn-delivery-origin-{suffix}")
        assert int(changed["revision"]) > int(detail["revision"])
        published = _publish(cdn_staff, machine, listen, f"cdn-delivery-release-4-{suffix}", revision=4, renew=True)
        assert customer.request(site_path + "/deployment")["state"] == "verified"
        assert _curl(cert, domain, listen_port) == (200, b"beta/", b"miss")
        assert _curl(cert, domain, listen_port) == (200, b"beta/", b"hit")

        # Advance the scheduler only. Dispatch, HTTPS checks and the receipt
        # all run through the live control stream and the Rust process.
        _dev_db_execute("UPDATE cdn_releases SET renew_at=UTC_TIMESTAMP(6) "
                        f"WHERE machine_id=UNHEX('{machine}') AND revision=4")
        renewed = _wait_for(
            "automatic lease renewal",
            lambda: cdn_staff.request(f"/admin/cdn/machines/{machine}/releases"),
            lambda status: status["revision"] == "5" and status["verified"],
        )
        assert renewed["cache_limits"] == {"memory_mib": 1, "disk_mib": 1}
        _wait_for("both cache tiers", features, lambda value: {"cache_memory", "cache_disk"} <= value)
        assert renewed["auto_renew"] and renewed["expires_at"] > published["expires_at"]
        assert _curl(cert, domain, listen_port) == (200, b"beta/", b"hit")
        print("OK  Verified CDN lease renews through EdgeNode and preserves the cached object")

        _publish(cdn_staff, machine, listen, f"cdn-over-budget-{suffix}", revision=6, disk=2, expect_error=True)
        assert _curl(cert, domain, listen_port) == (200, b"beta/", b"hit")
        _publish(cdn_staff, machine, listen, f"cdn-no-cache-{suffix}", revision=7, memory=0, disk=0)
        assert _curl(cert, domain, listen_port) == (200, b"beta/", b"bypass")
        assert not list((cdn_state / "cache").glob("*.cache"))
        _wait_for("disabled cache counters", metrics, lambda c:
                  bool(c) and c["memory_limit"] == c["disk_limit"] == c["disk_bytes"] == 0)
        rust.restart()
        assert _curl(cert, domain, listen_port, http2=True) == (200, b"beta/", b"bypass")
        print("OK  Rejected an oversized machine budget and persisted both disabled cache tiers across restart")
        # Switch only the transport on the same IP and port. This exercises
        # SQL snapshots, leased releases, CRS and the actual QUIC connection.
        detail = customer.request(site_path)
        h3 = dict(changed_origin, scheme="h3", tls_name="origin.test")
        customer.request(site_path + "/origins", {"origins": [h3]}, method="PUT",
                         headers={"If-Match": detail["revision"]}, key=f"cdn-origin-h3-{suffix}")
        _publish(cdn_staff, machine, listen, f"cdn-release-quic-{suffix}", revision=8)
        assert "origin_http3" in features()
        assert _curl(cert, domain, listen_port, http2=True) == (200, b"quic/", b"miss")
        assert _curl(cert, domain, listen_port) == (200, b"quic/", b"hit")
        assert _curl(cert, domain, listen_port, path="/listing")[0] == 403
        assert _curl(cert, domain, listen_port, path="/oversized")[0] == 413
        data = b'{"user":{"id":41}}'.ljust(65536)
        assert _curl(cert, domain, listen_port, path="/echo", data=data, http2=True,
                     headers=["Content-Type: application/json"])[:2] == (200, data)
        print("OK  Signed h3 site revisions enforce CRS before returning the origin response")

        detail = customer.request(site_path)
        customer.request(site_path, {"enabled": False}, method="PATCH",
                         headers={"If-Match": detail["revision"]},
                         key=f"cdn-delivery-disable-{suffix}")
        _publish(cdn_staff, machine, listen, f"cdn-delivery-release-9-{suffix}", revision=9)
        assert customer.request(site_path + "/deployment")["state"] == "disabled"
        assert rust.process.poll() is None
        _curl(cert, domain, listen_port, expect_ok=False)
        print("OK  CDN customer site reaches Rust HTTPS through real EdgeNode control and release receipts")
