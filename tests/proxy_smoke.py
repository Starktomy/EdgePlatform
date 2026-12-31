"""Exercise operator-driven sing-box provisioning and a real VLESS connection."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import secrets
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid

from forward_smoke import _stop, _wait


class _VLESSEcho(BaseHTTPRequestHandler):
    def do_GET(self):
        body = ("vless-smoke:" + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Observed-Source", self.client_address[0])
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def _free_loopback_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _read_all(sock):
    chunks = bytearray()
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        chunks.extend(chunk)
    return bytes(chunks)


def _vless_tcp_probe(listen_port, user_uuid, target_port, source="127.0.0.1", *, denied=False):
    """Open a raw VLESS TCP stream to the worker and fetch an HTTP response."""
    header = (
        b"\x00"
        + uuid.UUID(user_uuid).bytes
        + b"\x00"
        + b"\x01"
        + struct.pack("!H", target_port)
        + b"\x01"
        + socket.inet_aton("127.0.0.1")
    )
    request = (
        b"GET /proxied HTTP/1.1\r\nHost: 127.0.0.1:"
        + str(target_port).encode()
        + b"\r\nConnection: close\r\n\r\n"
    )
    with socket.create_connection(("127.0.0.1", listen_port), timeout=5) as sock:
        sock.settimeout(5)
        try:
            sock.sendall(header + request)
            raw = _read_all(sock)
        except ConnectionResetError:
            if denied:
                return
            raise
    if denied:
        assert not raw, "removed VLESS user still received a response"
        return
    if len(raw) < 2 or raw[:2] != b"\x00\x00":
        raise AssertionError("VLESS worker did not return a success header")
    response = raw[2:]
    if b" 200 " not in response.split(b"\r\n", 1)[0] or not response.endswith(b"vless-smoke:/proxied"):
        raise AssertionError("VLESS tunnel did not reach the allowed echo origin")
    assert b"X-Observed-Source: " + source.encode() + b"\r\n" in response
    return response


def exercise_proxy(directory, customer, grants, proxy_staff, machine_operator, public_get):
    if not (directory / "edge-node").exists() or not (directory / "edge-proxy").exists():
        raise AssertionError("development EdgeNode/EdgeProxy binaries are missing")
    subscription_grants = [grant for grant in grants if grant["kind"] == "subscription"]
    assert len(subscription_grants) >= 2
    grant = subscription_grants[-1]
    suffix = secrets.token_hex(4)

    with ExitStack() as stack:
        echo = ThreadingHTTPServer(("127.0.0.1", 0), _VLESSEcho)
        thread = threading.Thread(target=echo.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, timeout=3)
        stack.callback(echo.shutdown)
        target = f"127.0.0.1:{echo.server_port}"

        work = tempfile.TemporaryDirectory(prefix="edge-proxy-smoke-")
        stack.callback(work.cleanup)
        work_path = Path(work.name)

        machine = machine_operator.request("/admin/machines", {
            "name": f"proxy-smoke-{suffix}", "fault_domain": "local", "forward_proxy": False,
        }, key=f"proxy-machine-{suffix}")["resource_id"]
        resource = "/admin/machines/" + machine
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        enrolled = machine_operator.request(resource + "/enrollments",
                                            {"expires_at": expires}, key=f"proxy-enroll-{suffix}")
        token_path = work_path / "enroll-token"
        token_path.write_text(enrolled["value"])
        token_path.chmod(0o600)
        endpoints = [(directory / f"control-{index}.addr").read_text().strip() for index in (1, 2)]
        enrollment = subprocess.run([
            str(directory / "edge-node"), "enroll", "--ca", str(directory / "machine-ca.pem"),
            "--token-file", str(token_path), "--state", str(work_path / "node-state"),
            "--endpoints", ",".join(endpoints),
        ], capture_output=True, text=True, timeout=20)
        assert enrollment.returncode == 0 and enrollment.stdout.strip() == machine, enrollment.stderr
        token_path.unlink()

        proxy_state = work_path / "proxy-state"
        node_state = work_path / "node-state"
        proxy_state.mkdir(mode=0o700)
        settings = proxy_state / "proxy.json"
        settings.write_text(json.dumps(dict(version=1, allowed_sources=["127.0.0.2", "::1"])))
        settings.chmod(0o600)
        proxy = subprocess.Popen([str(directory / "edge-proxy"), "--state", str(proxy_state),
                                  "--allow-target", target], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        stack.callback(_stop, proxy)
        _wait(lambda: (proxy_state / "worker.sock").is_socket(), bool, "EdgeProxy socket")
        node = subprocess.Popen([str(directory / "edge-node"), "run", "--state", str(node_state),
                                 "--proxy-state", str(proxy_state)], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        stack.callback(_stop, node)
        online = _wait(lambda: machine_operator.request(resource),
                       lambda value: value["lifecycle"] == "online"
                       and "singbox_v1" in value.get("capabilities", []), "sing-box capability")
        assert "singbox_v1" in online["capabilities"]

        service_response = proxy_staff.request("/admin/proxy/services", {
            "name": f"vless-smoke-{suffix}", "protocol": "vless", "min_ready": 1,
            "template_id": secrets.token_hex(16), "link_transport": "tcp",
            "security_mode": "none",
        }, key=f"proxy-service-{suffix}")
        service = service_response["resource_id"]
        assert service in {item["id"] for item in proxy_staff.request("/admin/proxy/services")["items"]}

        listen_port = _free_loopback_port()
        host = "127.0.0.1"
        endpoint_response = proxy_staff.request("/admin/proxy/endpoints", {
            "service_id": service, "host": host, "port": 443, "machine_id": machine,
            "listen_address": "127.0.0.1", "listen_port": listen_port, "weight": 1,
        }, key=f"proxy-endpoint-{suffix}")
        endpoint = endpoint_response["resource_id"]
        endpoints = proxy_staff.request("/admin/proxy/endpoints")["items"]
        assert any(item["id"] == endpoint and item["listen_port"] == listen_port for item in endpoints)

        nodes = "/admin/proxy/nodes"
        proxy_node, = proxy_staff.request(nodes + "?machine_id=" + machine)["items"]
        assert proxy_node["endpoint_id"] == endpoint and proxy_node["listen_port"] == listen_port
        node_path = nodes + "/" + proxy_node["id"]
        edit = {k: proxy_node[k] for k in ("endpoint_revision", "listen_port", "weight", "enabled", "aliases")}
        edit["name"] = "updated-" + suffix
        # Never allow an unversioned edit or a move without an explicit target.
        proxy_staff.request(node_path, edit, method="PUT", want=428)
        proxy_staff.request(node_path + "/migrations", dict(action="prepare", revision=proxy_node["revision"],
                            endpoint_revision=proxy_node["endpoint_revision"]), want=400)
        group_response = proxy_staff.request("/admin/proxy/groups", {
            "name": f"smoke-group-{suffix}", "region": "local", "endpoint_ids": [endpoint],
        }, key=f"proxy-group-{suffix}")
        group = group_response["resource_id"]
        groups = proxy_staff.request("/admin/proxy/groups")["items"]
        assert any(item["id"] == group and item["endpoint_ids"] == [endpoint] for item in groups)

        directory_path = "/admin/proxy/entitlements"
        machine_operator.request(directory_path, want=403)
        proxy_staff.request(directory_path + "?search=invalid", want=400)
        candidates = proxy_staff.request(directory_path + "?search=" + customer.project)["items"]
        assert all(v["project_id"] == customer.project for v in candidates)
        match = next(v for v in candidates if v["id"] == grant["id"])
        assert set(match) == {"id", "project_id", "organization_id", "product", "valid_until"}
        assert proxy_staff.request(directory_path + "?search=" + grant["id"])["items"] == [match]
        rights = directory_path + "/" + grant["id"] + "/rights"
        machine_operator.request(rights, want=403)
        right = proxy_staff.request(rights, {"group_id": group}, key=f"proxy-right-{suffix}")
        assert right["status"] == "granted"
        assigned = proxy_staff.request(rights)["items"]
        assert len(assigned) == 1 and assigned[0]["group_id"] == group
        assert assigned[0]["id"] == right["resource_id"]

        issued = customer.request(
            f"/projects/{customer.project}/proxy/subscriptions", {
                "entitlement_id": grant["id"], "name": f"vless-smoke-{suffix}", "format": "sing-box",
            }, key=f"proxy-subscription-{suffix}")

        release = proxy_staff.request("/admin/proxy/machines/" + machine + "/releases",
                                      {"expires_in_seconds": 120}, key=f"proxy-release-{suffix}")
        assert release["state"] == "pending" and release["revision"] == "1"
        release = _wait(lambda: proxy_staff.request("/admin/proxy/machines/" + machine + "/releases"),
                        lambda value: value["state"] == "verified", "verified sing-box release", timeout=30)
        assert release["verified"] is True and release["pending"] is False

        quota = proxy_staff.request(directory_path + "/" + grant["id"] + "/quota")
        assert quota["entitlement_id"] == grant["id"] and quota["pool_key"] == "proxy_transfer"
        assert int(quota["entitlement_reserved_units"]) <= int(quota["reserved_units"])
        assert int(quota["available_units"]) == max(0, int(quota["limit_units"]) -
                                                    int(quota["consumed_units"]) - int(quota["reserved_units"]))
        config = _wait(lambda: public_get("/s/" + issued["value"]),
                       lambda value: any(item.get("server") == host for item in value.get("outbounds", [])),
                       "subscription rendering of ready VLESS endpoint", timeout=15)
        vless = next(item for item in config["outbounds"] if item.get("server") == host)
        assert vless["type"] == "vless" and vless["server_port"] == 443

        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port)

        policy_path = f"/projects/{customer.project}/proxy/subscriptions/{issued['id']}/access-policy"
        restricted_policy = dict(max_connections=1, max_devices=1, rate_bps='8000000',
                                 sources=['203.0.113.9/24'])

        def subscription_machine():
            return next(row for row in proxy_staff.request('/admin/proxy/machines')['items'] if row['id'] == machine)

        before_policy = subscription_machine()
        customer.request(policy_path, restricted_policy, method='PUT', want=428)
        saved_policy = customer.request(policy_path, restricted_policy, method='PUT', key='subscription-policy',
                                        headers={'If-Match': '"0"'})
        assert saved_policy['revision'] == '1' and saved_policy['sources'] == ['203.0.113.0/24']
        assert customer.request(policy_path, restricted_policy, method='PUT', key='subscription-policy',
                                headers={'If-Match': '"0"'}) == saved_policy
        customer.request(policy_path, restricted_policy, method='PUT', key='subscription-policy-stale',
                         headers={'If-Match': '"0"'}, want=412)

        _wait(subscription_machine, lambda row: row['ready'] and
              int(row['desired_revision']) > int(before_policy['desired_revision']),
              'subscription source policy receipt', timeout=25)
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port, denied=True)
        cleared_policy = dict(max_connections=0, max_devices=0, rate_bps='0', sources=[])
        cleared = customer.request(policy_path, cleared_policy, method='PUT', key='subscription-policy-clear',
                                   headers={'If-Match': '"1"'})
        assert cleared['revision'] == '2' and cleared['sources'] == []
        _wait(subscription_machine, lambda row: row['ready'] and
              row['active_revision'] == row['desired_revision'],
              'cleared subscription policy receipt', timeout=25)
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port)

        pools = '/admin/proxy/egress-pools'
        machines = '/admin/proxy/machines'
        machine_operator.request(pools, want=403)
        machine_operator.request(machines, want=403)
        spec = dict(name='Local sources', region='local', exclusive_ip=False)
        proxy_staff.request(pools, dict(spec, exclusive_ip=True), want=400)
        pool = proxy_staff.request(pools, spec, key='pool')['resource_id']
        assert pool == proxy_staff.request(pools, spec, key='pool')['resource_id']
        members = pools + '/' + pool + '/members'
        pair = dict(machine_id=machine, ipv4='127.0.0.2', ipv6='::1')
        member = proxy_staff.request(members, pair)['resource_id']
        assert proxy_staff.request(members)['items'] == [dict(pair, id=member)]
        assert any(row['id'] == pool and row['members'] == 1 for row in proxy_staff.request(pools)['items'])

        def binding():
            return next(row for row in proxy_staff.request(machines)['items'] if row['id'] == machine)

        saved = binding()
        assert not saved.get('pool_id') and saved['ready']
        path = machines + '/' + machine + '/egress'
        match = {'If-Match': '"' + saved['revision'] + '"'}
        selection = dict(member_id=member)
        proxy_staff.request(path, selection, method='PUT', want=428)
        for _ in range(2):
            proxy_staff.request(path, selection, method='PUT', headers=match, key='select')
        proxy_staff.request(path, dict(member_id=''), method='PUT', headers=match, want=412)
        remove = {'method': 'DELETE', 'headers': {'If-Match': '*'}}
        proxy_staff.request(members + '/' + member, want=409, **remove)
        applied = _wait(binding, lambda value: value['ready'] and value.get('pool_id') == pool,
                        'applied source pair', timeout=25)
        assert int(applied['active_revision']) > int(saved['active_revision'])
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port, '127.0.0.2')
        # This source is absent from the host allowlist. Keep the prior
        # verified runtime serving until an explicitly authorized rollback.
        denied = proxy_staff.request(pools, dict(spec, name='Not allowed'))['resource_id']
        denied_members = pools + '/' + denied + '/members'
        denied_id = proxy_staff.request(denied_members, dict(machine_id=machine, ipv4='127.0.0.3'))['resource_id']
        proxy_staff.request(path, dict(member_id=denied_id), method='PUT',
                            headers={'If-Match': '"' + applied['revision'] + '"'})
        rejected = _wait(binding, lambda value: value['rejected'], 'host approval rejection')
        assert not rejected['ready'] and rejected['active_revision'] == applied['active_revision']
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port, '127.0.0.2')
        proxy_staff.request(path, dict(member_id=''), method='PUT',
                            headers={'If-Match': '"' + rejected['revision'] + '"'})
        _wait(binding, lambda value: value['ready'] and not value.get('pool_id'), 'default egress')
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port)
        proxy_staff.request(denied_members + '/' + denied_id, **remove)
        proxy_staff.request(pools + '/' + denied, **remove)
        proxy_staff.request(pools + '/' + pool, want=409, **remove)
        proxy_staff.request(members + '/' + member, **remove)
        proxy_staff.request(pools + '/' + pool, **remove)
        assert all(row['id'] != pool for row in proxy_staff.request(pools)['items'])
        print('OK  Managed proxy source pair, verified EdgeNode switch and observed origin address after rollback')

        def usage_total(path):
            page = customer.request(path) if path.startswith("/projects/") else proxy_staff.request(path)
            return sum(int(item["raw"]) for item in page.get("items", []))

        proxy_usage = _wait(
            lambda: usage_total(f"/projects/{customer.project}/proxy/usage"),
            lambda total: total > 0, "proxy usage delivered from sing-box worker", timeout=20)
        assert proxy_usage > 0
        assert usage_total(f"/projects/{customer.project}/usage") > 0
        assert usage_total("/admin/proxy/usage") > 0
        withdrawal = rights + "/" + right["resource_id"]
        machine_operator.request(withdrawal, want=403, **remove)
        proxy_staff.request(withdrawal, method="DELETE", want=428)
        before = binding()
        for _ in range(2):
            proxy_staff.request(withdrawal, key="withdraw", **remove)
        assert proxy_staff.request(rights)["items"] == []
        public_get("/s/" + issued["value"], want=409)
        _wait(binding, lambda row: row["ready"] and int(row["active_revision"]) > int(before["active_revision"]),
              "revocation snapshot", timeout=25)
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port, denied=True)
        again = proxy_staff.request(rights, {"group_id": group}, key="regrant")
        assert again["resource_id"] != right["resource_id"]
        proxy_staff.request(withdrawal, key="withdraw", **remove)
        proxy_staff.request(withdrawal, key="withdraw-stale", want=404, **remove)
        _wait(binding, lambda row: row["ready"], "new group authorization", timeout=25)
        assert public_get("/s/" + issued["value"])["outbounds"][0]["type"] == "vless"
        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port)
        print("OK  Proxy entitlement lookup, withdrawal, verified node update and safe replacement")
        assert machine_operator.request(resource)["lifecycle"] == "online"
        machine_operator.request(resource + "/revocations", {"reason": "proxy smoke cleanup"},
                                 key=f"proxy-revoke-{suffix}")
        print("OK  VLESS subscription provisioning, real EdgeNode/EdgeProxy dispatch and TCP tunnel")
