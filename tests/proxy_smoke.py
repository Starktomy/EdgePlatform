"""Exercise operator-driven sing-box provisioning and a real VLESS connection."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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


def _vless_tcp_probe(listen_port, user_uuid, target_port):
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
        sock.sendall(header + request)
        raw = _read_all(sock)
    if len(raw) < 2 or raw[:2] != b"\x00\x00":
        raise AssertionError("VLESS worker did not return a success header")
    response = raw[2:]
    if b" 200 " not in response.split(b"\r\n", 1)[0] or not response.endswith(b"vless-smoke:/proxied"):
        raise AssertionError("VLESS tunnel did not reach the allowed echo origin")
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

        group_response = proxy_staff.request("/admin/proxy/groups", {
            "name": f"smoke-group-{suffix}", "region": "local", "endpoint_ids": [endpoint],
        }, key=f"proxy-group-{suffix}")
        group = group_response["resource_id"]
        groups = proxy_staff.request("/admin/proxy/groups")["items"]
        assert any(item["id"] == group and item["endpoint_ids"] == [endpoint] for item in groups)

        right = proxy_staff.request(
            f"/admin/proxy/entitlements/{grant['id']}/rights", {"group_id": group},
            key=f"proxy-right-{suffix}")
        assert right["status"] == "granted"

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

        config = _wait(lambda: public_get("/s/" + issued["value"]),
                       lambda value: any(item.get("server") == host for item in value.get("outbounds", [])),
                       "subscription rendering of ready VLESS endpoint", timeout=15)
        vless = next(item for item in config["outbounds"] if item.get("server") == host)
        assert vless["type"] == "vless" and vless["server_port"] == 443

        _vless_tcp_probe(listen_port, vless["uuid"], echo.server_port)

        def usage_total(path):
            page = customer.request(path) if path.startswith("/projects/") else proxy_staff.request(path)
            return sum(int(item["raw"]) for item in page.get("items", []))

        proxy_usage = _wait(
            lambda: usage_total(f"/projects/{customer.project}/proxy/usage"),
            lambda total: total > 0, "proxy usage delivered from sing-box worker", timeout=20)
        assert proxy_usage > 0
        assert usage_total(f"/projects/{customer.project}/usage") > 0
        assert usage_total("/admin/proxy/usage") > 0
        assert machine_operator.request(resource)["lifecycle"] == "online"
        machine_operator.request(resource + "/revocations", {"reason": "proxy smoke cleanup"},
                                 key=f"proxy-revoke-{suffix}")
        print("OK  VLESS subscription provisioning, real EdgeNode/EdgeProxy dispatch and TCP tunnel")
