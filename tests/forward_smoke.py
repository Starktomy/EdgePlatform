"""Exercise the paid local HTTP/SOCKS5 forward-proxy service."""
from base64 import b64encode
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection, HTTPResponse, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
from time import monotonic, sleep


class _Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Proxy-Authorization'):
            self.send_error(400)
            return
        body = ('forward-smoke:' + self.path).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def _wait(read, condition, label, timeout=25):
    end = monotonic() + timeout
    while monotonic() < end:
        value = read()
        if condition(value):
            return value
        sleep(.1)
    # Never include returned data in the failure, even for a malformed reply.
    raise AssertionError('timed out waiting for ' + label)


def _address(proxy):
    host, port = proxy.rsplit(':', 1)
    assert host == '127.0.0.1'
    return host, int(port)


def _http(login, password, target):
    conn = HTTPConnection(*_address(login['http_address']), timeout=5)
    try:
        auth = b64encode((login['username'] + ':' + password).encode()).decode('ascii')
        # HTTPConnection derives Host from the absolute URI.
        conn.request('GET', 'http://' + target + '/via-http',
                     headers={'Proxy-Authorization': 'Basic ' + auth})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def _recv(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, 'short SOCKS5 response'
        data.extend(part)
    return bytes(data)


@contextmanager
def _socks(login, password, target, *, denied=False, allowed=True):
    with socket.create_connection(_address(login['socks5_address']), timeout=5) as sock:
        sock.sendall(b'\x05\x01\x02')
        assert _recv(sock, 2) == b'\x05\x02'
        user, secret = login['username'].encode(), password.encode()
        sock.sendall(bytes((1, len(user))) + user + bytes((len(secret),)) + secret)
        auth = _recv(sock, 2)
        if denied:
            assert auth == b'\x01\x01'
            yield None
            return
        assert auth == b'\x01\x00'
        host, port = _address(target)
        sock.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(host) + port.to_bytes(2, 'big'))
        reply = _recv(sock, 10)
        if not allowed:
            assert reply[:4] == b'\x05\x02\x00\x01'
            yield None
            return
        assert reply[:4] == b'\x05\x00\x00\x01'
        yield sock


def _verify_access(login, password, target):
    assert _http(login, password, target) == (200, b'forward-smoke:/via-http')
    with _socks(login, password, target) as sock:
        sock.sendall(b'GET /via-socks HTTP/1.0\r\nHost: ' + target.encode() + b'\r\n\r\n')
        with HTTPResponse(sock) as response:
            response.begin()
            assert response.status == 200 and response.read() == b'forward-smoke:/via-socks'


def _verify_denied(login, password, target):
    assert _http(login, password, target)[0] == 407
    with _socks(login, password, target, denied=True):
        pass


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def exercise_forward(directory, operator, customer, other, grants, endpoints):
    """Run the forward worker after the fleet test has stopped one control server."""
    forward, = [v for v in grants if v['kind'] == 'forward' and v['state'] == 'active']
    body = {'name': 'proxy-edge', 'fault_domain': 'local-a', 'forward_proxy': True}
    machine = operator.request('/admin/machines', body, key='forward-machine')['resource_id']
    resource = '/admin/machines/' + machine
    expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
    issued = operator.request(resource + '/enrollments', {'expires_at': expiry.isoformat()},
                              key='forward-enroll')
    login_path = '/projects/' + customer.project + '/proxy/logins'
    node, worker = directory / 'edge-node', directory / 'edge-proxy'

    with ExitStack() as stack:
        server = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), _Echo))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, timeout=3)
        stack.callback(server.shutdown)
        target = '127.0.0.1:' + str(server.server_port)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='edge-forward-')))
        token, state, proxy_state = work / 'token', work / 'node-state', work / 'proxy-state'
        token.write_text(issued['value'])
        token.chmod(0o600)
        enrolled = subprocess.run([node, 'enroll', '--ca', directory / 'machine-ca.pem',
                                   '--token-file', token, '--state', state,
                                   '--endpoints', ','.join(endpoints)],
                                  capture_output=True, text=True, timeout=20)
        assert enrolled.returncode == 0 and enrolled.stdout.strip() == machine
        token.unlink()

        def start(*args):
            proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stack.callback(_stop, proc)
            return proc

        worker_proc = start(worker, '--state', proxy_state, '--allow-target', target)
        _wait(lambda: (proxy_state / 'worker.sock').is_socket(), bool, 'worker socket')
        run = [node, 'run', '--state', state, '--proxy-state', proxy_state]
        node_proc = start(*run)

        def online(previous):
            return _wait(lambda: operator.request(resource),
                         lambda m: m['lifecycle'] == 'online' and int(m['session_epoch']) > previous,
                         'new control session')

        online(0)
        create = {'entitlement_id': forward['id'], 'username': 'forward_smoke'}
        other.request(login_path, want=404)
        other.request(login_path, create, want=404)
        other.request('/projects/' + other.project + '/proxy/logins', create, want=404)
        created = customer.request(login_path, create, key='forward-login')
        customer.request(login_path, create, key='forward-login', want=409)
        account = login_path + '/' + created['id']
        password = created['value']

        def current():
            item, = [v for v in customer.request(login_path)['items'] if v['id'] == created['id']]
            assert 'value' not in item and 'password' not in item
            return item

        login = _wait(current, lambda v: v['state'] == 'active', 'initial proxy receipt')
        assert login['username'] == create['username']
        _verify_access(login, password, target)
        _verify_denied(login, 'wrong-password', target)

        policy_path = account + '/access-policy'
        restricted_policy = dict(max_connections=2, max_devices=1, rate_bps='8000000',
                                 sources=['203.0.113.9/24'])
        other.request(policy_path, restricted_policy, method='PUT', headers={'If-Match': '"0"'}, want=404)
        customer.request(policy_path, restricted_policy, method='PUT', want=428)
        saved_policy = customer.request(policy_path, restricted_policy, method='PUT', key='forward-policy',
                                        headers={'If-Match': '"0"'})
        assert saved_policy['revision'] == '1' and saved_policy['sources'] == ['203.0.113.0/24']
        assert saved_policy['rate_bps'] == '8000000' and saved_policy['max_connections'] == 2
        assert customer.request(policy_path, restricted_policy, method='PUT', key='forward-policy',
                                headers={'If-Match': '"0"'}) == saved_policy
        customer.request(policy_path, restricted_policy, method='PUT', key='forward-policy-stale',
                         headers={'If-Match': '"0"'}, want=412)
        restricted = _wait(current, lambda v: v['state'] == 'active'
                           and v['access_policy']['revision'] == '1', 'forward source policy receipt')
        assert _http(restricted, password, target)[0] == 403
        with _socks(restricted, password, target, allowed=False):
            pass
        customer.request(policy_path, dict(restricted_policy, sources=[]), method='PUT',
                         key='forward-policy-leases', headers={'If-Match': '"1"'})
        leased = _wait(current, lambda v: v['state'] == 'active'
                       and v['access_policy']['revision'] == '2', 'distributed lease policy')
        epoch = int(operator.request(resource)['session_epoch'])
        with _socks(leased, password, target) as existing:
            _stop(node_proc)
            existing.sendall(b'GET /leased HTTP/1.0\r\nHost: ' + target.encode() + b'\r\n\r\n')
            with HTTPResponse(existing) as response:
                response.begin()
                assert response.status == 200 and response.read() == b'forward-smoke:/leased'
            node_proc = start(*run)
            assert _http(leased, password, target) == (200, b'forward-smoke:/via-http')
        online(epoch)
        print('OK  Leased SOCKS5 tunnel served during the outage and HTTP admission resumed on restart')
        cleared_policy = dict(max_connections=0, max_devices=0, rate_bps='0', sources=[])
        cleared = customer.request(policy_path, cleared_policy, method='PUT', key='forward-policy-clear',
                                   headers={'If-Match': '"2"'})
        assert cleared['revision'] == '3' and cleared['sources'] == []
        unrestricted = _wait(current, lambda v: v['state'] == 'active'
                             and v['access_policy']['revision'] == '3', 'cleared forward policy receipt')
        _verify_access(unrestricted, password, target)

        # Keep the worker running. Traffic must survive the controller outage,
        # and the next control session must still be able to deploy a rotation.
        epoch = int(operator.request(resource)['session_epoch'])
        _stop(node_proc)
        assert worker_proc.poll() is None
        _verify_access(login, password, target)
        start(*run)
        online(epoch)
        restored = _wait(current, lambda v: v['state'] == 'active', 'proxy after restart')
        for field in ('generation', 'http_address', 'socks5_address'):
            assert restored[field] == login[field]
        _verify_access(restored, password, target)

        rotate = account + '/rotations'
        other.request(rotate, {'close_existing': True}, want=404)
        other.request(account, method='DELETE', headers={'If-Match': '*'}, want=404)
        with _socks(restored, password, target) as existing:
            rotated = customer.request(rotate, {'close_existing': True}, key='forward-rotate')
            assert rotated['id'] == login['id'] and rotated['value'] != password
            current_login = _wait(current, lambda v: v['state'] == 'active'
                                  and int(v['generation']) > int(login['generation']),
                                  'rotated credential receipt')
            try:
                assert existing.recv(1) == b'', 'rotation did not close the existing tunnel'
            except ConnectionResetError:
                pass
        _verify_denied(current_login, password, target)
        password = rotated['value']
        _verify_access(current_login, password, target)

        session = customer.session
        customer.request(account, method='DELETE', want=428)
        result = customer.request(account, method='DELETE', headers={'If-Match': '*'},
                                  key='forward-revoke')
        assert result['status'] == 'revoked'
        _wait(current, lambda v: v['state'] == 'revoked', 'account revocation')
        def admission():
            try:
                return _http(current_login, password, target)[0]
            except (ConnectionResetError, RemoteDisconnected):
                # Activation can close a connection in the middle of login.
                return None
        _wait(admission, lambda status: status == 407, 'proxy revocation')
        _verify_denied(current_login, password, target)
        assert customer.profile()['session_id'] == session

    operator.request(resource + '/revocations', {'reason': 'forward smoke cleanup'},
                     key='forward-revoke-machine')
    print('OK  HTTP/SOCKS5, continued service during node restart, rotation, isolation and revocation')
