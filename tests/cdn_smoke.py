"""Optional Rust worker exercise on the disposable enrolled machine."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import asyncio
import gzip
import json
import os
import socket
import ssl
import subprocess
import threading
import sys
from pathlib import Path
from time import monotonic, sleep


ORIGIN_IP = '93.184.216.2'


def isolated_origin():
    # Only the new server socket belongs to the origin network. Restore
    # this thread's namespace before any other work, even on bind failure.
    with open('/proc/thread-self/ns/net', 'rb') as edge, open(os.environ['EDGE_TEST_ORIGIN_NS'], 'rb') as origin:
        os.setns(origin.fileno(), os.CLONE_NEWNET)
        try:
            return ThreadingHTTPServer((ORIGIN_IP, 0), Origin)
        finally:
            os.setns(edge.fileno(), os.CLONE_NEWNET)


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        # Echo the exact wire body so pre-proxy consumption, alteration and
        # truncation cannot be mistaken for a successful inspection.
        self.connection.settimeout(3)
        if (self.headers.get("Host") != "origin.test" or "__Host-EdgeClearance" in self.headers.get("Cookie", "")
                or self.headers.get("X-Forwarded-For") != "127.0.0.1"):
            self.send_error(400)
            return
        size = int(self.headers["Content-Length"])
        data = self.rfile.read(size)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # A direct origin probe has no downstream request. Return a
        # bodyless response after verifying the host and probe path.
        if (self.path == '/' and self.headers.get('Host') == 'origin.test'
                and self.headers.get('User-Agent') == 'edge-cdn-health/1'
                and 'X-Forwarded-Proto' not in self.headers):
            self.send_response(204)
            self.end_headers()
            return
        if self.headers.get('X-Forwarded-Proto') != 'https' or self.headers.get('Host') != 'origin.test':
            self.send_error(400)
            return
        if self.path == "/concurrent":
            sleep(0.25)
        body = (self.server.label + self.path).encode()
        if self.path.startswith('/revalidate') and self.headers.get("If-None-Match") == '"v1"':
            self.send_response(304)
            self.send_header("ETag", '"v1"')
            self.send_header("Cache-Control", "public,max-age=120")
            self.end_headers()
            return
        if self.path == "/video":
            content = bytes(range(256)) * 2048
            start, end = map(int, self.headers['Range'][6:].split('-'))
            body = content[start:end+1]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{end}/{len(content)}")
            self.send_header("ETag", '"version-1"')
        else:
            self.send_response(200)
        if self.path == "/variant":
            self.send_header("Vary", "Accept-Encoding")
            if self.headers.get("Accept-Encoding") == "gzip":
                self.send_header("Content-Encoding", "gzip")
                body = gzip.compress(body)
        if self.path == "/streaming":
            body = b"x" * (256 * 1024)
        if self.path == "/download":
            body = bytes(range(256)) * 16384
        if self.path == "/listing":
            self.send_header("Content-Type", "text/html")
            body = b"<title>Index of /</title><h1>Index of /</h1>"
        self.send_header("Content-Length", str(len(body)))
        if self.path.startswith('/revalidate'):
            self.send_header("ETag", '"v1"')
            self.send_header("Cache-Control", "public,max-age=1")
        else:
            self.send_header("Cache-Control", "public,max-age=120")
        self.send_header("Alt-Svc", 'h3="origin.test:9443"')
        if self.path == '/personal':
            self.send_header("Set-Cookie", "private=1")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def provision(directory, host, *, ca=False):
    key = directory / 'incoming.key'
    chain = directory / 'incoming.crt'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=' + host, '-addext', 'subjectAltName=DNS:' + host,
                    '-addext', 'basicConstraints=critical,CA:' + ('TRUE' if ca else 'FALSE'),
                    '-keyout', key, '-out', chain], check=True, stderr=subprocess.DEVNULL)
    fingerprint = sha256(ssl.PEM_cert_to_DER_cert(chain.read_text())).hexdigest()
    for path in (key, chain):
        path.chmod(0o600)
        path.rename(directory / (fingerprint + path.suffix))
    return fingerprint


def quic_origin(state, upstream_key, port):
    key = state / 'quic.key'
    csr = state / 'quic.csr'
    leaf = state / 'quic.crt'
    ext = state / 'quic.ext'
    ext.write_text("subjectAltName=DNS:origin.test\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
    subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=origin.test',
                    '-keyout', key, '-out', csr], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(['openssl', 'x509', '-req', '-in', csr, '-CA', state / (upstream_key + '.crt'),
                    '-CAkey', state / (upstream_key + '.key'), '-set_serial', '2', '-days', '1',
                    '-extfile', ext, '-out', leaf], check=True, stderr=subprocess.DEVNULL)
    quic = subprocess.Popen(['nsenter', '--net=' + os.environ['EDGE_TEST_ORIGIN_NS'],
                             sys.executable, Path(__file__).with_name('cdn_h3_origin.py'),
                             ORIGIN_IP, str(port), leaf, key],
                            stdout=subprocess.PIPE)
    assert quic.stdout.readline() == b'ready\n'
    return quic


class CDN:
    def __init__(self, directory, work, machine):
        self.directory = directory
        self.machine = machine
        self.state = work / 'cdn'
        self.certs = self.state / 'certs'
        self.cache = self.state / 'cache'
        self.state.mkdir(mode=0o700)
        self.certs.mkdir(mode=0o700)
        self.origins = []
        self.process = None
        self.revision = 0
        self.keys = {name: provision(self.certs, name) for name in ('a.test', 'b.test')}
        upstream_key = provision(self.state, 'origin.test', ca=True)
        self.upstream_ca = self.state / (upstream_key + '.crt')
        upstream_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        upstream_tls.load_cert_chain(self.upstream_ca, self.state / (upstream_key + '.key'))
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            self.port = listener.getsockname()[1]
            self.listen = '127.0.0.1:' + str(self.port)
            for letter in ['alpha', 'beta', 'new']:
                origin = isolated_origin()
                origin.label = letter
                if letter == 'new':
                    origin.socket = upstream_tls.wrap_socket(origin.socket, server_side=True)
                threading.Thread(target=origin.serve_forever, daemon=True).start()
                self.origins.append(origin)
        # The UDP endpoint shares the TCP TLS origin's port. Distinct
        # responses make silent downgrade detectable by the test.
        self.quic = quic_origin(self.state, upstream_key, self.origins[2].server_port)
        self.sites = [
            dict(id=('%02x' % i) * 16, project=('%02x' % (i + 10)) * 16,
                 entitlement=('%02x' % (i + 20)) * 16, hosts=[h], certificate_sha256=self.keys[h],
                 origin=self.address(i - 1), host='origin.test', public_cache_ttl_seconds=60,
                 cache_namespace='ac' * 16, denied_paths=['/denied'])
            for i, h in enumerate(self.keys, 1)
        ]

    def address(self, i):
        return f'{ORIGIN_IP}:{self.origins[i].server_port}'

    def start(self, http3=True):
        self.http3 = http3
        args = [os.environ['EDGE_CDN_BIN'], '--state', self.state, '--listen', self.listen,
                '--machine', self.machine, '--cache-dir', self.cache,
                '--cache-bytes', str(8 * 1024 * 1024)]
        if http3:
            args.append('--http3')
        for i in range(len(self.origins)):
            args.extend(['--allow-origin', self.address(i)])
        self.process = subprocess.Popen(args, env=dict(os.environ, SSL_CERT_FILE=str(self.upstream_ca)))
        until = monotonic() + 10
        while monotonic() < until:
            assert self.process.poll() is None, 'edge-cdn exited'
            if (self.state / 'worker.sock').exists():
                try:
                    with socket.create_connection(('127.0.0.1', self.port), timeout=.2):
                        return
                except OSError:
                    pass
            sleep(.05)
        raise AssertionError('edge-cdn failed to listen')

    def wait_for_cache(self, count=1):
        until = monotonic() + 5
        while monotonic() < until:
            try:
                files = [path for path in self.cache.iterdir() if path.suffix == '.cache']
            except FileNotFoundError:
                files = []
            if len(files) >= count:
                return
            sleep(.05)
        raise AssertionError('edge-cdn did not persist its cache entries')

    def stop(self):
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                raise

    def close(self):
        self.stop()
        self.quic.terminate()
        self.quic.wait(timeout=5)
        for origin in self.origins:
            origin.shutdown()
            origin.server_close()

    def publish(self, sites, success=True, lifetime=600):
        expires = datetime.now(timezone.utc) + timedelta(seconds=lifetime)
        plan = dict(machine=self.machine, listen=self.listen, sites=sites, base_revision=self.revision,
                    expires_at=expires.isoformat())
        path = self.state / 'plan.json'
        path.write_text(json.dumps(plan))
        api = self.directory / 'edge-api'
        rev = int(subprocess.check_output([api, 'cdn-publish-dev', path], timeout=8))
        assert rev == self.revision + 1
        self.revision = rev
        assert subprocess.run([api, 'cdn-publish-dev', path], timeout=8, capture_output=True).returncode != 0
        until = monotonic() + 22
        while monotonic() < until:
            assert self.process.poll() is None
            status = json.loads(subprocess.check_output([api, 'cdn-status-dev', self.machine], timeout=5))
            if status['revision'] == rev and not status['pending']:
                assert status['verified'] == success, status
                if success:
                    assert status['last_verified_revision'] == rev
                else:
                    assert status['error'] and status['last_verified_revision'] < rev
                return expires
            sleep(.15)
        raise AssertionError(('missing CDN receipt', status))

    def get(self, host='a.test', path='/', header=None, http2=False, status=200):
        cert = self.certs / (self.keys[host] + '.crt')
        args = ['curl', '--noproxy', '*', '--http2' if http2 else '--http1.1',
                '--silent', '--show-error', '--max-time', '5', '--include', '--cacert', cert,
                '--resolve', f'{host}:{self.port}:127.0.0.1', f'https://{host}:{self.port}{path}']
        if header:
            args.extend(['-H', header])
        result = subprocess.check_output(args, timeout=8)
        head, body = result.split(b'\r\n\r\n', 1)
        assert int(head.split()[1]) == status, head
        if http2:
            assert head.startswith(b'HTTP/2 '), head
        fields = dict(line.lower().split(b': ', 1) for line in head.split(b'\r\n')[1:] if b': ' in line)
        if status == 200:
            expected = f'h3=":{self.port}"; ma=300'.encode() if self.http3 else b'clear'
            assert fields.get(b'alt-svc') == expected, fields
        return body, fields.get(b'x-edge-cache')

    def assert_no_tls(self, host):
        context = ssl.create_default_context(cafile=str(self.certs / (self.keys[host] + '.crt')))
        try:
            with socket.create_connection(('127.0.0.1', self.port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=host):
                    raise AssertionError("unavailable host still accepting TLS")
        except ssl.SSLError:
            pass

    def exercise(self):
        self.publish(self.sites)
        assert self.get() == (b'alpha/', b'miss')
        assert self.get() == (b'alpha/', b'hit')
        assert self.get('b.test') == (b'beta/', b'miss')
        assert self.get('b.test', http2=True)[0] == b'beta/'
        self.wait_for_cache(2)
        # The cache and the origin share the negotiated encoding, not the raw
        # list. Equivalent preferences must hit the same representation.
        encoded, cache = self.get(path='/variant', header='Accept-Encoding: br;q=0.5,gzip')
        assert gzip.decompress(encoded) == b'alpha/variant' and cache == b'miss'
        assert self.get(path='/variant', header='Accept-Encoding: gzip', http2=True) == (encoded, b'hit')
        for encoding, state in (('br,gzip', b'miss'), ('br', b'hit'), ('br,gzip;q=0', b'hit'),
                                ('*;q=0,identity', b'miss'), ('identity', b'hit')):
            assert self.get(path='/variant', header='Accept-Encoding: ' + encoding,
                            http2=True) == (b'alpha/variant', state)
        for http2 in (False, True):
            path = f'/revalidate/{int(http2)}'
            expected = ('alpha' + path).encode()
            assert self.get(path=path, http2=http2) == (expected, b'miss')
            sleep(1.1)
            assert self.get(path=path, http2=http2) == (expected, b'revalidated')
            assert self.get(path=path, header='If-None-Match: "v1"', http2=http2, status=304)[0] == b''
            assert self.get(path=path, http2=http2) == (expected, b'hit')
        print('OK  HTTP/1.1 and HTTP/2 supply complete cache bodies after origin 304')
        import cdn_http3
        asyncio.run(cdn_http3.exercise(self.certs / (self.keys['a.test'] + '.crt'), self.port))
        assert self.get(path='/quic?lang=en', http2=True) == (b'alpha/quic?lang=en', b'hit')
        # Both objects must survive a real worker restart through the disk
        # layer; a memory-only fallback would return miss here.
        expected = bytes(range(256)) * 16384
        assert self.get(path='/download') == (expected, b'miss')
        received, state = self.get(path='/download', http2=True)
        assert (received, state) == (expected, b'hit'), (len(received), state)
        self.stop()
        self.start(http3=False)
        assert self.get(path='/download', header='Range: bytes=-131073', status=206) == (expected[-131073:], b'hit')
        assert self.get(path='/streaming', http2=True) == (b'x' * (256 * 1024), b'hit')
        part = self.get(path='/video', http2=True, header='Range: bytes=119997-120003', status=206)
        assert part == ((bytes(range(256)) * 2048)[119997:120004], b'hit'), part
        assert self.get() == (b'alpha/', b'hit')
        assert self.get(path='/disabled', http2=True)[1] == b'miss'
        self.stop()
        self.start()
        assert self.get() == (b'alpha/', b'hit')
        assert self.get('b.test') == (b'beta/', b'hit')
        self.get(header='Host: b.test', status=421)
        self.get(path='/denied/file', status=403)
        assert self.get(header='Cookie: private=1')[1] == b'bypass'
        assert self.get(header='Authorization: Bearer test')[1] == b'bypass'
        assert self.get(path='/personal')[1] == b'bypass'
        assert self.get(path='/q?a=1&a=2')[0] == b'alpha/q?a=1&a=2'
        assert self.get(path='/q?a=2&a=1')[0] == b'alpha/q?a=2&a=1'
        self.sites[0].update(origin=self.address(2), tls_name='origin.test', http3=True)
        self.publish(self.sites)
        assert self.get(path='/h3?q=1', http2=True) == (b'quic/h3?q=1', b'miss')
        assert self.get(path='/h3?q=1') == (b'quic/h3?q=1', b'hit')
        # A small unknown-length body may publish only after clean stream end.
        assert self.get(path='/unknown-length') == (b'quic/unknown-length', b'miss')
        assert self.get(path='/unknown-length', http2=True) == (b'quic/unknown-length', b'hit')
        asyncio.run(cdn_http3.upstream(self.certs / (self.keys['a.test'] + '.crt'), self.port))
        self.publish([dict(self.sites[0], tls_name='wrong.test'), self.sites[1]])
        self.get(status=502)
        print('OK  Verified QUIC upstream, certificate mismatch, streaming POST, cache sharing and no TCP downgrade')
        self.sites[0].update(http3=False)
        self.publish(self.sites)
        assert self.get() == (b'new/', b'miss')
        assert self.get('b.test') == (b'beta/', b'hit')
        bad = dict(self.sites[0], certificate_sha256=self.keys['b.test'])
        self.publish([bad, self.sites[1]], False)
        assert self.get()[0] == b'new/'
        self.publish([dict(self.sites[0], origin=f'{ORIGIN_IP}:1')], False)
        assert self.get('b.test')[0] == b'beta/'
        self.stop()
        self.start()
        assert self.get()[0] == b'new/'
        # An unsafe key blocks only its own site during cold recovery. A new
        # bad release still gets rejected as a whole.
        self.stop()
        key = self.certs / (self.keys['a.test'] + '.key')
        key.chmod(0o640)
        self.start()
        self.assert_no_tls('a.test')
        assert self.get('b.test')[0] == b'beta/'
        self.publish(self.sites, False)
        self.assert_no_tls('a.test')
        assert self.get('b.test')[0] == b'beta/'
        key.chmod(0o600)
        self.publish(self.sites)
        assert self.get()[0] == b'new/'
        print('OK  Rust/Pingora two-site HTTPS, HTTP/2, cache isolation, origin switch, rejection and restart')

    def after_switch(self):
        assert self.get()[0] == b'new/'
        assert self.get() == (b'new/', b'hit')
        self.sites[0]['cache_namespace'] = 'cd' * 16
        self.publish(self.sites)
        assert self.get() == (b'new/', b'miss')
        assert self.get() == (b'new/', b'hit')
        # A later configuration rollback must not resurrect the first namespace.
        self.sites[0]['cache_namespace'] = 'ac' * 16
        self.publish(self.sites)
        assert self.get() == (b'new/', b'miss')
        # The release checks the edge TLS endpoint. A wrong origin identity
        # must still fail on the data path even if an old pool is warm.
        self.publish([dict(self.sites[0], tls_name='wrong.test'), self.sites[1]])
        self.get(status=502)
        assert self.get('b.test')[0] == b'beta/'
        self.publish([])
        self.assert_no_tls('a.test')
        self.assert_no_tls('b.test')
        print('OK  New control owner, namespace change and host retirement')

    def short_lease(self):
        self.expires = self.publish(self.sites, lifetime=18)

    def offline_expiry(self):
        # The agent is stopped. Existing local authorization is finite and
        # cannot be extended by restarting the data plane.
        assert self.get()[0] == b'new/'
        assert self.get() == (b'new/', b'hit')
        sleep(max(0, (self.expires - datetime.now(timezone.utc)).total_seconds()) + .1)
        self.assert_no_tls('a.test')
        self.assert_no_tls('b.test')
        self.stop()
        self.start()
        self.assert_no_tls('a.test')
        self.assert_no_tls('b.test')
        print('OK  Offline service before expiry, no access after expiry or cold restart')
