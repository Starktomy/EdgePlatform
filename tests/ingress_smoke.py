"""Verify the repository's web ingress template against two real EdgeAPI replicas."""
from contextlib import ExitStack
import csv
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from replica_smoke import (LOOPBACK, ROOT, Website, certificates, configuration, database,
                           mailbox, serve, start, write)


HOSTS = {'portal': 'portal.example.net', 'console': 'console.example.net'}
SERVERS = ('api_a', 'api_b')


class Ingress:
    def __init__(self, stack, work, env, cert, replicas):
        with socket.socket() as listener:
            listener.bind((LOOPBACK, 0))
            self.port = listener.getsockname()[1]
        pem = write(work / 'edge-web.pem', Path(cert['cert_file']).read_text() +
                    Path(cert['key_file']).read_text())
        self.stats = str(work / 'stats.sock')
        template = (ROOT / 'deploy/haproxy.cfg').read_text()
        substitutions = {'192.0.2.10:443': f'{LOOPBACK}:{self.port}',
                         '/etc/haproxy/edge-web.pem': pem, '/etc/haproxy/edge-web-ca.pem': cert['ca_file']}
        for i, replica in enumerate(replicas, start=11):
            substitutions[f'192.0.2.{i}:8443'] = replica['portal']['listen']
            substitutions[f'192.0.2.{i}:9443'] = replica['console']['listen']
        for old, new in substitutions.items():
            assert old in template
            template = template.replace(old, new)
        # Confine all traffic to loopback, even if the example changes later.
        addresses = re.findall(r'^\s*(?:bind|server\s+\S+)\s+(\S+)', template, re.M)
        assert len(addresses) == 5 and all(addr.startswith(LOOPBACK + ':') for addr in addresses)
        # Read-only instrumentation in this disposable copy only. Capture
        # request metadata at the backend, after the real frontend filters.
        template = template.replace('\nglobal\n', '\nglobal\n    stats socket ' + self.stats + ' level user\n')
        for site in HOSTS:
            section = f'backend edge_{site}\n'
            template = template.replace(section, section + '''    http-request set-var(txn.source) req.hdr(X-Forwarded-For)
    http-request set-var(txn.count) req.hdr_cnt(X-Forwarded-For)
    http-request set-var(txn.forwarded) req.hdr_cnt(Forwarded)
    http-response set-header X-Test-Source %[var(txn.source)]
    http-response set-header X-Test-Count %[var(txn.count)]
    http-response set-header X-Test-Forwarded %[var(txn.forwarded)]
    http-response set-header X-Test-Server %[srv_name]
''')
        config = write(work / 'haproxy.cfg', template)
        binary = os.getenv('HAPROXY_BIN', 'haproxy')
        subprocess.run([binary, '-c', '-f', config], env=env, check=True, timeout=10)
        self.proc = start(stack, [binary, '-db', '-f', config], env)
        self.tls = ssl.create_default_context(cafile=cert['ca_file'])
        self.tls.set_alpn_protocols(['http/1.1'])
        self.expect_up(*SERVERS)

    def expect_up(self, *names):
        """Wait for successful application-level checks in both backend pools."""
        deadline = monotonic() + 15
        while monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError('HAProxy exited before completing health checks')
            try:
                with socket.socket(socket.AF_UNIX) as control:
                    control.settimeout(2)
                    control.connect(self.stats)
                    control.sendall(b'show stat\n')
                    with control.makefile('r') as reply:
                        rows = csv.DictReader(reply.read().removeprefix('# ').splitlines())
            except (FileNotFoundError, ConnectionRefusedError):
                sleep(0.05)
                continue
            statuses = {(row['pxname'], row['svname']): (row['status'], row['check_status'])
                        for row in rows if row['svname'] in SERVERS}

            def ready(site, name):
                state, check = statuses.get((f'edge_{site}', name), ('', ''))
                return (state, check) == ('UP', 'L7OK') if name in names else state == 'DOWN'

            if all(ready(site, name) for site in HOSTS for name in SERVERS):
                return
            sleep(0.1)
        raise RuntimeError('HAProxy backend health checks did not converge')


class Browser:
    def __init__(self, ingress, host):
        self.ingress = ingress
        self.host = host
        self.cookie = self.csrf = self.server = None

    def request(self, path, body=None, *, key=None, host=None, want=200):
        host = host or self.host
        headers = {'Host': host, 'Origin': 'https://' + host, 'Content-Type': 'application/json',
                   'X-Forwarded-For': '192.0.2.30, 192.0.2.31', 'Forwarded': 'for=192.0.2.32'}
        if self.cookie:
            headers.update({'Cookie': self.cookie, 'X-CSRF-Token': self.csrf,
                            'Idempotency-Key': key or secrets.token_hex(16)})
        # Keep the public hostname for both SNI and verification, without DNS.
        with socket.create_connection((LOOPBACK, self.ingress.port), timeout=10) as raw:
            with self.ingress.tls.wrap_socket(raw, server_hostname=self.host) as stream:
                conn = HTTPConnection(LOOPBACK, self.ingress.port, timeout=10)
                conn.sock = stream
                conn.request('GET' if body is None else 'POST', path,
                             None if body is None else json.dumps(body), headers)
                response = conn.getresponse()
                payload = response.read()
        assert response.status == want, (path, response.status, want)
        if want != 200:
            assert response.getheader('X-Test-Server') is None
            return
        assert response.getheader('X-Test-Source') == LOOPBACK
        assert response.getheader('X-Test-Count') == '1'
        assert response.getheader('X-Test-Forwarded') == '0'
        self.server = response.getheader('X-Test-Server')
        assert self.server in SERVERS
        data = json.loads(payload)
        if data.get('status') == 'authenticated':
            self.cookie = response.getheader('Set-Cookie').split(';', 1)[0]
            self.csrf = data['csrf_token']
        return data


def exercise(stack, work):
    admin, app, sql = database(stack, work)
    cert = certificates(work / 'tls', HOSTS.values())
    smtp, code = stack.enter_context(mailbox(cert))
    replicas = configuration(work, app, cert, smtp)
    paths = {}
    for name, cfg in zip(SERVERS, replicas):
        for site, host in HOSTS.items():
            cfg[site].update(origin='https://' + host, trusted_proxy_ips=[LOOPBACK])
        paths[name] = write(work / (name + '.json'), cfg)
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith('EDGE_')}
    env['SSL_CERT_FILE'] = cert['ca_file']
    migration = write(work / 'migration.json', dict(database=admin))
    subprocess.run([api, 'migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql'],
                   env=env, timeout=30, check=True)
    operator = dict(email='ingress@example.test', password=secrets.token_urlsafe(24))
    password = write(work / 'staff-password', operator['password'])
    subprocess.run([api, 'create-staff', '--email-mfa', '--config', paths['api_a'], '--role', 'machine',
                    '--email', operator['email'], '--password-file', password], env=env, timeout=15, check=True)
    sites = [Website(site, cert) for site in HOSTS]

    def boot(name):
        cfg = replicas[SERVERS.index(name)]
        return serve(stack, api, env, paths[name], cfg, sites)

    procs = {name: boot(name) for name in SERVERS}
    ingress = Ingress(stack, work, env, cert, replicas)
    portal, staff = (Browser(ingress, host) for host in HOSTS.values())
    portal.request('/', host='unknown.example.test', want=403)
    customer = dict(email='user@example.test', password=secrets.token_urlsafe(24))
    auth = '/api/v1/auth/'
    challenge = dict(email=customer['email'], purpose='register')
    sites[0].request(replicas[0], auth + 'email-challenges', challenge, want=400)
    proof = portal.request(auth + 'email-challenges', challenge)
    sent = portal.server
    portal.request(auth + 'registrations', dict(customer, challenge_id=proof['resource_id'],
                                                code=code(customer['email'])))
    assert sent != portal.server
    portal.request(auth + 'sessions', customer)
    profile = portal.request('/api/v1/me')
    assert portal.csrf == profile['csrf_token'] and 'owner' in profile['roles']
    auth = '/api/v1/admin/auth/'
    proof = staff.request(auth + 'sessions', operator)
    assert proof['status'] == 'mfa_required' and not staff.cookie
    sent = staff.server
    staff.request(auth + 'mfa', dict(challenge_id=proof['challenge_id'], code=code(operator['email'])))
    assert sent != staff.server
    operator_profile = staff.request('/api/v1/admin/me')
    assert staff.csrf == operator_profile['csrf_token'] and operator_profile['roles'] == ['machine']
    print('OK  HAProxy verified TLS front and back, host filtering, source overwrite, registration and staff MFA')

    # The processes stay live while this test account alone loses its DB
    # connections. Both HAProxy pools must react to /readyz, not TCP liveness.
    account = f"'{app['user']}'@'localhost'"
    sql(f'ALTER USER {account} ACCOUNT LOCK')
    try:
        sql(f'KILL USER {account}')
        ingress.expect_up()
        portal.request('/api/v1/me', want=503)
        staff.request('/api/v1/admin/me', want=503)
        assert all(proc.poll() is None for proc in procs.values())
    finally:
        sql(f'ALTER USER {account} ACCOUNT UNLOCK')
    ingress.expect_up(*SERVERS)
    assert portal.request('/api/v1/me') == profile
    assert staff.request('/api/v1/admin/me') == operator_profile
    print('OK  HAProxy drained both pools on database connection loss and restored both sessions')

    machines = '/api/v1/admin/machines'
    item = dict(name='initial', fault_domain='local')
    initial = staff.request(machines, item, key='initial')['resource_id']
    # The second loss targets the survivor so the recovered instance must
    # handle the original sessions and data committed during the first outage.
    for turn in (1, 2):
        active = staff.server
        other, = set(SERVERS) - {active}
        assert procs[active].poll() is None
        procs[active].kill()
        procs[active].wait(timeout=5)
        ingress.expect_up(other)
        assert portal.request('/api/v1/me') == profile and portal.server == other
        assert staff.request('/api/v1/admin/me') == operator_profile and staff.server == other
        assert staff.request(machines, item, key='initial')['resource_id'] == initial
        staff.request(machines, dict(item, name=f'after-{turn}'))
        assert staff.server == other
        assert len(staff.request(machines)['items']) == turn + 1
        print(f'OK  After losing {active}, {other} continued both sessions and committed the next machine')
        if turn == 1:
            procs[active] = boot(active)
            ingress.expect_up(*SERVERS)
    assert ingress.proc.poll() is None


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        directory = stack.enter_context(TemporaryDirectory(prefix='edge-ingress-', dir='/tmp'))
        exercise(stack, Path(directory))
