"""Start two production HTTP replicas without website names or a control certificate."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from replica_smoke import ROOT, certificates, configuration, database, mailbox, start, stop, write


def exercise(stack, work):
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    admin, app, _ = database(stack, work)
    cert = certificates(work / 'tls')
    env = dict(os.environ, SSL_CERT_FILE=cert['ca_file'])
    smtp, code = stack.enter_context(mailbox(cert))
    a, b = configuration(work, app, cert, smtp)
    cluster = secrets.token_hex(32)
    for i, cfg in enumerate((a, b)):
        del cfg['smtp']
        cfg['cluster_id'] = cluster
        cfg['control'] = dict(managed=True, listen=f'127.220.0.{i+1}:7443', ca_file=cert['ca_file'],
                              ca_key_file=cert['ca_key_file'], node_installer=str(ROOT / 'deploy/install-node.sh'),
                              alpine_installer=str(ROOT / 'deploy/install-node-alpine.sh'))
        for name in ('console', 'portal'):
            site = cfg[name]
            cfg[name] = dict(tls=False, trusted_proxy_ips=['127.0.0.1'], listen=site['listen'], static_dir=site['static_dir'])
    configs = [write(work / f'{i}.json', cfg) for i, cfg in enumerate((a, b))]

    def command(*args):
        result = subprocess.run([api, *args], env=env, capture_output=True, timeout=30)
        assert result.returncode == 0, (args[0], result.returncode)
        return result.stdout.decode().strip()

    command('migrate', '--config', write(work / 'migration.json', dict(database=admin)), '--schema', ROOT / 'db/schema.sql')
    users = {}
    for role in ('superadmin', 'machine'):
        users[role] = account = dict(email=role+'@example.test', password=secrets.token_urlsafe(20))
        command('create-staff', '--config', configs[0], '--role', role, '--email', account['email'],
                '--password-file', write(work / role, account['password']))

    def launch(index):
        proc = start(stack, [api, 'serve', '--config', configs[index]], env)
        deadline = monotonic() + 15
        while proc.poll() is None and monotonic() < deadline:
            if not subprocess.run([api, 'ready', '--config', configs[index]], env=env, capture_output=True, timeout=6).returncode:
                return proc
            sleep(0.1)
        raise RuntimeError('replica did not become ready')

    first = launch(0)
    launch(1)
    path = '/api/v1/admin/settings/control'

    def call(cfg, url=path, body=None, *, user=None, revision=None, want=200, site='console', extra=None):
        host, port = cfg[site]['listen'].split(':')
        public = site + '.example.test'
        headers = {'Host': public, 'Origin': 'https://' + public, 'X-Forwarded-For': '192.0.2.2',
                   'X-Forwarded-Proto': 'https', 'Content-Type': 'application/json'}
        if user:
            headers.update(user)
            headers['Idempotency-Key'] = secrets.token_hex(16)
        if revision is not None:
            headers['If-Match'] = f'"{revision}"'
        headers.update(extra or {})
        conn = HTTPConnection(host, int(port), timeout=15)
        try:
            method = 'GET' if body is None else 'PUT' if url.startswith('/api/v1/admin/settings/') else 'POST'
            conn.request(method, url, body=None if body is None else json.dumps(body), headers=headers)
            res = conn.getresponse()
            raw = res.read()
            assert res.status == want, (method, url, res.status, want)
            if want != 200 or not raw:
                return
            if url == '/api/v1/public/node-installer':
                assert res.getheader('Content-Type').startswith('text/x-shellscript')
                return raw.decode()
            data = json.loads(raw)
            if url == path:
                assert res.getheader('ETag') == f'"{data["revision"]}"'
            if data.get('status') == 'authenticated':
                cookie = res.getheader('Set-Cookie')
                assert cookie.startswith('__Host-console=') and 'Secure' in cookie
                return {'Cookie': cookie.split(';', 1)[0], 'X-CSRF-Token': data['csrf_token']}
            return data
        finally:
            conn.close()

    call(a, '/readyz', extra={'Host': 'changed.example.test'})
    call(a, '/readyz', extra={'X-Forwarded-Proto': 'http'}, want=421)
    call(a, site='portal', want=404)
    call(a, want=401)
    operator = users['superadmin']
    auth = '/api/v1/admin/auth/'
    superadmin = call(a, auth+'sessions', operator)
    machine = call(b, auth+'sessions', users['machine'])
    assert call(b, '/api/v1/admin/me', user=superadmin)['roles'] == ['superadmin']
    for endpoint in ('products', 'orders', 'payments', 'refunds', 'customers', 'tickets', 'notices',
                     'proxy/services', 'cdn/pools', 'security', 'bgp/approval-policy'):
        call(b, '/api/v1/admin/' + endpoint, user=superadmin)
        call(a, '/api/v1/admin/' + endpoint, user=machine, want=403)
    relay = '/api/v1/admin/settings/smtp'
    assert call(a, relay, user=superadmin) == {'configured': False, 'revision': 0}
    call(a, relay, smtp, user=machine, revision=0, want=403)
    call(a, relay, smtp, user=superadmin, revision=0)
    assert code(operator['email']) == 'smtp_test'
    call(a, user=machine, want=403)
    call(a, body=dict(domain='node.example.test'), user=machine, revision=0, want=403)
    assert call(a, user=superadmin)['endpoints'] == []
    machines = '/api/v1/admin/machines'
    mid = call(a, machines, dict(name='edge-a', fault_domain='lab'), user=machine)['resource_id']
    grant = machines + '/' + mid + '/enrollments'
    expiry = dict(expires_at=(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
    call(a, grant, expiry, user=machine, want=409)
    domain = 'control.example.test'
    call(a, body=dict(domain=domain), user=superadmin, want=428)
    call(a, body=dict(domain='https://bad.test'), user=superadmin, revision=0, want=400)
    call(a, body=dict(domain=domain), user=superadmin, revision=0, extra={'Origin':'https://portal.example.test'}, want=403)
    call(a, body=dict(domain=domain), user=superadmin, revision=0, extra={'X-CSRF-Token':'bad'}, want=403)
    created = call(a, body=dict(domain=domain), user=superadmin, revision=0)
    assert created['endpoints'] == [domain+':7443'] and created['revision'] == 1
    assert 'BEGIN CERTIFICATE' in created['alpine_installer'] and 'PRIVATE KEY-----' not in created['alpine_installer']
    for kind in ('node_installer', 'alpine_installer'):
        assert 'DEFAULT_ENDPOINTS="control.example.test:7443"' in created[kind]
        assert Path(cert['ca_file']).read_text().strip() in created[kind]
        assert 'PRIVATE KEY-----' not in created[kind]
    assert call(a, '/api/v1/public/node-installer') == created['node_installer']
    call(a, body=dict(domain='other.example.test'), user=superadmin, revision=0, want=412)
    print('OK  Site access, trusted headers, password login, SMTP setup, permission checks, CSRF and version guards')

    def wait(config, rev):
        until = monotonic()+10
        while monotonic() < until:
            if call(config, user=superadmin)['revision'] == rev:
                return
            sleep(0.15)
        raise RuntimeError('control domain did not converge')

    def connect(config, name, expect=True):
        tls = ssl.create_default_context(cafile=cert['ca_file'])
        tls.set_alpn_protocols(['h2'])
        with socket.create_connection((config['control']['listen'].split(':')[0], 7443), timeout=4) as conn:
            try:
                with tls.wrap_socket(conn, server_hostname=name) as stream:
                    assert expect and stream.selected_alpn_protocol() == 'h2' and stream.version() == 'TLSv1.3'
            except ssl.SSLError:
                if expect:
                    raise

    wait(b, 1)
    connect(b, domain)
    second = 'next.example.test'
    assert call(b, body=dict(domain=second), user=superadmin, revision=1)['previous_domain'] == domain
    wait(a, 2)
    connect(a, domain)
    connect(a, second)
    assert call(a, grant, expiry, user=machine)['endpoints'] == [second+':7443']
    call(a, body=dict(domain=second, retire_previous=True), user=superadmin, revision=2)
    stop(first)
    launch(0)
    connect(a, domain, False)
    connect(a, second)
    assert call(a, user=superadmin)['domain'] == second
    print('OK  Shared domain, advertised enrollment address, Alpine script, TLS overlap, alias retirement and restart')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        exercise(stack, Path(stack.enter_context(TemporaryDirectory(prefix='edge-domain-'))))
