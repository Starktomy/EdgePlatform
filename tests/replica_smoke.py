"""Exercise independent edge-api serve replicas using a disposable Unix-socket MariaDB."""
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
from queue import Queue
import re
import secrets
import signal
import socket
import socketserver
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = '127.0.0.1'


def write(path, value):
    path.write_text(value if isinstance(value, str) else json.dumps(value))
    path.chmod(0o600)
    return str(path)


def database(stack, directory):
    """Only the administrative client and explicit migration use the local root account."""
    sock = Path(os.environ['TEST_DB_SOCKET']).resolve(strict=True)
    if not sock.is_socket():
        raise SystemExit('TEST_DB_SOCKET must point to an isolated MariaDB Unix socket')

    def sql(statement):
        # Account creation contains a randomly generated password. Keep SQL off
        # the command line and never echo the database client's raw error.
        command = [os.environ.get('MARIADB_BIN', 'mariadb'), '--no-defaults', '--protocol=socket',
                   '--socket=' + str(sock), '-uroot', '-NB']
        result = subprocess.run(command, input=statement, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=15)
        if result.returncode:
            raise RuntimeError('Temporary database operation failed: ' + statement.split()[0])
        return result.stdout.strip()

    suffix = secrets.token_hex(8)
    name = 'edgereplica' + suffix
    user = 'edge' + suffix
    password = secrets.token_hex(32)
    sql(f'CREATE DATABASE {name}')
    stack.callback(sql, f'DROP DATABASE {name}')
    sql(f"CREATE USER '{user}'@'localhost' IDENTIFIED BY '{password}'")
    stack.callback(sql, f"DROP USER '{user}'@'localhost'")
    sql(f"GRANT SELECT,INSERT,UPDATE,DELETE ON {name}.* TO '{user}'@'localhost'")
    admin = dict(socket=str(sock), name=name, user='root')
    app = dict(admin, user=user, password_file=write(directory / 'db-password', password))

    def query(statement):
        return sql(f'USE {name}; {statement}')

    return admin, app, query


def certificates(path, dns_names=(), *, browser=False):
    path.mkdir(mode=0o700)

    def openssl(*args):
        subprocess.run(['openssl', *args], cwd=path, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=15)

    openssl('req', '-new', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '10',
            '-subj', '/CN=Temporary EdgeAPI CA', '-keyout', 'ca.key', '-out', 'ca.pem',
            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    # Chromium needs a supported TLS signature scheme for the leaf key.
    key = ['ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1'] if browser else ['ed25519']
    openssl('req', '-new', '-newkey', *key, '-nodes', '-subj', '/CN=localhost',
            '-keyout', 'server.key', '-out', 'server.csr')
    sans = ['DNS:localhost', 'IP:127.0.0.1', *('DNS:' + name for name in dns_names)]
    write(path / 'ext', 'subjectAltName=' + ','.join(sans) + '\n'
          'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
          'extendedKeyUsage=serverAuth\n')
    openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
            '-days', '5', '-set_serial', '2', '-extfile', 'ext', '-out', 'server.pem')
    return dict(cert_file=str(path / 'server.pem'), key_file=str(path / 'server.key'),
                ca_file=str(path / 'ca.pem'), ca_key_file=str(path / 'ca.key'))


@contextmanager
def mailbox(cert, *, auth=None):
    """Collect local challenges and password change alerts, with no on-disk mail."""
    codes = Queue()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert['cert_file'], cert['key_file'])

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            with tls.wrap_socket(self.request, server_side=True) as conn, conn.makefile('rb') as reader:
                authenticated = not auth
                conn.sendall(b'220 localhost\r\n')
                for line in reader:
                    if auth and line.upper().startswith(b'EHLO '):
                        conn.sendall(b'250-localhost\r\n250 AUTH PLAIN\r\n')
                        continue
                    if auth and line.startswith(b'AUTH PLAIN '):
                        token = b64encode(('\0' + auth[0] + '\0' + auth[1]).encode())
                        authenticated = line.strip() == b'AUTH PLAIN ' + token
                        conn.sendall(b'235 authenticated\r\n' if authenticated else b'535 rejected\r\n')
                        continue
                    if line.upper().startswith(b'QUIT'):
                        conn.sendall(b'221 bye\r\n')
                        return
                    if not authenticated:
                        conn.sendall(b'530 authentication required\r\n')
                        continue
                    if line.upper().startswith(b'DATA'):
                        conn.sendall(b'354 continue\r\n')
                        content = bytearray()
                        for data in reader:
                            if data == b'.\r\n':
                                break
                            content.extend(data)
                            assert len(content) <= 65536
                        else:
                            return
                        msg = BytesParser(policy=policy.default).parsebytes(bytes(content))
                        matches = re.findall(r'(?m)^(\d{6})\r?$', msg.get_content())
                        if 'SMTP 测试邮件' in str(msg['Subject']):
                            assert not matches and 'SMTP 测试邮件' in msg.get_content()
                            code = 'smtp_test'
                        elif '账户密码已修改' in str(msg['Subject']):
                            assert not matches and '所有已有登录会话' in msg.get_content()
                            code = ''
                        else:
                            code, = matches
                        codes.put((msg['To'].addresses[0].addr_spec, code))
                    else:
                        assert line.upper().startswith((b'EHLO ', b'MAIL FROM:', b'RCPT TO:'))
                    conn.sendall(b'250 ok\r\n')

    def code(email):
        address, value = codes.get(timeout=3)
        assert address == email
        return value

    with socketserver.TCPServer((LOOPBACK, 0), Relay) as server:
        thread = Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.05), daemon=True)
        thread.start()
        try:
            yield {'address': f'{LOOPBACK}:{server.server_address[1]}', 'from': 'edge@example.test'}, code
        finally:
            server.shutdown()
            thread.join(timeout=5)


def configuration(directory, app, cert, smtp):
    with ExitStack() as ports:
        def address():
            sock = ports.enter_context(socket.socket())
            sock.bind((LOOPBACK, 0))
            return f'{LOOPBACK}:{sock.getsockname()[1]}'

        def site(name, host):
            return dict(origin='https://' + host, listen=address(), cert_file=cert['cert_file'],
                        key_file=cert['key_file'], static_dir=str(ROOT / 'apps' / name / 'dist'))

        endpoints = [address(), address()]
        secret = write(directory / 'control-secret', secrets.token_urlsafe(32))
        web = write(directory / 'web-secret', secrets.token_urlsafe(32))
        return [dict(database=app, portal=site('portal', 'localhost'), console=site('console', LOOPBACK),
                     smtp=smtp, control=dict(cert, listen=endpoint, endpoints=endpoints),
                     control_secret_file=secret, web_secret_file=web) for endpoint in endpoints]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=18)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise


class Website:
    def __init__(self, name, cert):
        self.name = name
        self.context = ssl.create_default_context(cafile=cert['ca_file'])
        self.cookie = self.csrf = ''

    def request(self, replica, path, body=None, *, method=None, headers=None, want=200):
        site = replica[self.name]
        method = method or ('GET' if body is None else 'POST')
        host, port = site['listen'].split(':')
        request_headers = {'Host': site['origin'].removeprefix('https://'), 'Origin': site['origin'],
                           'Content-Type': 'application/json'}
        if self.cookie:
            request_headers.update({'Cookie': self.cookie, 'X-CSRF-Token': self.csrf,
                                    'Idempotency-Key': secrets.token_hex(16)})
        request_headers.update(headers or {})
        conn = HTTPSConnection(host, int(port), timeout=12, context=self.context)
        try:
            conn.request(method, path, body=None if body is None else json.dumps(body), headers=request_headers)
            res = conn.getresponse()
            raw = res.read()
            assert res.getheader('X-Edge-Dev-Owner') is None
            if isinstance(want, tuple):
                assert res.status in want, (method, path.split('?')[0], res.status, want)
                return res.status
            assert res.status == want, (method, path.split('?')[0], res.status, want)
            if want != 200 or not path.startswith('/api/'):
                return raw
            data = json.loads(raw)
            if data.get('status') == 'authenticated':
                self.cookie = res.getheader('Set-Cookie').split(';', 1)[0]
                expected = '__Host-portal=' if self.name == 'portal' else '__Host-console='
                assert self.cookie.startswith(expected)
                self.csrf = data['csrf_token']
            return data
        finally:
            conn.close()

    def wait_ready(self, replica):
        # Key observation is asynchronous. A writer becoming reachable can
        # precede the next successful key check. Never retry other statuses.
        deadline = monotonic() + 5
        while True:
            try:
                body = self.request(replica, '/readyz')
            except AssertionError as error:
                if error.args != (('GET', '/readyz', 503, 200),) or monotonic() >= deadline:
                    raise
                sleep(0.1)
            else:
                assert not body
                return

    def profile(self, replica):
        path = '/api/v1/admin/me' if self.name == 'console' else '/api/v1/me'
        data = self.request(replica, path)
        assert self.csrf and data['csrf_token'] == self.csrf
        return data


def start(stack, args, env):
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stack.callback(stop, proc)
    return proc


def serve(stack, api, env, path, cfg, sites, *, control_host=LOOPBACK):
    proc = start(stack, [api, 'serve', '--config', path], env)
    deadline = monotonic() + 15
    while monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError('edge-api serve exited before readiness')
        try:
            for site in sites:
                site.request(cfg, '/livez')
                site.request(cfg, '/readyz')
                index = Path(cfg[site.name]['static_dir']) / 'index.html'
                assert site.request(cfg, '/') == index.read_bytes()
            break
        except ConnectionRefusedError:
            sleep(0.05)
    else:
        raise RuntimeError('edge-api readiness timeout')
    rpc = ssl.create_default_context(cafile=cfg['control']['ca_file'])
    rpc.set_alpn_protocols(['h2'])
    port = int(cfg['control']['listen'].split(':')[1])
    with socket.create_connection((LOOPBACK, port), timeout=4) as conn:
        with rpc.wrap_socket(conn, server_hostname=control_host) as stream:
            assert stream.selected_alpn_protocol() == 'h2' and stream.version() == 'TLSv1.3'
    return proc


def login(a, b, portal, staff, operator, code):
    customer = dict(email='customer@example.test', password=secrets.token_urlsafe(24))
    auth = '/api/v1/auth/'
    challenge = portal.request(a, auth + 'email-challenges', dict(email=customer['email'], purpose='register'))
    proof = dict(customer, challenge_id=challenge['resource_id'], code=code(customer['email']))
    portal.request(b, auth + 'registrations', proof)
    portal.request(a, auth + 'registrations', proof, want=401)
    portal.request(a, auth + 'sessions', customer)
    assert 'owner' in portal.profile(b)['roles']
    org, = portal.request(b, '/api/v1/organizations')['items']
    path = '/api/v1/organizations/' + org['id']
    for cfg in (a, b):
        assert portal.request(cfg, '/api/v1/public/catalog')['items'] == []
        assert portal.request(cfg, path + '/payment-methods') == {'items': []}
        portal.request(cfg, path + '/orders/' + '0' * 32 + '/checkout', {}, want=404)

    auth = '/api/v1/admin/auth/'
    login = staff.request(b, auth + 'sessions', operator)
    assert login['status'] == 'mfa_required' and not staff.cookie
    staff.request(a, '/api/v1/admin/me', want=401)
    proof = dict(challenge_id=login['challenge_id'], code=code(operator['email']))
    staff.request(a, auth + 'mfa', proof)
    staff.request(b, auth + 'mfa', proof, want=401)
    assert staff.profile(b)['roles'] == ['machine']
    staff.request(b, '/api/v1/admin/me', want=401,
                  headers={'Cookie': portal.cookie.replace('__Host-portal=', '__Host-console=')})
    portal.request(a, '/api/v1/me', want=401,
                   headers={'Cookie': staff.cookie.replace('__Host-console=', '__Host-portal=')})
    staff.request(a, '/readyz', headers={'Host': 'localhost'}, want=421)
    assert not staff.request(a, '/api/v1/admin/machines')['items']
    return path


def account_security(a, b, cert, code):
    clients = [Website('portal', cert) for _ in range(2)]
    first, second = clients
    email = 'security@example.test'
    customer = dict(email=email, password=secrets.token_urlsafe(24))
    auth = '/api/v1/auth/'
    me = '/api/v1/me'
    def challenge(address, purpose):
        return first.request(a, auth + 'email-challenges', dict(email=address, purpose=purpose))

    proof = challenge(email, 'register')
    first.request(b, auth + 'registrations', dict(customer, challenge_id=proof['resource_id'], code=code(email)))
    for site, cfg in zip(clients, (a, b)):
        site.request(cfg, auth + 'sessions', customer)
    sessions = me + '/sessions'
    ids = {first.profile(b)['session_id'], second.profile(a)['session_id']}
    assert len(ids) == 2 and {row['id'] for row in first.request(b, sessions)['items']} == ids
    first.request(b, sessions + '/' + second.profile(a)['session_id'], method='DELETE', headers={'If-Match': '*'})
    second.request(a, me, want=401)
    second.request(b, auth + 'sessions', customer)
    unknown = challenge('missing@example.test', 'recover')
    reset = challenge(email, 'recover')
    assert reset.keys() == unknown.keys() and reset['status'] == unknown['status'] == 'challenge_requested'
    assert len(reset['resource_id']) == len(unknown['resource_id']) == 32
    body = dict(challenge_id=reset['resource_id'], code=code(email), new_password=secrets.token_urlsafe(24))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(site.request, cfg, auth + 'recoveries', body, want=(200, 401))
                   for site, cfg in zip(clients, (a, b))]
        assert sorted(f.result() for f in results) == [200, 401]
    assert code(email) == ''
    for site, cfg in zip(clients, (b, a)):
        site.request(cfg, me, want=401)
        site.request(cfg, auth + 'sessions', customer, want=401)
        site.request(cfg, auth + 'sessions', dict(customer, password=body['new_password']))
    change = dict(old_password=body['new_password'], new_password=secrets.token_urlsafe(24))
    first.request(b, me + '/password-changes', change, headers={'X-CSRF-Token': 'bad'}, want=403)
    first.request(a, me + '/password-changes', change)
    assert code(email) == ''
    for site, cfg in zip(clients, (b, a)):
        site.request(cfg, me, want=401)
    second.request(b, auth + 'sessions', dict(customer, password=change['new_password']))
    assert second.profile(a)['email'] == email
    enroll = second.request(a, me + '/mfa/challenges', dict(action='enable', password=change['new_password']))
    second.request(b, me + '/mfa', dict(action='enable', challenge_id=enroll['resource_id'], code=code(email)))
    second.request(a, me, want=401)
    login = first.request(b, auth + 'sessions', dict(customer, password=change['new_password']))
    assert login['status'] == 'mfa_required' and 'csrf_token' not in login
    first.request(a, me, want=401)
    proof = dict(challenge_id=login['challenge_id'], code=code(email))
    first.request(a, auth + 'mfa', proof)
    second.request(b, auth + 'mfa', proof, want=401)
    assert first.profile(b)['email_mfa']
    print('OK  Cross-replica customer MFA enrollment, TLS challenge and one-time verification')
    print('OK  Concurrent one-time recovery, TLS alerts, remote logout and password invalidation on both replicas')


def wait_for(read, ready):
    deadline = monotonic() + 20
    while monotonic() < deadline:
        result = read()
        if ready(result):
            return result
        sleep(0.1)
    raise RuntimeError('timed out waiting for EdgeNode transition')


def enroll(stack, directory, env, cfg, staff, resource):
    enrollment = staff.request(cfg, resource + '/enrollments', dict(
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()))
    assert enrollment['endpoints'] == cfg['control']['endpoints']
    state = directory / 'node'
    token = write(directory / 'enrollment.token', enrollment['value'])
    node = Path(os.environ['EDGE_NODE_BIN']).resolve(strict=True)
    result = subprocess.run([node, 'enroll', '--ca', cfg['control']['ca_file'], '--state', state,
                             '--endpoints', ','.join(enrollment['endpoints']), '--token-file', token],
                            env=env, capture_output=True, timeout=15)
    Path(token).unlink()
    assert result.returncode == 0 and result.stdout.decode().strip() == enrollment['id']
    return start(stack, [node, 'run', '--state', state], env)


def exercise(stack, directory):
    admin, app, sql = database(stack, directory)
    cert = certificates(directory / 'primary')
    smtp, code = stack.enter_context(mailbox(cert))
    a, b = configuration(directory, app, cert, smtp)
    path_a, path_b = write(directory / 'a.json', a), write(directory / 'b.json', b)
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith('EDGE_') and k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy')}
    env['SSL_CERT_FILE'] = cert['ca_file']

    def command(*args, reject=False):
        result = subprocess.run([api, *args], env=env, capture_output=True, timeout=30)
        assert result.returncode == (1 if reject else 0), (args[0], result.returncode)

    migration = write(directory / 'migration.json', dict(database=admin))
    command('serve', '--config', path_a, reject=True)
    for _ in range(2):
        command('migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql')
    assert sql('SELECT COUNT(*) FROM identities') == '0'
    assert sql('SELECT COUNT(*) FROM machine_pools') == '1'
    operator = dict(email='machine-operator@example.test', password=secrets.token_urlsafe(24))
    password = write(directory / 'staff-password', operator['password'])
    command('create-staff', '--email-mfa', '--config', path_a, '--role', 'machine', '--email', operator['email'],
            '--password-file', password)
    portal, staff = Website('portal', cert), Website('console', cert)
    sites = (portal, staff)
    invalid = write(directory / 'bad-ingress.json',
                    dict(a, portal=dict(a['portal'], trusted_proxy_ips=['0.0.0.0'])))
    command('serve', '--config', invalid, reject=True)
    assert sql("SELECT COUNT(*) FROM settings_versions WHERE category='edge-api.cluster'") == '0'
    first = serve(stack, api, env, path_a, a, sites)
    bad_key = write(directory / 'wrong-secret', secrets.token_urlsafe(32))
    other = certificates(directory / 'other')
    for override in (dict(web_secret_file=bad_key), dict(control_secret_file=bad_key),
                     dict(portal=dict(b['portal'], origin='https://localhost:2443')),
                     dict(control=dict(b['control'], **other))):
        invalid = write(directory / 'invalid.json', dict(b, **override))
        command('serve', '--config', invalid, reject=True)
    second = serve(stack, api, env, path_b, b, sites)
    assert sql('SELECT COUNT(*) FROM identities') == '1'
    for table in ('products', 'payment_channels', 'forward_control'):
        assert sql('SELECT COUNT(*) FROM ' + table) == '0'
    print('OK  Explicit migration and staff setup, restricted application account, cluster identity checks')

    org = login(a, b, portal, staff, operator, code)
    account_security(a, b, cert, code)
    projects = portal.request(b, org + '/projects')
    customer = portal.profile(a)
    operator_profile = staff.profile(a)

    # Disconnect this test's random account alone. Never shut down or
    # alter global settings on the shared MariaDB test instance.
    account = f"'{app['user']}'@'localhost'"
    sql(f'ALTER USER {account} ACCOUNT LOCK')
    try:
        sql(f'KILL USER {account}')
        for cfg in (a, b):
            for site in sites:
                site.request(cfg, '/livez')
                assert not site.request(cfg, '/readyz', want=503)
    finally:
        sql(f'ALTER USER {account} ACCOUNT UNLOCK')
    for cfg in (a, b):
        portal.wait_ready(cfg)
        assert portal.profile(cfg) == customer and staff.profile(cfg) == operator_profile
    print('OK  Both replicas leave readiness while the test database account is unavailable and recover')

    machines = '/api/v1/admin/machines'
    machine = dict(name='edge-a', fault_domain='local-a', forward_proxy=True, http_port=18082, socks5_port=18083)
    staff.request(a, machines, dict(machine, http_port=18083), want=400)
    staff.request(b, machines, machine, headers={'X-CSRF-Token': portal.csrf}, want=403)
    key = {'Idempotency-Key': secrets.token_hex(16)}
    machine_id = staff.request(b, machines, machine, headers=key)['resource_id']
    assert staff.request(a, machines, machine, headers=key)['resource_id'] == machine_id
    assert sql('SELECT http_port,socks_port FROM forward_control') == '18082\t18083'
    staff.request(a, machines, dict(machine, name='edge-b'), want=409)
    other_id = staff.request(a, machines, dict(name='edge-b', fault_domain='local-a'))['resource_id']
    page = staff.request(a, machines + '?limit=1')
    cursor = machines + '?limit=1&cursor=' + page['next_cursor']
    print('OK  Local TLS mail, registration, MFA, cross-replica CSRF, idempotency, no sandbox routes')

    resource = machines + '/' + machine_id
    node = enroll(stack, directory, env, b, staff, resource)
    online = wait_for(lambda: staff.request(b, resource), lambda item: item['lifecycle'] == 'online')
    assert first.poll() is None
    first.kill()
    first.wait(timeout=5)
    assert portal.profile(b) == customer and staff.profile(b) == operator_profile
    last = staff.request(b, cursor)
    assert {page['items'][0]['id'], last['items'][0]['id']} == {machine_id, other_id}
    switched = wait_for(lambda: staff.request(b, resource), lambda item:
                        item['lifecycle'] == 'online' and item['owner_api'] != online['owner_api'])
    assert int(switched['session_epoch']) > int(online['session_epoch'])
    job = staff.request(b, resource + '/probes', {})['resource_id']
    result = wait_for(lambda: staff.request(b, resource + '/probes/' + job),
                      lambda item: item['state'] == 'completed')
    assert result['receipt_id'] and result['executed_under_epoch'] == switched['session_epoch']
    print('OK  Abrupt loss of a complete API process, session and cursor continuity, EdgeNode failover')

    stop(second)
    assert second.returncode == 0
    serve(stack, api, env, path_a, a, sites)
    assert portal.profile(a) == customer and staff.profile(a) == operator_profile
    assert portal.request(a, org + '/projects') == projects
    assert staff.request(a, cursor)['items'][0]['id'] == last['items'][0]['id']
    recovered = wait_for(lambda: staff.request(a, resource), lambda item:
                         item['lifecycle'] == 'online' and item['owner_api'] != switched['owner_api'])
    assert node.poll() is None and int(recovered['session_epoch']) > int(switched['session_epoch'])
    serve(stack, api, env, path_b, b, sites)
    for site, profile, sessions, me in (
        (portal, customer, '/api/v1/me/sessions/', '/api/v1/me'),
        (staff, operator_profile, '/api/v1/admin/auth/sessions/', '/api/v1/admin/me'),
    ):
        site.request(b, sessions + profile['session_id'], method='DELETE', headers={'If-Match': '*'})
        site.request(a, me, want=401)
    print('OK  Full API restart, persisted projects, machine credentials, sessions, distributed logout')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    # Unwind the ExitStack on CI termination so the dedicated account, schema,
    # child processes and temporary credentials are cleaned up on interruption.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix='edge-replicas-')))
        exercise(stack, work.resolve())
