"""Exercise EdgeAPI against its own temporary MariaDB process, never an existing server."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from replica_smoke import (LOOPBACK, ROOT, Website, certificates, configuration, enroll, login,
                           mailbox, serve, stop, wait_for, write)


class LocalMariaDB:
    """The only administrative connection uses a socket inside this run's private directory."""

    def __init__(self, stack, directory, env, *, server_id=None, standby=False):
        base = Path(os.environ.get('MARIADB_BASEDIR', '/usr')).resolve(strict=True)
        self.directory = directory
        self.env = env.copy()
        self.data = directory / 'data'
        self.socket = directory / 'mariadb.sock'
        self.pid_file = directory / 'mariadb.pid'
        self.user = pwd.getpwuid(os.geteuid()).pw_name
        if not re.fullmatch(r'[a-zA-Z0-9_-]+', self.user):
            raise ValueError('A simple local OS account name is required for socket authentication')
        self.client = [os.environ.get('MARIADB_BIN', str(base / 'bin/mariadb')), '--no-defaults',
                       '--protocol=socket', '--socket=' + str(self.socket), '--user=' + self.user, '-NB']
        self.proc = None
        stack.callback(self.shutdown)
        # Do not pass --user to the installer. Distribution scripts can use it
        # to chown system plugin files. Bootstrap only this disposable datadir.
        args = ['--no-defaults', '--basedir=' + str(base), '--datadir=' + str(self.data),
                '--skip-name-resolve', '--innodb-buffer-pool-size=64M', '--innodb-log-file-size=16M']
        subprocess.run([base / 'bin/mariadb-install-db', *args, '--skip-test-db', '--skip-networking',
                        '--force', '--auth-root-authentication-method=socket',
                        '--auth-root-socket-user=' + self.user], cwd=directory, env=env,
                       stdout=subprocess.DEVNULL, check=True, timeout=60)
        # The service and SQL server have different trust roots. The SQL
        # certificate deliberately has no DNS SAN for the hostname test.
        tls = directory / 'db-tls'
        self.cert = certificates(tls)
        write(tls / 'ip.ext', 'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n'
              'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n')
        subprocess.run(['openssl', 'x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem',
                        '-CAkey', 'ca.key', '-days', '5', '-set_serial', '3', '-extfile', 'ip.ext',
                        '-out', 'server.pem'], cwd=tls, env=env, check=True, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with socket.socket() as sock:
            sock.bind((LOOPBACK, 0))
            self.port = sock.getsockname()[1]
        self.command = [base / 'sbin/mariadbd', *args, '--user=' + self.user,
                        '--bind-address=' + LOOPBACK, '--port=' + str(self.port),
                        '--socket=' + str(self.socket), '--pid-file=' + str(self.pid_file),
                        '--require-secure-transport', '--ssl-ca=' + self.cert['ca_file'],
                        '--ssl-cert=' + self.cert['cert_file'], '--ssl-key=' + self.cert['key_file'],
                        '--log-error=' + str(directory / 'mariadb.log')]
        if server_id is not None:
            self.command.extend([f'--server-id={server_id}', '--binlog-format=ROW', '--sync-binlog=1',
                                 '--log-bin=edge-bin', '--relay-log=edge-relay', '--log-slave-updates',
                                 '--skip-slave-start', '--read-only=' + ('1' if standby else '0')])

    def sql(self, query):
        # Only the process we started can be the target of SET GLOBAL. Never
        # discover a server via a default socket, PID search or system service.
        if (self.proc is None or self.proc.poll() is not None or not self.socket.is_socket()
                or self.pid_file.read_text().strip() != str(self.proc.pid)):
            raise RuntimeError('Test MariaDB process is unavailable')
        result = subprocess.run(self.client, cwd=self.directory, env=self.env, input=query,
                                text=True, capture_output=True, timeout=10)
        if result.returncode:
            raise RuntimeError('Private database command failed: ' + query.split()[0])
        return result.stdout.strip()

    def start(self):
        assert self.proc is None and not self.socket.exists() and not self.pid_file.exists()
        self.proc = subprocess.Popen(self.command, cwd=self.directory, env=self.env, stdin=subprocess.DEVNULL)
        deadline = monotonic() + 25
        while self.proc.poll() is None and monotonic() < deadline:
            if self.socket.is_socket() and self.pid_file.is_file():
                try:
                    status = self.sql('SELECT @@datadir, @@socket, @@bind_address, @@port, '
                                      '@@have_ssl, @@require_secure_transport')
                except RuntimeError:
                    pass
                else:
                    assert status.split('\t') == [str(self.data) + '/', str(self.socket), LOOPBACK,
                                                  str(self.port), 'YES', '1']
                    return
            sleep(0.1)
        raise RuntimeError('Private MariaDB startup failed')

    def shutdown(self):
        if self.proc is not None:
            stop(self.proc)
            assert self.proc.returncode == 0
            self.proc = None


def private_environment(work):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('EDGE_', 'MYSQL', 'MARIADB', 'TEST_DB_'))
           and k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy')}
    env.update(HOME=str(work), TMPDIR=str(work))
    return env


def migrate(work, env, api, db, port, ca_file):
    name = 'edge' + secrets.token_hex(8)
    db_password = secrets.token_hex(32)
    pwd_file = write(work / 'db-password', db_password)
    db.sql(f"CREATE DATABASE {name}; CREATE USER '{name}'@'{LOOPBACK}' IDENTIFIED BY "
           f"'{db_password}' REQUIRE SSL; GRANT SELECT, INSERT, UPDATE, DELETE "
           f"ON {name}.* TO '{name}'@'{LOOPBACK}'")
    admin = dict(name=name, user=db.user, socket=str(db.socket))
    migration = write(work / 'migration.json', dict(database=admin))
    subprocess.run([api, 'migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql'],
                   env=env, check=True, timeout=30)

    return dict(name=name, user=name, password_file=pwd_file, address=f'{LOOPBACK}:{port}', ca_file=ca_file)


def exercise(stack, work):
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    env = private_environment(work)
    db = LocalMariaDB(stack, work, env)
    db.start()
    app = migrate(work, env, api, db, db.port, db.cert['ca_file'])
    cert = certificates(work / 'service-tls')
    env['SSL_CERT_FILE'] = cert['ca_file']
    smtp, code = stack.enter_context(mailbox(cert))
    a, b = configuration(work, app, cert, smtp)
    configs = [write(work / f'replica-{i}.json', cfg) for i, cfg in enumerate((a, b))]

    # Use only loopback addresses, even for the hostname mismatch test.
    local = {addr[0] for *_, addr in socket.getaddrinfo('localhost', db.port, type=socket.SOCK_STREAM)}
    if LOOPBACK not in local or not local <= {LOOPBACK, '::1'}:
        raise RuntimeError('The hostname test requires localhost to resolve to IPv4 loopback')
    for bad, reason in ((dict(ca_file=cert['ca_file']), b'unknown authority'),
                        (dict(address=f'localhost:{db.port}'), b'localhost')):
        path = write(work / 'invalid.json', dict(a, database=dict(app, **bad)))
        trial = subprocess.run([api, 'serve', '--config', path], env=env, capture_output=True, timeout=10)
        # An unrelated connection/login failure must not count as TLS rejection.
        assert trial.returncode == 1 and b'x509:' in trial.stderr and reason in trial.stderr

    # Use the same TLS-only account for a restricted dump and restore to a
    # separate empty database. No DROP, LOCK TABLES or FILE privilege is needed.
    snapshot = work / 'transfer.sql'
    subprocess.run([api, 'backup', '--config', configs[0], '--output', snapshot],
                   env=env, stdout=subprocess.DEVNULL, check=True, timeout=30)
    target = 'restore' + secrets.token_hex(8)
    db.sql(f"CREATE DATABASE {target}; GRANT SELECT, CREATE, INSERT, REFERENCES ON {target}.* "
           f"TO '{app['user']}'@'{LOOPBACK}'")
    restore_config = write(work / 'restore.json', dict(database=dict(app, name=target)))
    with snapshot.open('rb') as stream:
        checksum = hashlib.file_digest(stream, 'sha256').hexdigest()
    subprocess.run([api, 'restore', '--config', restore_config, '--input', snapshot, '--sha256', checksum],
                   env=env, check=True, timeout=30)
    assert db.sql(f'SELECT COUNT(*) FROM {target}.edge_schema_migrations') == db.sql(
        f"SELECT COUNT(*) FROM {app['name']}.edge_schema_migrations")
    print('OK  TLS-only MariaDB backup and restricted empty-target restore')

    operator = dict(email='machine@example.test', password=secrets.token_urlsafe(24))
    password = write(work / 'staff-password', operator['password'])
    subprocess.run([api, 'create-staff', '--email-mfa', '--config', configs[0], '--role', 'machine',
                    '--email', operator['email'], '--password-file', password],
                   env=env, check=True, timeout=15)
    portal, staff = Website('portal', cert), Website('console', cert)
    processes = [serve(stack, api, env, path, cfg, (portal, staff))
                 for path, cfg in zip(configs, (a, b))]
    org = login(a, b, portal, staff, operator, code)
    customer, employee = portal.profile(a), staff.profile(b)
    projects = portal.request(a, org + '/projects')
    print('OK  Both replicas use TLS to a private MariaDB writer and reject unknown CA and wrong hostname')

    def health(expected):
        for replica in (a, b):
            for site in (portal, staff):
                assert not site.request(replica, '/livez')
                if expected == 200:
                    site.wait_ready(replica)
                else:
                    assert not site.request(replica, '/readyz', want=expected)

    db.sql('SET GLOBAL read_only=1')
    try:
        assert db.sql('SELECT @@GLOBAL.read_only') == '1'
        health(503)
        portal.request(a, '/api/v1/me', want=503)
        staff.request(b, '/api/v1/admin/me', want=503)
    finally:
        db.sql('SET GLOBAL read_only=0')
    health(200)
    print('OK  Read-only writer removed both replicas from readiness while all HTTPS listeners stayed live')

    machines = '/api/v1/admin/machines'
    resource = machines + '/' + staff.request(a, machines, dict(name='original', fault_domain='local'))['resource_id']
    node = enroll(stack, work, env, a, staff, resource)
    online = wait_for(lambda: staff.request(b, resource), lambda item: item['lifecycle'] == 'online')
    db.shutdown()
    health(503)
    portal.request(a, '/api/v1/me', want=503)
    staff.request(b, '/api/v1/admin/me', want=503)
    # Let the active stream observe at least one failed heartbeat.
    sleep(3)
    health(503)
    db.start()
    health(200)
    assert node.poll() is None and all(proc.poll() is None for proc in processes)
    for cfg in (a, b):
        assert portal.profile(cfg) == customer and staff.profile(cfg) == employee
        assert portal.request(cfg, org + '/projects') == projects
    added = staff.request(b, machines, dict(name='after', fault_domain='local'))['resource_id']
    assert staff.request(a, machines + '/' + added)['name'] == 'after'
    recovered = wait_for(lambda: staff.request(b, resource), lambda item:
                         item['lifecycle'] == 'online' and int(item['session_epoch']) > int(online['session_epoch']))
    probe = resource + '/probes'
    job = staff.request(a, probe, {})['resource_id']
    receipt = wait_for(lambda: staff.request(b, probe + '/' + job), lambda item: item['state'] == 'completed')
    assert receipt['receipt_id'] and receipt['executed_under_epoch'] == recovered['session_epoch']
    print('OK  MariaDB restart preserved both API processes, sessions, writes, node reconnect and probe receipts')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        directory = stack.enter_context(TemporaryDirectory(prefix='edge-db-'))
        exercise(stack, Path(directory).resolve())
