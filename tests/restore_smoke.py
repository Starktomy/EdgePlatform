"""Restore a real logical MariaDB backup into a second disposable EdgePlatform database."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import signal
import subprocess
from tempfile import TemporaryDirectory

from replica_smoke import (ROOT, Website, certificates, configuration, database, enroll, login,
                           mailbox, serve, start, stop, wait_for, write)


def client_args(directory, app):
    # database() generates a hex-only password. Do not pass it through argv,
    # the environment, the backup or the database client's error output.
    password = Path(app['password_file']).read_text()
    defaults = write(directory / 'client.cnf', f'[client]\npassword={password}\n')
    return ['--defaults-file=' + defaults, '--protocol=socket', '--socket=' + app['socket'],
            '--user=' + app['user']]


def copy_database(work, source, target, target_sql):
    # Use separate database-scoped identities. No --databases, CREATE DATABASE,
    # USE, DROP or global privileges are needed to restore this schema.
    backup = work / 'snapshot.sql'
    dump = [os.environ.get('MARIADB_DUMP_BIN', 'mariadb-dump'), *client_args(work, source),
            '--single-transaction', '--hex-blob', '--quick', '--no-tablespaces', '--skip-triggers',
            '--skip-add-drop-table', '--skip-add-locks', '--skip-disable-keys', source['name']]
    with backup.open('xb') as output:
        subprocess.run(dump, stdout=output, stderr=subprocess.DEVNULL, timeout=60, check=True)
    assert backup.stat().st_mode & 0o777 == 0o600 and backup.stat().st_size > 0

    target_user = f"'{target['user']}'@'localhost'"
    grants = f"CREATE, REFERENCES ON {target['name']}.*"
    target_sql(f'GRANT {grants} TO {target_user}')
    try:
        client = [os.environ.get('MARIADB_BIN', 'mariadb'), *client_args(work / 'target', target),
                  '--binary-mode', '--database=' + target['name']]
        with backup.open('rb') as snapshot:
            subprocess.run(client, stdin=snapshot, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=60, check=True)
    finally:
        target_sql(f'REVOKE {grants} FROM {target_user}')


def exercise(stack, work):
    admin, source, source_sql = database(stack, work)
    cert = certificates(work / 'tls')
    smtp, code = stack.enter_context(mailbox(cert))
    original, _ = configuration(work, source, cert, smtp)
    original['control']['endpoints'] = [original['control']['listen']]
    config_path = write(work / 'original.json', original)
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    node = Path(os.environ['EDGE_NODE_BIN']).resolve(strict=True)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith('EDGE_') and k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy')}
    env['SSL_CERT_FILE'] = cert['ca_file']

    migration = write(work / 'migration.json', dict(database=admin))
    subprocess.run([api, 'migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql'],
                   env=env, timeout=30, check=True)
    operator = dict(email='restore@example.test', password=secrets.token_urlsafe(24))
    password = write(work / 'staff-password', operator['password'])
    subprocess.run([api, 'create-staff', '--email-mfa', '--config', config_path, '--role', 'machine',
                    '--email', operator['email'], '--password-file', password],
                   env=env, timeout=15, check=True)

    portal, staff = Website('portal', cert), Website('console', cert)
    service = serve(stack, api, env, config_path, original, (portal, staff))
    org = login(original, original, portal, staff, operator, code)
    customer, operator_profile = portal.profile(original), staff.profile(original)
    projects = portal.request(original, org + '/projects')

    # Persist both a usable and a logged-out session for the same identity.
    logged_out = Website('console', cert)
    auth = '/api/v1/admin/auth/'
    challenge = logged_out.request(original, auth + 'sessions', operator)
    logged_out.request(original, auth + 'mfa', dict(challenge_id=challenge['challenge_id'],
                                                    code=code(operator['email'])))
    session = logged_out.profile(original)['session_id']
    logged_out.request(original, auth + 'sessions/' + session, method='DELETE', headers={'If-Match': '*'})
    logged_out.request(original, '/api/v1/admin/me', want=401)

    def register(name):
        directory = work / name
        directory.mkdir(mode=0o700)
        base = '/api/v1/admin/machines'
        machine_id = staff.request(original, base, dict(name=name, fault_domain='local'))['resource_id']
        resource = base + '/' + machine_id
        proc = enroll(stack, directory, env, original, staff, resource)
        info = wait_for(lambda: staff.request(original, resource), lambda m: m['lifecycle'] == 'online')
        stop(proc)
        wait_for(lambda: staff.request(original, resource), lambda m: 'owner_api' not in m)
        return resource, info

    active, before = register('active')
    revoked, _ = register('revoked')
    staff.request(original, revoked + '/revocations', {'reason': 'restore test'})
    assert staff.request(original, revoked)['lifecycle'] == 'revoked'
    # A durable job submitted after the node disconnects must be picked up only
    # by the restarted node attached to the restored database.
    job = staff.request(original, active + '/probes', {})['resource_id']
    probe = active + '/probes/' + job
    assert staff.request(original, probe)['state'] == 'queued'
    stop(service)
    assert service.returncode == 0
    print('OK  Original service stopped with customer and staff sessions, a revoked machine and a queued probe')

    target_dir = work / 'target'
    target_dir.mkdir(mode=0o700)
    _, target, target_sql = database(stack, target_dir)
    assert source['name'] != target['name'] and source['user'] != target['user']
    source_user = f"'{source['user']}'@'localhost'"
    source_sql(f"REVOKE INSERT, UPDATE, DELETE ON {source['name']}.* FROM {source_user}")
    copy_database(work, source, target, target_sql)
    # Fence the old application account before booting the restored copy.
    source_sql(f'ALTER USER {source_user} ACCOUNT LOCK')
    ledger = 'SELECT version,source_sha256,structure_sha256,applied_at FROM edge_schema_migrations'
    assert target_sql(ledger) == source_sql(ledger)
    records = 'SELECT HEX(cert_digest),HEX(machine_id),HEX(leaf_der),revoked_at FROM machine_credentials ORDER BY cert_digest'
    assert target_sql(records) == source_sql(records)
    assert target_sql('SELECT COUNT(*) FROM machine_credentials WHERE revoked_at IS NOT NULL') == '1'
    print('OK  Private single-transaction dump restored by a separate database-scoped account, ledger and binary credentials intact')

    restored = dict(original, database=target)
    restored_path = write(target_dir / 'restored.json', restored)
    serve(stack, api, env, restored_path, restored, (portal, staff))
    assert portal.profile(restored) == customer and staff.profile(restored) == operator_profile
    assert portal.request(restored, org + '/projects') == projects
    logged_out.request(restored, '/api/v1/admin/me', want=401)
    assert staff.request(restored, revoked)['lifecycle'] == 'revoked'
    staff.request(restored, revoked + '/probes', {}, want=409)
    denied = subprocess.run([node, 'renew', '--state', work / 'revoked/node'], env=env,
                            capture_output=True, timeout=15)
    assert denied.returncode == 1 and b'Unauthenticated' in denied.stderr
    print('OK  Restored sessions and project access, logged-out session and revoked node still denied')

    assert staff.request(restored, probe)['state'] == 'queued'
    start(stack, [node, 'run', '--state', work / 'active/node'], env)
    after = wait_for(lambda: staff.request(restored, active), lambda m: m['lifecycle'] == 'online')
    assert after['id'] == before['id'] and int(after['session_epoch']) > int(before['session_epoch'])
    result = wait_for(lambda: staff.request(restored, probe), lambda r: r['state'] == 'completed')
    assert result['receipt_id'] and result['executed_under_epoch'] == after['session_epoch']
    receipts = 'SELECT COUNT(*) FROM machine_probes WHERE receipt_id IS NOT NULL'
    assert target_sql(receipts) == '1' and source_sql(receipts) == '0'
    print('OK  Original EdgeNode identity reconnected without enrollment and completed the restored probe only in the target')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        directory = stack.enter_context(TemporaryDirectory(prefix='edge-restore-'))
        exercise(stack, Path(directory).resolve())
