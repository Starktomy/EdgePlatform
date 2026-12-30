"""Exercise relay setup, verified updates and MFA across two production replicas."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import signal
import subprocess
from tempfile import TemporaryDirectory
from time import sleep

from replica_smoke import ROOT, Website, certificates, configuration, database, mailbox, serve, stop, write


def exercise(stack, work):
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    admin, app, sql = database(stack, work)
    cert = certificates(work / 'primary')
    env = dict(os.environ, SSL_CERT_FILE=cert['ca_file'])
    username, password = 'relay-user', secrets.token_urlsafe(24)
    smtp, code = stack.enter_context(mailbox(cert, auth=(username, password)))
    other, other_code = stack.enter_context(mailbox(cert))
    a, b = configuration(work, app, cert, smtp)
    del a['smtp'], b['smtp']
    path_a = write(work / 'a.json', a)
    path_b = write(work / 'b.json', b)
    migrate = write(work / 'migration.json', dict(database=admin))

    def command(*args, reject=False):
        out = subprocess.run([api, *args], env=env, capture_output=True, timeout=30)
        assert out.returncode == int(reject), (args[0], out.returncode)
        return out.stdout.decode().strip()

    command('migrate', '--config', migrate, '--schema', ROOT / 'db/schema.sql')
    operator = dict(email='admin@example.test', password=secrets.token_urlsafe(24))
    machine = dict(email='machine@example.test', password=secrets.token_urlsafe(24))
    for role, account in [('superadmin', operator), ('machine', machine)]:
        command('create-staff', '--config', path_a, '--role', role, '--email', account['email'],
                '--password-file', write(work / role, account['password']))
    staff, portal = Website('console', cert), Website('portal', cert)
    sites = (staff, portal)
    first = serve(stack, api, env, path_a, a, sites)
    serve(stack, api, env, path_b, b, sites)
    command('check-config', '--join', '--config', path_b)
    grant = ('smtp-setup', '--config', path_a, '--email')
    command(*grant, machine['email'], reject=True)
    proof = command(*grant, operator['email']).splitlines()[-1]
    setup = '/api/v1/admin/auth/smtp-setup'
    settings = '/api/v1/admin/settings/smtp'
    relay = dict(smtp, username=username, password=password)
    body = dict(operator, code=proof, smtp=relay)
    portal.request(a, setup, body, want=404)
    staff.request(a, settings, want=401)
    staff.request(b, setup, dict(body, code=proof+'x'), want=401)
    staff.request(b, setup, dict(body, smtp=dict(relay, password='invalid')), want=422)
    assert sql('SELECT COUNT(*) FROM platform_settings') == '0'
    assert staff.request(b, setup, body) == {'configured': True}
    assert code(operator['email']) == 'smtp_test'
    staff.request(a, setup, body, want=403)
    command(*grant, operator['email'], reject=True)
    assert sql('SELECT COUNT(*) FROM login_sessions') == '0'
    assert password.encode().hex() not in sql("SELECT HEX(ciphertext) FROM platform_settings").lower()
    print('OK  Setup without SMTP files, operator proof, rejected relay, no setup session or replay')

    def login(client, replica, account, receive):
        path = '/api/v1/admin/auth/'
        challenge = client.request(replica, path + 'sessions', account)
        assert challenge['status'] == 'mfa_required' and not client.cookie
        client.request(replica, path + 'mfa', dict(challenge_id=challenge['challenge_id'], code=receive(account['email'])))

    login(staff, b, operator, code)
    view = staff.request(a, settings)
    assert view['revision'] == 1 and view['configured'] and 'password' not in view
    assert view['address'] == smtp['address'] and view['username'] == username

    def save(replica, revision, value, want=200):
        headers = {'If-Match': f'"{revision}"'} if revision else {}
        return staff.request(replica, settings, value, method='PUT', headers=headers, want=want)

    edit = dict(smtp, username=username, password='')
    edit['from'] = 'updated@example.test'
    save(a, None, edit, 428)
    save(a, 1, dict(edit, address=other['address']), 400)
    save(a, 1, dict(edit, username='new-login'), 400)
    save(a, 1, dict(edit, password='wrong'), 422)
    assert staff.request(a, settings) == view
    changed = save(a, 1, edit)
    assert code(operator['email']) == 'smtp_test'
    assert changed['revision'] == 2 and changed['from'] == edit['from'] and 'password' not in changed
    save(b, 1, edit, 412)
    changed = save(b, 2, other)
    assert other_code(operator['email']) == 'smtp_test'
    assert changed['revision'] == 3 and changed['username'] == ''
    sleep(5.5)
    restricted = Website('console', cert)
    login(restricted, a, machine, other_code)
    restricted.request(a, settings, want=403)
    restricted.request(a, settings, relay, method='PUT', headers={'If-Match': '"3"'}, want=403)
    print('OK  Real AUTH PLAIN over TLS, MFA, redaction, stale updates, role checks and cross-replica reload')

    stop(first)
    a['smtp'] = dict(smtp, username=username, password_file=str(work / 'deleted-file'))
    write(Path(path_a), a)
    serve(stack, api, env, path_a, a, sites)
    assert staff.request(a, settings) == changed
    login(Website('console', cert), a, operator, other_code)
    print('OK  Restart uses encrypted settings even with a missing legacy secret')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix='edge-mail-')))
        exercise(stack, work.resolve())
