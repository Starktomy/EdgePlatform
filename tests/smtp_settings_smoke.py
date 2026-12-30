"""Exercise relay setup, verified updates and MFA across two production replicas."""
from contextlib import ExitStack
import os
import json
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

    initial = work / 'initial-admin.json'
    command('migrate', '--config', migrate, '--schema', ROOT / 'db/schema.sql', '--initial-admin-file', initial)
    assert initial.stat().st_mode & 0o777 == 0o400
    operator = json.loads(initial.read_text())
    assert operator['email'].endswith('@edge.invalid') and len(operator['password']) >= 32
    initial.unlink()
    command('migrate', '--config', migrate, '--schema', ROOT / 'db/schema.sql', '--initial-admin-file', initial)
    assert not initial.exists()
    machine = dict(email='machine@example.test', password=secrets.token_urlsafe(24))
    command('create-staff', '--config', path_a, '--role', 'machine', '--email', machine['email'],
            '--email-mfa', '--password-file', write(work / 'machine', machine['password']))
    staff, portal = Website('console', cert), Website('portal', cert)
    sites = (staff, portal)
    first = serve(stack, api, env, path_a, a, sites)
    serve(stack, api, env, path_b, b, sites)
    command('check-config', '--join', '--config', path_b)
    settings = '/api/v1/admin/settings/smtp'
    auth = '/api/v1/admin/auth/'
    me = '/api/v1/admin/me'
    factor = me+'/mfa'
    relay = dict(smtp, username=username, password=password)
    portal.request(a, settings, want=404)
    staff.request(a, settings, want=401)
    staff.request(a, auth+'smtp-setup', {}, want=404)
    assert staff.request(a, auth+'sessions', operator)['status'] == 'authenticated'
    assert staff.profile(b)['email_mfa'] is False
    assert staff.request(b, settings) == {'configured':False, 'revision':0}
    changed_pw = secrets.token_urlsafe(30)
    staff.request(b, me+'/password-changes', dict(old_password=operator['password'], new_password=changed_pw))
    staff.request(a, me, want=401)
    staff.request(a, auth+'sessions', operator, want=401)
    operator['password'] = changed_pw
    staff.request(b, auth+'sessions', operator)
    staff.request(a, settings, relay, method='PUT', want=428)
    staff.request(b, settings, dict(relay, password='invalid'), method='PUT',headers={'If-Match':'"0"'},want=422)
    assert sql('SELECT COUNT(*) FROM platform_settings') == '0'
    staff.request(b, settings, relay, method='PUT',headers={'If-Match':'"0"'})
    assert code(relay['from']) == 'smtp_test'
    staff.request(a, settings, relay, method='PUT',headers={'If-Match':'"0"'},want=412)
    assert password.encode().hex() not in sql("SELECT HEX(ciphertext) FROM platform_settings").lower()
    print('OK  Fresh administrator, no SMTP dependency, rotation, no reissue, rejected relay and insert-only setup')
    email = 'admin@example.test'
    enrollment = dict(action='enable', email=email, password=changed_pw)
    challenge = staff.request(b, factor+'/challenges', enrollment)
    confirm = dict(action='enable', email=email, challenge_id=challenge['resource_id'], code=code(email))
    staff.request(a, factor, dict(confirm, email='another@example.test'), want=401)
    staff.request(a, factor, confirm)
    staff.request(b, me, want=401)
    staff.request(a, auth+'sessions', operator, want=401)
    operator['email'] = email
    staff = Website('console', cert)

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
    challenge = staff.request(a, factor+'/challenges', dict(action='disable', password=changed_pw))
    staff.request(b, factor, dict(action='disable', challenge_id=challenge['resource_id'], code=other_code(email)))
    staff.request(a, me, want=401)
    assert staff.request(b, auth+'sessions', operator)['status'] == 'authenticated'
    assert staff.profile(a)['email_mfa'] is False
    print('OK  Restart uses encrypted settings even with a missing legacy secret')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix='edge-mail-')))
        exercise(stack, work.resolve())
