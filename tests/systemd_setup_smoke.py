"""Run the packaged installer in private host trees with a simulated unit manager."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from database_restart_smoke import LocalMariaDB, private_environment
from replica_smoke import ROOT, Website, certificates, configuration, mailbox, wait_for, write


def isolate():
    if len(sys.argv) == 1:
        os.execvp('unshare', ['unshare', '--mount', '--net', '--pid', '--fork', '--mount-proc',
                              '--kill-child', '--propagation', 'private', sys.executable, __file__, 'isolated'])
    assert os.getpid() == 1 and sys.argv[1:] == ['isolated']
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    assert len(subprocess.check_output(['ip', '-br', 'link']).splitlines()) == 1


def host(work, name):
    root = work / name
    root.mkdir(mode=0o711)
    for folder in ('opt', 'etc', 'etc/systemd', 'etc/systemd/system', 'var', 'var/lib'):
        (root / folder).mkdir()
        (root / folder).chmod(0o755)
    root.chmod(0o711)
    (root / 'input').mkdir(mode=0o700)
    return root


def install_stubs(work):
    tools = work / 'bin'
    tools.mkdir()
    tools.chmod(0o755)
    nobody = pwd.getpwnam('nobody')
    assert nobody.pw_uid and nobody.pw_gid
    run_as_user = tools / 'runuser'
    run_as_user.write_text(f'''#!/bin/sh
set -eu
[ "$1" = -u ] && [ "$3" = -- ] || exit 3
shift 3
exec setpriv --reuid={nobody.pw_uid} --regid={nobody.pw_gid} --clear-groups "$@"
''')
    run_as_user.chmod(0o755)
    systemctl = tools / 'systemctl'
    systemctl.write_text('''#!/bin/bash
set -eu
if [[ $1 == show ]]; then echo not-found; exit; fi
root=${EDGE_SYSTEM_ROOT:?}
name=${!#}
unit=${name%.service}
case "$1" in
    daemon-reload|enable|disable) ;;
    is-enabled) exit 1 ;;
    is-active) [[ -s $root/service.pid ]] && kill -0 "$(cat "$root/service.pid")" ;;
    restart)
        case $unit in
          edge-api) args=(serve --config "$root/etc/edge-api/server.json") ;;
          edge-node) args=(run --state "$root/var/lib/edge-node") ;;
          *) exit 1 ;;
        esac
        runuser -u "$unit" -- "$root/opt/$unit/current/$unit" "${args[@]}" </dev/null >"$root/service.log" 2>&1 &
        echo "$!" >"$root/service.pid" ;;
    stop) if [[ -s $root/service.pid ]]; then kill "$(cat "$root/service.pid")" || true; fi ;;
    *) exit 1 ;;
esac
''')
    systemctl.chmod(0o755)
    os.environ['PATH'] = f"{tools}:{os.environ['PATH']}"
    return nobody.pw_uid, nobody.pw_gid


def exercise(stack, work):
    os.umask(0o077)
    work.chmod(0o711)
    hosts = Path(write(work / 'hosts', '127.0.0.1 localhost a.edge.test b.edge.test\n'))
    hosts.chmod(0o644)
    subprocess.run(['mount', '--bind', hosts, '/etc/hosts'], check=True)
    db = LocalMariaDB(stack, work, private_environment(work))
    db.start()
    db.socket.chmod(0o777)
    cert = certificates(work / 'web')
    ca = work / 'ca.pem'
    shutil.copyfile(cert['ca_file'], ca)
    ca.chmod(0o644)
    os.environ['SSL_CERT_FILE'] = str(ca)
    smtp, code = stack.enter_context(mailbox(cert))
    owner = install_stubs(work)
    arch = subprocess.check_output(['go', 'env', 'GOARCH'], text=True).strip()
    releases = {}

    def setup(root, mode, *flags, corrupt=False):
        component = 'node' if mode == 'node' else 'api'
        name = f'edge-{component}-linux-{arch}'
        archive = ROOT / 'dist' / (name + '.tar.gz')
        if component not in releases:
            with tarfile.open(archive) as package:
                package.extract(name + '/setup-systemd.py', path=work, filter='data')
            script = work / name / 'setup-systemd.py'
            assert script.read_bytes() == (ROOT / 'deploy/setup-systemd.py').read_bytes()
            spec = importlib.util.spec_from_file_location('systemd_setup', script)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            # Never create host accounts. Exercise permissions using a real non-root UID.
            module.account = lambda service: owner
            releases[component] = module
        module = releases[component]
        os.environ['EDGE_RELEASE_SHA256'] = '0' * 64 if corrupt else hashlib.sha256(archive.read_bytes()).hexdigest()
        args = module.arguments([mode, str(archive), 'smoke', str(root / 'input'), *flags])
        module.setup(args, root)
        assert (root / f'opt/edge-{component}/current').is_symlink()
        assert (root / f'etc/systemd/system/edge-{component}.service').is_file()
        stack.callback(stop, root)

    def stop(root):
        try:
            os.kill(int((root / 'service.pid').read_text()), signal.SIGTERM)
        except ProcessLookupError:
            pass

    def reject(root, *args, **kwargs):
        try:
            setup(root, *args, **kwargs)
        except (ValueError, FileNotFoundError, subprocess.CalledProcessError):
            return
        raise AssertionError('Invalid installation succeeded')

    def inputs(root, cfg, control):
        src = root / 'input'
        cfg = json.loads(json.dumps(cfg))
        for site in ('portal', 'console'):
            for field, suffix in [('key_file', '.key'), ('cert_file', '.pem')]:
                shutil.copyfile(cfg[site][field], src / (site + suffix))
                cfg[site][field] = '/etc/edge-api/' + site + suffix
        cfg.update(control=control, control_secret_file='/etc/edge-api/cluster/control.key',
                   web_secret_file='/etc/edge-api/cluster/web.key')
        write(src / 'server.json', cfg)

    def config(root):
        folder = root / 'etc/edge-api'
        cfg = json.loads((folder / 'server.json').read_text())
        for name in ('portal.key', 'cluster/web.key', 'cluster/machine-ca.key', 'control/server.key', 'db-password'):
            st = (folder / name).stat()
            assert st.st_uid == owner[0] and st.st_mode & 0o777 == 0o400
        assert not (folder / 'migrator-password').exists() and not (folder / 'admin-password').exists()
        return cfg

    def sign_in(replica, email, password, role):
        staff = Website('console', cert)
        login = staff.request(replica, '/api/v1/admin/auth/sessions', dict(email=email, password=password))
        assert login['status'] == 'authenticated' and not staff.profile(replica)['email_mfa']
        assert staff.profile(replica)['roles'] == [role]
        return staff

    a = host(work, 'single')
    template = json.loads((ROOT / 'deploy/edge-api.single.json').read_text())
    template['database']['socket'] = str(db.socket)
    base = configuration(work, template['database'], cert, smtp)[0]
    control = dict(template['control'], listen=base['control']['listen'])
    control['endpoints'] = [control['listen'].replace('127.0.0.1', 'a.edge.test')]
    inputs(a, base, control)
    email, password = 'initial@example.test', secrets.token_hex(15)
    write(a / 'input/admin-password', password)
    reject(a, 'single', corrupt=True)
    (a / 'input/portal.key').chmod(0o644)
    reject(a, 'single')
    (a / 'input/portal.key').chmod(0o600)
    reject(a, 'init')
    assert not (a / 'input/cluster').exists()
    reject(a, 'single', '--admin-email', 'invalid')
    write(a / 'input/admin-password', secrets.token_hex(4))
    reject(a, 'single', '--admin-email', email)
    assert not (a / 'input/db-password').exists()
    write(a / 'input/admin-password', password)
    setup(a, 'single', '--admin-email', email)
    cfg = config(a)
    assert cfg['control']['endpoints'] == control['endpoints']
    admin = sign_in(cfg, email, password, 'superadmin')
    assert admin.request(cfg, '/api/v1/admin/bgp/approval-policy')['can_manage']
    reject(a, 'single')
    print('OK  Single host, generated MariaDB account, migrations, TLS readiness, password login and overwrite refusal')

    local = a / 'opt/edge-api/current/edge-api'
    staff_password = secrets.token_hex(14)
    staff_file = work / 'machine-pass'
    os.chown(write(staff_file, staff_password), *owner)
    subprocess.run(['runuser', '-u', 'edge-api', '--', local, 'create-staff', '--config',
                    a / 'etc/edge-api/server.json', '--role', 'machine', '--email', 'machine@example.test',
                    '--password-file', staff_file], check=True)
    staff = sign_in(cfg, 'machine@example.test', staff_password, 'machine')
    machines = '/api/v1/admin/machines'
    machine = staff.request(cfg, machines, dict(name='worker', fault_domain='test'))['resource_id']
    resource = machines + '/' + machine
    enrollment = staff.request(cfg, resource + '/enrollments', dict(
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()))
    node = host(work, 'worker')
    shutil.copyfile(cfg['control']['ca_file'], node / 'input/machine-ca.pem')
    write(node / 'input/enrollment.token', enrollment['value'])
    reject(node, 'node', '--endpoints', ','.join(enrollment['endpoints']), '--modules', 'proxy')
    assert (node / 'input/enrollment.token').exists()
    setup(node, 'node', '--endpoints', ','.join(enrollment['endpoints']))
    assert not (node / 'input/enrollment.token').exists()
    assert (node / 'etc/edge-node/machine-ca.pem').read_bytes() == Path(cfg['control']['ca_file']).read_bytes()
    state = node / 'var/lib/edge-node/state.json'
    assert state.stat().st_uid == owner[0] and state.stat().st_mode & 0o777 == 0o600
    wait_for(lambda: staff.request(cfg, machines)['items'][0], lambda m: m['lifecycle'] == 'online')
    print('OK  One-endpoint EdgeNode enrollment, private identity, one-time token removal and control connection')

    runtime, migrator = secrets.token_hex(24), secrets.token_hex(24)
    db.sql("CREATE DATABASE distributed;"
           f"CREATE USER 'edge_remote'@'127.0.0.1' IDENTIFIED BY '{runtime}' REQUIRE SSL;"
           f"CREATE USER 'edge_migrator'@'127.0.0.1' IDENTIFIED BY '{migrator}' REQUIRE SSL;"
           "GRANT SELECT,INSERT,UPDATE,DELETE ON distributed.* TO 'edge_remote'@'127.0.0.1';"
           "GRANT SELECT,INSERT,UPDATE,DELETE,CREATE,ALTER,REFERENCES ON distributed.* TO 'edge_migrator'@'127.0.0.1';")
    remote = dict(name='distributed', user='edge_remote', address='127.0.0.1:' + str(db.port),
                  ca_file='/etc/edge-api/db-ca.pem', password_file='/etc/edge-api/db-password')
    pair = configuration(work, remote, cert, smtp)
    hosts = ['a.edge.test', 'b.edge.test']
    endpoints = [c['control']['listen'].replace('127.0.0.1', h) for c, h in zip(pair, hosts)]
    first, second = host(work, 'first'), host(work, 'second')
    for root, replica in zip((first, second), pair):
        inputs(root, replica, dict(template['control'], listen=replica['control']['listen'], endpoints=endpoints))
        shutil.copyfile(db.cert['ca_file'], root / 'input/db-ca.pem')
        write(root / 'input/db-password', runtime)
    write(first / 'input/migrator-password', migrator)
    setup(first, 'init', '--control-host', hosts[0])
    initial = first / 'input/initial-admin.json'
    assert initial.stat().st_mode & 0o777 == 0o400
    generated = json.loads(initial.read_text())
    email, password = generated['email'], generated['password']
    assert email.endswith('@edge.invalid') and len(password) >= 32
    reject(second, 'join', '--control-host', hosts[1])
    shutil.copytree(first / 'input/cluster', second / 'input/cluster')
    web_key = second / 'input/cluster/web.key'
    key = web_key.read_bytes()
    write(web_key, secrets.token_urlsafe(48))
    reject(second, 'join', '--control-host', hosts[1])
    assert not (second / 'etc/edge-api').exists()
    web_key.write_bytes(key)
    setup(second, 'join', '--control-host', hosts[1])
    assert not (second / 'input/initial-admin.json').exists()
    a, b = config(first), config(second)
    assert Path(a['control']['key_file']).read_bytes() != Path(b['control']['key_file']).read_bytes()
    admin = sign_in(a, email, password, 'superadmin')
    path = '/api/v1/admin/bgp/approval-policy'
    admin.request(b, path, dict(required=False), method='PUT', headers={'If-Match': '"1"'})
    assert not admin.request(a, path)['required']
    print('OK  TLS writer, separate migration user, key mismatch rejection and cross-replica approval policy')


if __name__ == '__main__':
    if not __debug__ or os.geteuid():
        raise SystemExit('Run as root in an isolated Linux test environment with assertions enabled')
    isolate()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(TemporaryDirectory(prefix='edge-setup-test-')))
        exercise(stack, directory)
