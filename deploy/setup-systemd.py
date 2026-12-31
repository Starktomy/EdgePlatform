#!/usr/bin/python3 -I
"""First installation on systemd or Alpine OpenRC. No network downloads or remote shell."""
import argparse
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def read(path, public=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
            0 < info.st_size <= 65536 and not info.st_mode & (0o022 if public else 0o077),
            f'Expected a protected regular file: {path.name}')
    return path.read_bytes()


def write(path, data, owner, mode=0o400):
    with path.open('xb') as file:
        file.write(data)
        file.flush()
        os.fchown(file.fileno(), *owner)
        os.fchmod(file.fileno(), mode)


def private_directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            f'Expected a private directory with mode 0700: {path}')


def account(name):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        run('useradd', '--system', '--user-group', '--no-create-home', '--shell', shutil.which('nologin'), name)
        user = pwd.getpwnam(name)
    group = grp.getgrnam(name)
    require(user.pw_uid > 0 and user.pw_gid == group.gr_gid > 0 and
            Path(user.pw_shell).name in ('nologin', 'false') and
            set(os.getgrouplist(name, user.pw_gid)) == {user.pw_gid} and
            not set(group.gr_mem) - {name} and
            not any(u.pw_name != name and (u.pw_gid == user.pw_gid or u.pw_uid == user.pw_uid)
                    for u in pwd.getpwall()),
            f'{name} must have a dedicated unprivileged account and group')
    return user.pw_uid, user.pw_gid


def unpack(archive, work, service, alpine):
    digest = os.environ.get('EDGE_RELEASE_SHA256', '')
    require(re.fullmatch('[a-f0-9]{64}', digest), 'Set EDGE_RELEASE_SHA256 from a trusted release record')
    require(stat.S_ISREG(archive.lstat().st_mode), 'Expected a regular release archive')
    copy = work / 'release.tar.gz'
    shutil.copyfile(archive, copy)
    with copy.open('rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == digest, 'Release digest mismatch')
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    require(arch, 'Only Linux amd64 and arm64 are supported')
    target = 'alpine' if alpine and service == 'edge-node' else 'linux'
    name = f'{service}-{target}-{arch}'
    with tarfile.open(copy, 'r:gz') as package:
        for item in package:
            path = Path(item.name)
            require((item.isfile() or item.isdir()) and path.parts and path.parts[0] == name
                    and '..' not in path.parts, 'Unexpected component, architecture or archive entry')
        package.extractall(work, filter='data')
    release = work / name
    # The data filter intentionally ignores archive directory permissions.
    # The bootstrap umask is private, but the service UID must traverse assets.
    for path in (release, *release.rglob('*')):
        if path.is_dir():
            path.chmod(0o755)
    run('sha256sum', '--strict', '--quiet', '-c', 'SHA256SUMS', cwd=release)
    return release, copy


def create_local_database(db, password):
    name, user = db['name'], db['user']
    require(all(re.fullmatch('[a-zA-Z][a-zA-Z0-9_]{0,31}', word) for word in (name, user)) and
            user.lower() != 'root' and Path(db['socket']).is_socket(), 'Invalid local database settings')
    # The account's database pattern must match literally, including underscores.
    pattern = name.replace('_', r'\_')
    command = ['mariadb', '--no-defaults', '--protocol=socket', '--socket=' + db['socket'],
               '--user=root', '--skip-reconnect', '--batch', '--skip-column-names']
    existing = run(*command, input=f"SELECT COUNT(*) FROM mysql.user WHERE User='{user}'",
                   text=True, stdout=subprocess.PIPE, timeout=15)
    require(existing.stdout.strip() == '0', 'The local service database account already exists')
    # Never pass a credential through argv, inherited environment or client error output.
    query = (f"CREATE DATABASE `{name}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;\n"
             f"CREATE USER '{user}'@'localhost' IDENTIFIED BY '{password}';\n"
             f"GRANT SELECT,INSERT,UPDATE,DELETE ON `{pattern}`.* TO '{user}'@'localhost';\n")
    result = subprocess.run(command, input=query, text=True, capture_output=True, timeout=30)
    require(result.returncode == 0, 'Local database setup failed. Inspect the new database and user before retrying')


def unique_fields(items):
    result = dict(items)
    require(len(result) == len(items), 'Duplicate JSON configuration key')
    return result


def prepare_api(args, release, work, stage, config, prefix, owner):
    src = args.input
    cfg = json.loads(read(src / 'server.json'), object_pairs_hook=unique_fields)
    db, smtp, control = cfg['database'], cfg.get('smtp', {}), cfg['control']
    endpoints = control['endpoints']
    join = args.mode == 'join'
    require(isinstance(endpoints, list) and 1 <= len(endpoints) <= 32 and
            (len(endpoints) == 1) == (args.mode == 'single'), 'Endpoint count does not match the selected mode')
    hosts = [item.rsplit(':', 1)[0] for item in endpoints]
    host = args.control_host or (hosts[0] if len(hosts) == 1 else None)
    require(host in hosts and len(set(hosts)) == len(hosts), 'Specify a distinct advertised --control-host for this replica')
    local = bool(db.get('socket'))
    require(not local or args.mode == 'single', 'Multiple replicas require a shared MariaDB TLS writer')
    require(not join or not args.admin_email, 'Create the initial staff identity only once')
    require(db.get('password_file') == '/etc/edge-api/db-password', 'Use the packaged database password path')
    initial = [] if join or args.admin_email else ['--initial-admin-file', src / 'initial-admin.json']
    if initial:
        require(not os.path.lexists(src / 'initial-admin.json'), 'Refusing to overwrite initial-admin.json')
    staff = []
    if args.admin_email is not None:
        write(work / 'admin-password', read(src / 'admin-password'), owner)
        staff = ['--admin-email', args.admin_email, '--admin-password-file', work / 'admin-password']
    for folder in ('cluster', 'control'):
        (stage / folder).mkdir()
        os.chown(stage / folder, 0, owner[1])
        (stage / folder).chmod(0o750)

    def copy(name, public=False, source=None):
        data = read(source or src / name, public)
        write(stage / name, data, (0, owner[1]) if public else owner, 0o640 if public else 0o400)

    for site in ('portal', 'console'):
        copy(site + '.pem', True)
        copy(site + '.key')
    if smtp.get('username'):
        copy('smtp-password')
    if db.get('ca_file'):
        copy('db-ca.pem', True)
    if local:
        require(shutil.which('mariadb'), 'Install the MariaDB client and start the local database')
        require(not os.path.lexists(src / 'db-password'), 'Local setup generates its own new db-password')
        password = secrets.token_hex(32)
        write(stage / 'db-password', password.encode(), owner)
        migration = dict(name=db['name'], socket=db['socket'], user='root')
    else:
        copy('db-password')
        if not join:
            require(args.migrator != db['user'], 'Use separate migration and runtime accounts')
            migration = dict(db, user=args.migrator, password_file=str(work / 'migrator-password'))
            write(work / 'migrator-password', read(src / 'migrator-password'), (0, 0))
            if db.get('ca_file'):
                migration['ca_file'] = str(stage / 'db-ca.pem')

    cluster = src / 'cluster'
    if not join and not cluster.exists():
        run(release / 'keys.sh', 'init', cluster)
    private_directory(cluster)
    for name in ('web.key', 'control.key', 'machine-ca.key', 'machine-ca.pem'):
        copy('cluster/' + name, name.endswith('.pem'))
    run(release / 'keys.sh', 'issue', cluster, host, work / 'control')
    copy('control/server.key', source=work / 'control/server.key')
    copy('control/server.pem', True, work / 'control/server.pem')

    # Only the known package layout may be referenced. The service reads
    # staged files as its own UID before the final directory is installed.
    def render(directory, static):
        result = json.loads(json.dumps(cfg))
        for section in [result, *(result[name] for name in ('portal', 'console', 'control', 'database')), result.get('smtp', {})]:
            for key, value in section.items():
                if key.endswith('_file'):
                    rel = Path(value).relative_to('/etc/edge-api')
                    require('..' not in rel.parts and (stage / rel).is_file(), f'Unknown file reference: {key}')
                    section[key] = str(directory / rel)
        for site in ('portal', 'console'):
            result[site]['static_dir'] = str(static / site)
        result['control']['node_installer'] = str(static / 'install-node.sh')
        return json.dumps(result, indent=2).encode() + b'\n'

    preview = work / 'verify.json'
    write(preview, render(stage, release), (0, owner[1]), 0o640)
    write(stage / 'server.json', render(config, prefix / 'current'), (0, owner[1]), 0o640)
    api = ['runuser', '-u', 'edge-api', '--', release / 'edge-api']
    check = [*api, 'check-config', '--config', preview]
    if join:
        run(*check, '--join')
        return
    run(*check, *staff)
    if local:
        # Keep the generated credential available for manual recovery even if
        # the database stops after account creation but before the migration.
        write(src / 'db-password', password.encode(), (0, 0))
        create_local_database(db, password)
    run(*check, '--empty')
    write(work / 'migrate.json', json.dumps(dict(database=migration)).encode(), (0, 0))
    run(release / 'edge-api', 'migrate', '--config', work / 'migrate.json', '--schema', release / 'schema.sql', *initial)
    if args.admin_email:
        run(*api, 'create-staff', '--config', preview, '--role', 'superadmin',
            '--email', args.admin_email, '--password-file', work / 'admin-password')


def prepare_node(args, release, work, stage, root, owner):
    require(args.endpoints, 'Node enrollment requires --endpoints')
    modules = args.modules.split(',') if args.modules else []
    require(set(modules) <= {'router', 'access', 'proxy', 'cdn'} and len(set(modules)) == len(modules),
            'Unknown or repeated worker')
    require('access' not in modules or ('router' not in modules and not args.router_id),
            'Select only one of access without a router ID and router with a router ID')
    if modules:
        require(shutil.which('ss'), 'Install iproute2 for worker readiness checks')
    if 'router' in modules:
        require(args.router_id and not ipaddress.IPv4Address(args.router_id).is_unspecified and
                not ipaddress.IPv4Address(args.router_id).is_multicast, 'Provide an IPv4 --router-id')
        require(os.access(root / 'usr/sbin/bird', os.X_OK), 'Install BIRD 2 before enabling routing')
    settings = {}
    for module in modules:
        if module == 'access':
            continue
        source = args.input / (module + '.env')
        if module == 'router' and not source.exists():
            continue
        settings[module] = read(source)
    write(stage / 'machine-ca.pem', read(args.input / 'machine-ca.pem', True), (0, owner[1]), 0o640)
    write(work / 'enrollment.token', read(args.input / 'enrollment.token'), owner)
    state = root / 'var/lib/edge-node'
    if not state.exists():
        state.mkdir(mode=0o700)
        os.chown(state, *owner)
    info = state.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner[0] and not info.st_mode & 0o077,
            'Unsafe node state directory')
    result = run('runuser', '-u', 'edge-node', '--', release / 'edge-node', 'enroll',
                 '--endpoints', args.endpoints, '--ca', stage / 'machine-ca.pem',
                 '--token-file', work / 'enrollment.token', '--state', state, stdout=subprocess.PIPE)
    machine = result.stdout.strip()
    require(re.fullmatch(b'[a-f0-9]{32}', machine), 'Enrollment did not return a machine identity')
    for module, data in settings.items():
        write(stage / (module + '.env'), data.replace(b'@MACHINE_ID@', machine), (0, 0), 0o600)
    print('Enrolled machine', machine.decode())


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['single', 'init', 'join', 'node'])
    parser.add_argument('archive', type=Path)
    parser.add_argument('version')
    parser.add_argument('input', type=Path, help='root-only bootstrap directory')
    parser.add_argument('--control-host', help='local advertised control DNS name for init or join')
    parser.add_argument('--migrator', default='edge_migrator', help='TLS database migration user')
    parser.add_argument('--admin-email', help='create a full-access platform superadmin using input/admin-password')
    parser.add_argument('--endpoints', help='comma-separated control addresses for node enrollment')
    parser.add_argument('--modules', default='', help='comma-separated node workers: router or access, proxy, cdn')
    parser.add_argument('--router-id', help='initial IPv4 router ID')
    return parser.parse_args(argv)


def setup(args, root=Path('/')):
    component = 'node' if args.mode == 'node' else 'api'
    service = 'edge-' + component
    config, prefix = root / 'etc' / service, root / 'opt' / service
    require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,95}', args.version), 'Invalid version')
    require(args.admin_email != '', 'Expected a nonempty --admin-email')
    require(not args.input.is_symlink(), 'Use a real bootstrap directory')
    args.input = args.input.resolve(strict=True)
    private_directory(args.input)
    require(not any(os.path.lexists(p) for p in (config, prefix / 'current', prefix / 'releases' / args.version)),
            'Existing installation or configuration found. Use the upgrade or recovery procedure')
    alpine = (root / 'etc/alpine-release').is_file()
    units_dir = root / ('etc/init.d' if alpine else 'etc/systemd/system')
    require(not prefix.is_symlink() and not (prefix / 'releases').is_symlink() and
            units_dir.is_dir() and not units_dir.is_symlink(), 'Invalid prefix or service directory')
    for existing in (prefix, prefix / 'releases'):
        if existing.exists():
            info = existing.stat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                    'Existing program directories must be protected and owned by root')
    manager = ('rc-service', 'rc-update', 'supervise-daemon', 'logger', 'setpriv') if alpine else ('systemctl',)
    for required in ('bash', 'openssl', 'tar', 'awk', 'sha256sum', 'runuser', 'flock', 'diff',
                     'useradd', 'nologin', *manager):
        require(shutil.which(required), f'Missing tool: {required}')
    if alpine:
        require(hasattr(os, 'unshare') and (root / 'run/openrc/softlevel').exists() and
                os.access(root / 'bin/setpriv', os.X_OK),
                'Alpine requires Python 3.12+ and a running OpenRC host')
        # Fail before consuming a node token on hosts without mount namespaces.
        run(sys.executable, '-I', '-c', 'import os; os.unshare(os.CLONE_NEWNS)')
        for tool in ('tar', 'sha256sum', 'find', 'diff', 'mv'):
            info = run(tool, '--version', stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            require(b'GNU' in info.stdout, f'Install the GNU version of {tool}')
        if component == 'node' and 'router' in args.modules.split(','):
            require(not any((root / 'etc/runlevels').glob('*/bird')) and
                    subprocess.run(['rc-service', 'bird', 'status'], capture_output=True).returncode != 0,
                    'Resolve the active or enabled distribution bird service before installing edge-bird')
            bird = run(root / 'usr/sbin/bird', '--version', stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            require(b'BIRD version 2.' in bird.stdout, 'Install the Alpine bird2 package')
    units = [service]
    if component == 'node':
        require(not args.admin_email and not args.control_host, 'Do not supply API options in node mode')
        units += ['edge-router', 'edge-bird', 'edge-proxy', 'edge-cdn', 'edge-node-security']
    else:
        require(not (args.endpoints or args.modules or args.router_id), 'Do not supply node options in API mode')
    for unit in units:
        if alpine:
            require(not os.path.lexists(units_dir / unit) and
                    not os.path.lexists(root / 'etc/conf.d' / unit) and
                    not any((root / 'etc/runlevels').glob('*/' + unit)), f'Existing OpenRC service: {unit}')
            continue
        loaded = run('systemctl', 'show', '--property=LoadState', '--value', unit + '.service',
                     text=True, stdout=subprocess.PIPE).stdout.strip()
        require(loaded == 'not-found', f'Existing systemd unit: {unit}')
    with TemporaryDirectory(dir=root / 'opt', prefix='.edge-setup-') as tmp, \
            TemporaryDirectory(dir=root / 'etc', prefix='.edge-setup-') as staging:
        work, stage = Path(tmp), Path(staging) / service
        release, archive = unpack(args.archive, work, service, alpine)
        if alpine:
            require((release / 'edge.openrc').is_file() and os.access(release / 'openrc-launch.py', os.X_OK),
                    'Release does not include OpenRC services')
        owner = account(service)
        for path in (work, stage.parent):
            os.chown(path, 0, owner[1])
            path.chmod(0o710)
        stage.mkdir()
        os.chown(stage, 0, owner[1])
        stage.chmod(0o750)
        env = {k: v for k, v in os.environ.items() if not k.startswith('EDGE_')}
        env['EDGE_RELEASE_SHA256'] = os.environ['EDGE_RELEASE_SHA256']
        if root != Path('/'):
            env['EDGE_SYSTEM_ROOT'] = str(root)
        if component == 'api':
            prepare_api(args, release, work, stage, config, prefix, owner)
            env['EDGE_API_READY_CONFIG'] = str(config / 'server.json')
        else:
            prepare_node(args, release, work, stage, root, owner)
            env.update(EDGE_NODE_MODULES=args.modules, EDGE_ROUTER_ID=args.router_id or '')
        require(not os.path.lexists(config), 'Configuration appeared during bootstrap')
        stage.rename(config)
        if component == 'node':
            (args.input / 'enrollment.token').unlink()
        run(release / 'install.sh', component, archive, args.version, prefix, env=env)


if __name__ == '__main__':
    options = arguments(sys.argv[1:])
    os.umask(0o077)
    try:
        require(hasattr(tarfile, 'data_filter'), 'Install Python 3 with tarfile data filter support')
        require(os.geteuid() == 0 and sys.platform == 'linux', 'Run as root on Linux')
        os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
        with open('/run/edge-systemd-setup.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            setup(options)
    except (KeyError, OSError, ValueError, TypeError, tarfile.TarError, subprocess.SubprocessError) as exc:
        sys.exit(f'Installation stopped: {exc}')
