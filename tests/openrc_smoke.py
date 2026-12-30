"""Install the real node release under OpenRC in an offline Alpine guest."""
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import socket
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import sleep


def run(*argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=90, **kwargs)


def release(work):
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
    name = f'edge-node-alpine-{arch}'
    archive = Path('/root') / (name + '.tar.gz')
    with tarfile.open(archive) as package:
        package.extract(name + '/setup-openrc.py', work, filter='data')
    with archive.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    return work / name, archive, dict(os.environ, EDGE_RELEASE_SHA256=digest)


def connected(after=0):
    for _ in range(150):
        epoch = json.loads(Path('/var/lib/edge-node/state.json').read_bytes())['Epoch']
        if epoch > after:
            return epoch
        sleep(0.1)
    raise RuntimeError('Controller did not establish a new mTLS session')


def child(name):
    run('rc-service', name, 'ready')
    assert (Path('/etc/runlevels/default') / name).is_symlink()
    pid = int((Path('/run/openrc/options') / name / 'child_pid').read_text())
    status = Path(f'/proc/{pid}/status').read_text()
    attrs = dict(line.split(':', 1) for line in status.splitlines())
    uid = pwd.getpwnam('edge-node').pw_uid
    assert uid > 0 and set(map(int, attrs['Uid'].split())) == {uid}
    caps = {'edge-router': 0x1000, 'edge-bird': 0x3400, 'edge-proxy': 0x400, 'edge-cdn': 0x400}
    assert int(attrs['NoNewPrivs']) == 1
    for field in ('CapEff', 'CapBnd', 'CapAmb'):
        assert int(attrs[field], 16) == caps.get(name, 0), (name, field)
    return pid


def exercise(work, endpoint, ca, token):
    package, archive, env = release(work)
    src = work / 'enroll'
    src.mkdir(mode=0o700)
    shutil.copyfile(ca, src / 'machine-ca.pem')
    shutil.copyfile(token, src / 'enrollment.token')
    (src / 'proxy.env').write_text('EDGE_PROXY_ARGS=--allow-target 127.0.0.1:18080')
    (src / 'cdn.env').write_text('EDGE_CDN_ARGS="--machine @MACHINE_ID@ --listen [::1]:443 --allow-origin 1.1.1.1:80"')
    install = [package / 'setup-openrc.py', 'node', archive, 'first', src, '--modules', 'router,proxy,cdn',
               '--endpoints', endpoint, '--router-id', '192.0.2.10']
    run('rc-update', 'add', 'bird', 'default')
    conflict = subprocess.run(install, env=env, capture_output=True, timeout=20)
    assert conflict.returncode and b'distribution bird service' in conflict.stderr
    assert (src / 'enrollment.token').is_file() and not Path('/var/lib/edge-node/state.json').exists()
    run('rc-update', 'del', 'bird', 'default')
    run(*install, env=env)
    assert not (src / 'enrollment.token').exists()
    epoch = connected()
    with socket.create_connection(('::1', 443), timeout=3):
        pass
    controller = child('edge-node')
    workers = {name: child(name) for name in ('edge-router', 'edge-bird', 'edge-proxy', 'edge-cdn')}
    run('birdc', '-s', '/run/edge-bird/bird.ctl', 'show', 'protocols')
    for name, pid in workers.items():
        root = Path(f'/proc/{pid}/root')
        state = root / 'var/lib/edge-node'
        visible = {p.name for p in state.iterdir()}
        assert visible == ({'router', 'bird'} if name == 'edge-router' else {name[5:]}), (name, visible)
        assert not (root / 'etc/edge-node/node.env').exists()
        assert (root / 'run/edge-bird/bird.ctl').exists() == (name in ('edge-bird', 'edge-router'))
    print('OK  Enrollment, independent BIRD, proxy, router and IPv6 CDN with restricted state and capabilities')
    prefix = Path('/opt/edge-node')
    upgrade = prefix / 'current/upgrade.sh'
    run('rc-service', 'edge-node', 'restart')
    epoch = connected(epoch)
    assert child('edge-node') != controller
    run(upgrade, '--controller-only', 'node', archive, 'second', env=env)
    assert (prefix / 'current').resolve() == prefix / 'releases/second'
    epoch = connected(epoch)
    try:
        run(upgrade, 'node', archive, 'bad', prefix, 'https://127.0.0.1:1/readyz', env=env)
    except subprocess.CalledProcessError:
        assert (prefix / 'current').resolve() == prefix / 'releases/second'
        assert not (prefix / 'releases/bad').exists()
    else:
        raise AssertionError('Accepted failed release probe')
    connected(epoch + 1)
    sleep(1.5)
    child('edge-node')
    for name, pid in workers.items():
        assert child(name) == pid, name
    print('OK  Controller restart, upgrade and failed readiness rollback retain every worker PID')
    for name in ('edge-node', *workers):
        run('rc-service', name, 'stop')


if __name__ == '__main__':
    if (not __debug__ or os.geteuid() or os.environ.get('EDGE_OPENRC_SMOKE') != '1'
            or Path('/proc/1/comm').read_text().strip() not in ('tini', 'docker-init')
            or socket.if_nameindex() != [(1, 'lo')] or not Path('/etc/alpine-release').is_file()
            or any(Path('/opt').glob('edge-*'))):
        raise SystemExit('Requires a fresh, disposable, offline Alpine PID and network namespace')
    run('install', '-d', '-m', '0755', '/run/openrc', '/opt')
    Path('/run/openrc/softlevel').touch()
    run('busybox', 'syslogd', '-O', '/var/log/edge-test')
    os.umask(0o077)
    try:
        with TemporaryDirectory(dir='/opt') as work:
            exercise(Path(work), *sys.argv[1:])
    except Exception:
        run('tail', '-n', '30', '/var/log/edge-test')
        raise
