"""Install the real node release under OpenRC in an offline Alpine guest."""
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import signal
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


def wait_for(check, attempts=200):
    for _ in range(attempts):
        if check():
            return
        sleep(0.1)
    raise RuntimeError('Timed out waiting for host protection')


def guard_state():
    state = Path('/var/lib/edge-security/state.json')
    return json.loads(state.read_bytes()) if state.exists() else {}


def guard_rules():
    return run('nft', 'list', 'table', 'inet', 'edge_node_guard_v1', stdout=subprocess.PIPE, text=True).stdout


def guard_pid():
    path = Path('/run/openrc/options/edge-node-security/child_pid')
    if not path.exists():
        return 0
    return int(path.read_text().strip() or '0')


def start_guard(prefix, machine, public_key):
    release = prefix / 'current'
    run('mount', '-t', 'bpf', 'bpf', '/sys/fs/bpf')
    run('ip', 'link', 'add', 'edge-test', 'type', 'veth', 'peer', 'name', 'edge-source')
    run('ip', 'link', 'set', 'edge-test', 'up')
    run('ip', 'link', 'set', 'edge-source', 'up')
    run('ip', 'addr', 'add', '192.0.2.1/24', 'dev', 'edge-test')
    run('nft', 'add', 'table', 'inet', 'fixture')
    config = json.loads((release / 'security.example.json').read_bytes())
    config.update(machine=machine, public_key=public_key, interface='edge-test',
                  automatic_ssh=True, firewall=True, xdp='enforce')
    Path('/etc/edge-node/security.json').write_text(json.dumps(config))
    run('install', '-m', '0755', release / 'edge-node-security.openrc', '/etc/init.d/edge-node-security')
    run('rc-update', 'add', 'edge-node-security', 'default')
    run('rc-service', 'edge-node-security', 'start')
    wait_for(lambda: Path('/run/edge-node-security-log.sock').is_socket())
    run('rc-service', 'edge-node-security', 'ready')
    pid = guard_pid()
    assert pid > 1
    status = Path(f'/proc/{pid}/status').read_text()
    attrs = dict(line.split(':', 1) for line in status.splitlines())
    assert int(attrs['NoNewPrivs']) == 1
    for field in ('CapEff', 'CapBnd'):
        assert int(attrs[field], 16) == (1 << 39 | 1 << 38 | 1 << 12), attrs[field]
    # The service account alone carries no authority to submit plans or acknowledgements.
    run('runuser', '-u', 'edge-node', '--', 'python3', '-c', """
import socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(2)
s.connect('/run/edge-node-security.sock')
try:
    s.sendall(b'{}')
    s.shutdown(socket.SHUT_WR)
    assert not s.recv(1)
except (ConnectionResetError, BrokenPipeError):
    pass
""")
    # Exercise imuxsock credential annotation with synthetic records. Both
    # writers use the same process name and tag, but only root is trusted.
    writer = """
import ctypes, sys, syslog, time
ctypes.CDLL(None).prctl(15, b'sshd-session', 0, 0, 0)
syslog.openlog('sshd-session', syslog.LOG_PID, syslog.LOG_AUTH)
syslog.syslog('Failed publickey for test from ' + sys.argv[1] + ' port 5678 ssh2')
time.sleep(.08)
"""
    for _ in range(8):
        run('runuser', '-u', 'edge-node', '--', 'python3', '-c', writer, '192.0.2.7')
        run('python3', '-c', writer, '192.0.2.6')
    # Security synchronization is intentionally periodic so the local guard
    # remains useful while the control plane is offline.  Hosted arm64 and
    # amd64 runners can spend more than one interval starting OpenRC and
    # processing the credential-annotated records, so allow several cycles.
    try:
        wait_for(lambda: guard_state().get('Plan', {}).get('revision') == '2' and
                 '192.0.2.6' in (guard_state().get('Bans') or {}), attempts=600)
    except Exception:
        state = Path('/var/lib/edge-security/state.json')
        print('Host protection state:', state.read_text() if state.exists() else '<missing>')
        print('OpenRC supervisor:', Path('/run/supervise-edge-node.pid').read_text()
              if Path('/run/supervise-edge-node.pid').exists() else '<missing>')
        print('OpenRC child:', Path('/run/openrc/options/edge-node/child_pid').read_text()
              if Path('/run/openrc/options/edge-node/child_pid').exists() else '<missing>')
        raise
    rules = guard_rules()
    assert '192.0.2.5' in rules and '192.0.2.6' in rules and '192.0.2.7' not in rules
    assert Path('/sys/fs/bpf/edge_node_guard_v1/link').exists()
    print('OK  Signed host plan, authenticated OpenRC peer, SSH log filtering, nftables and pinned XDP')
    return pid


def exercise(work, endpoint, ca, token, machine, public_key):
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
    guard = start_guard(prefix, machine, public_key)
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
    assert guard_pid() == guard
    assert not guard_state()['Pending']
    print('OK  Controller restart, upgrade and failed readiness rollback retain every worker PID')
    for name in ('edge-node', *workers):
        run('rc-service', name, 'stop')
    # The service owns the state lock even when the controller is offline.
    reset = [prefix / 'current/edge-node', 'security', 'reset']
    assert subprocess.run(reset, capture_output=True, timeout=10).returncode != 0
    sock = Path('/run/edge-node-security.sock')
    created = sock.stat().st_ctime_ns
    os.kill(guard, signal.SIGKILL)
    wait_for(lambda: guard_pid() not in (0, guard))
    wait_for(lambda: sock.is_socket() and sock.stat().st_ctime_ns != created)
    run('rc-service', 'edge-node-security', 'ready')
    assert '192.0.2.6' in guard_rules()
    run('rc-service', 'edge-node-security', 'stop')
    assert not Path('/run/edge-node-security.sock').exists()
    run(*reset)
    run('rc-service', 'edge-node-security', 'start')
    wait_for(lambda: Path('/sys/fs/bpf/edge_node_guard_v1/link').exists())
    assert '192.0.2.6' in guard_rules()
    run('rc-service', 'edge-node-security', 'stop')
    run(*reset)
    tables = run('nft', 'list', 'tables', text=True, stdout=subprocess.PIPE).stdout
    assert 'inet fixture' in tables and 'edge_node_guard' not in tables
    assert not Path('/sys/fs/bpf/edge_node_guard_v1').exists()
    print('OK  Guard respawn, offline restoration and targeted cleanup')


if __name__ == '__main__':
    if (not __debug__ or os.geteuid() or os.environ.get('EDGE_OPENRC_SMOKE') != '1'
            or Path('/proc/1/comm').read_text().strip() not in ('tini', 'docker-init')
            or socket.if_nameindex() != [(1, 'lo')] or not Path('/etc/alpine-release').is_file()
            or any(Path('/opt').glob('edge-*'))):
        raise SystemExit('Requires a fresh, disposable, offline Alpine PID and network namespace')
    run('install', '-d', '-m', '0755', '/run/openrc', '/opt')
    Path('/run/openrc/softlevel').touch()
    with tarfile.open(next(Path('/root').glob('edge-node-alpine-*.tar.gz'))) as archive:
        config = next(name for name in archive.getnames() if name.endswith('/edge-security.rsyslog.conf'))
        relay = archive.extractfile(config).read()
    Path('/etc/rsyslog.conf').write_bytes(b'''
global(net.enableDNS="off" localHostName="localhost")
module(load="imuxsock" SysSock.Annotate="on" SysSock.ParseTrusted="on")
action(type="omfile" file="/var/log/edge-test")
''' + relay)
    # The fixture uses imuxsock only. Clear all inherited runner capabilities
    # before rsyslog negotiates its own set, including during config validation.
    logger = ['setpriv', '--no-new-privs', '--bounding-set=-all', '--inh-caps=-all',
              '--ambient-caps=-all', '--', 'rsyslogd']
    run(*logger, '-N1')
    # Keep the fixture in the foreground.  A daemonized rsyslog can drop its
    # uid before creating the requested pid file when the runner has no
    # capabilities, which makes the test depend on the image's /run policy.
    # The foreground process has the same privilege boundary and is easier to
    # reap reliably at the end of the isolated guest.
    log_process = subprocess.Popen([*logger, '-n'])
    try:
        wait_for(lambda: log_process.poll() is None and Path('/dev/log').is_socket())
        log_status = Path(f'/proc/{log_process.pid}/status').read_text().splitlines()
        for line in log_status:
            if line.startswith('Cap'):
                assert int(line.split()[1], 16) == 0, line
        os.umask(0o077)
        with TemporaryDirectory(dir='/opt') as work:
            exercise(Path(work), *sys.argv[1:])
    except Exception:
        run('tail', '-n', '200', '/var/log/edge-test')
        raise
    finally:
        if log_process.poll() is None:
            log_process.terminate()
        try:
            log_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            log_process.kill()
            log_process.wait(timeout=10)
