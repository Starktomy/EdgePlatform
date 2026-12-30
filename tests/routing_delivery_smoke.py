"""Exercise EdgeAPI to EdgeNode routing on a closed pair of Linux namespaces."""
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from replica_smoke import (ROOT, Website, certificates, configuration, database, mailbox,
                           serve, start, stop, wait_for, write)

BGP = '/api/v1/admin/bgp'
MACHINES = '/api/v1/admin/machines'
ASN = 64512
ENDPOINT = ('192.0.2.1', '192.0.2.2')
TUNNEL = ('10.20.0.1', '10.20.0.2')
PREFIX = ('198.51.100.0/24', '203.0.113.0/24')
SERVICE = ('198.51.100.9', '203.0.113.9')


class Namespace:
    """Only run networking commands through a verified, pinned netns descriptor."""

    def __init__(self, stack, env):
        self.env = env
        parent = os.readlink('/proc/self/ns/net')
        self.keeper = start(stack, ['unshare', '--net', 'sleep', '180'], env)
        namespace = f'/proc/{self.keeper.pid}/ns/net'
        deadline = monotonic() + 4
        while os.readlink(namespace) == parent:
            if self.keeper.poll() is not None or monotonic() > deadline:
                raise RuntimeError('cannot create a private network namespace')
            sleep(0.01)
        self.fd = os.open(namespace, os.O_RDONLY)
        stack.callback(os.close, self.fd)
        path = f'/proc/self/fd/{self.fd}'
        self.name = os.readlink(path)
        if self.name == parent:
            raise RuntimeError('refusing to use the parent network')
        self.enter = ['nsenter', '--no-fork', '--net=' + path]
        if self.run('readlink', '/proc/self/ns/net').strip() != self.name:
            raise RuntimeError('network namespace entry failed')
        if self.links() != {'lo'}:
            raise RuntimeError('the new network already has interfaces')

    def run(self, *args):
        return subprocess.run([*self.enter, *args], pass_fds=(self.fd,), env=self.env,
                              capture_output=True, text=True, check=True, timeout=5).stdout

    def launch(self, stack, *args):
        proc = subprocess.Popen([*self.enter, *args], pass_fds=(self.fd,), env=self.env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(stop, proc)
        return proc

    def links(self):
        return {row['ifname'] for row in json.loads(self.run('ip', '-j', 'link', 'show'))}


def setup_pair(stack, env):
    left, right = Namespace(stack, env), Namespace(stack, env)
    if left.name == right.name or right.keeper.poll() is not None:
        raise RuntimeError('two distinct isolated networks are required')
    # The veth pair is born inside the first private namespace. The target
    # child remains unreaped until teardown, preventing PID reassignment.
    left.run('ip', 'link', 'add', 'lab0', 'type', 'veth', 'peer', 'name', 'lab1')
    left.run('ip', 'link', 'set', 'lab1', 'netns', str(right.keeper.pid))
    for i, net in enumerate((left, right)):
        interface = f'lab{i}'
        if net.links() != {'lo', interface}:
            raise RuntimeError('unexpected test interface')
        net.run('ip', 'link', 'set', 'lo', 'up')
        net.run('ip', 'link', 'set', interface, 'up')
        net.run('ip', 'addr', 'add', ENDPOINT[i] + '/30', 'dev', interface)
        net.run('ip', 'addr', 'add', SERVICE[i] + '/32', 'dev', 'lo')
        for family in ('-4', '-6'):
            if net.run('ip', family, 'route', 'show', 'default'):
                raise RuntimeError('isolated network must have no default route')
    return left, right


class Router:
    def __init__(self, stack, base, env, net, i, staff, cfg):
        self.net = net
        self.index = i
        work = base / str(i)
        work.mkdir(mode=0o700)
        self.socket = work / 'bird.ctl'
        worker = work / 'routing'
        config = write(work / 'bird.conf', f'router id {ENDPOINT[i]};\nprotocol device {{}}\n')
        self.bird = net.launch(stack, 'bird', '-f', '-c', config, '-s', self.socket, '-P', work / 'bird.pid')
        wait_for(self.socket.is_socket, bool)
        assert 'Daemon is up and running' in self.query('show status')
        self.worker = net.launch(stack, env_bin('EDGE_ROUTER_BIN'), '--state', worker,
                                 '--bird-config', config, '--bird-socket', self.socket)
        wait_for((worker / 'worker.sock').is_socket, bool)
        for proc in (self.bird, self.worker):
            assert os.readlink(f'/proc/{proc.pid}/ns/net') == net.name

        self.id = staff.request(cfg, MACHINES, dict(name=f'router-{i}', fault_domain=f'lab-{i}'))['resource_id']
        self.path = MACHINES + '/' + self.id
        grant = staff.request(cfg, self.path + '/enrollments', dict(
            expires_at=(datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()))
        assert grant['endpoints'] == cfg['control']['endpoints']
        token = write(work / 'enrollment.token', grant['value'])
        node = env_bin('EDGE_NODE_BIN')
        state = work / 'node'
        enrolled = subprocess.run([node, 'enroll', '--ca', cfg['control']['ca_file'], '--state', state,
                                   '--endpoints', ','.join(grant['endpoints']), '--token-file', token],
                                  env=env, capture_output=True, timeout=15, check=True)
        Path(token).unlink()
        assert enrolled.stdout.decode().strip() == self.id
        self.node = start(stack, [node, 'run', '--state', state, '--routing-state', worker], env)
        self.online = wait_for(lambda: staff.request(cfg, self.path),
                               lambda m: m['lifecycle'] == 'online' and 'routing_bird_v1' in m['capabilities'])

    def query(self, command):
        return self.net.run('birdc', '-s', self.socket, command)

    def routes(self):
        return json.loads(self.net.run('ip', '-j', '-4', 'route', 'show', 'exact', PREFIX[1 - self.index]))

    def connected(self):
        peer = TUNNEL[1 - self.index]
        if 'Established' not in self.query('show protocols'):
            return False
        if not any(peer in row and 'Up' in row for row in self.query('show bfd sessions').splitlines()):
            return False
        routes = self.routes()
        if not routes:
            return False
        route, = routes
        return route.get('gateway') == peer and route.get('dev', '').startswith('edgewg')


def env_bin(name):
    return Path(os.environ[name]).resolve(strict=True)


def login(stack, base, cfgs, env, cert, code):
    api = env_bin('EDGE_API_BIN')
    paths = [write(base / f'api-{i}.json', cfg) for i, cfg in enumerate(cfgs)]
    sites = (Website('portal', cert), Website('console', cert))
    processes = [serve(stack, api, env, path, cfg, sites) for path, cfg in zip(paths, cfgs, strict=True)]
    sessions = []
    for i, role in enumerate(('machine', 'network', 'network', 'network')):
        email = f'operator-{i}@example.test'
        password = secrets.token_urlsafe(24)
        password_file = write(base / f'password-{i}', password)
        subprocess.run([api, 'create-staff', '--email-mfa', '--config', paths[0], '--role', role, '--email', email,
                        '--password-file', password_file], env=env, timeout=10, capture_output=True, check=True)
        Path(password_file).unlink()
        client = Website('console', cert)
        auth = '/api/v1/admin/auth/'
        challenge = client.request(cfgs[0], auth + 'sessions', dict(email=email, password=password))
        client.request(cfgs[1], auth + 'mfa', dict(challenge_id=challenge['challenge_id'], code=code(email)))
        assert client.profile(cfgs[0])['roles'] == [role]
        sessions.append(client)
    return processes, sessions


def publish(routers, cfgs, author, first, second):
    a, b = cfgs
    md5 = secrets.token_hex(16)
    changes = []
    for i, router in enumerate(routers):
        first.request(b, BGP + '/authorizations', dict(
            prefix=PREFIX[i], max_len=24, origin_asn=ASN, purpose='isolated-test',
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()))
        peer = dict(peer_asn=ASN, local_ip=TUNNEL[i], peer_ip=TUNNEL[1 - i], multihop=1, max_prefixes=8,
                    password=md5, import_prefixes=[PREFIX[1 - i]], export_prefixes=[PREFIX[i]], bfd=True)
        cfg = dict(enabled=True, bgp_enabled=True, local_asn=ASN, router_id=ENDPOINT[i],
                   fib_mode='full', origin_prefixes=[PREFIX[i]], peers=[peer])
        change = author.request(a, BGP + '/changes', dict(machine_id=router.id, config=cfg))
        assert change['config']['peers'][0]['password_set'] and md5 not in json.dumps(change)
        changes.append(change)
    link = author.request(b, BGP + '/links', dict(
        left_plan=changes[0]['plan_id'], right_plan=changes[1]['plan_id'],
        left_endpoint_ip=ENDPOINT[0], right_endpoint_ip=ENDPOINT[1], left_port=51820, right_port=51821,
        left_tunnel=TUNNEL[0] + '/32', right_tunnel=TUNNEL[1] + '/32', mtu=1400,
        left_allowed_prefixes=[PREFIX[1]], right_allowed_prefixes=[PREFIX[0]]))
    assert author.request(a, BGP + '/topology')['links'] == [link]
    requests = []
    for i, change in enumerate(changes):
        path = BGP + '/changes/' + change['id']
        preview = first.request(a, path + '/plans', dict(base_revision=change['base_revision']))
        assert preview['digest'] != change['digest']
        vote = dict(digest=preview['digest'], decision='approve', reason='reviewed lab routes and peer')
        author.request(a, path + '/approvals', vote, want=409)
        assert first.request(b, path + '/approvals', vote)['approval_count'] == 1
        assert second.request(a, path + '/approvals', vote)['state'] == 'approved'
        request = dict(digest=preview['digest'], expires_in_seconds=180)
        if i == 0:
            first.request(a, path + '/releases', request, want=409)
        requests.append((path + '/releases', request, {'Idempotency-Key': secrets.token_hex(16)}))
    path, body, key = requests[0]
    first.request(a, path, body, headers=key, want=409)
    body['peer_digests'] = {changes[1]['id']: requests[1][1]['digest']}
    pending = first.request(a, path, body, headers=key)['members']
    assert len(pending) == 2 and all(status['pending'] for status in pending)
    print('OK  Atomic BGP and WireGuard release, half-reviewed and single-ended releases denied')
    done = wait_for(lambda: first.request(b, path, body, headers=key)['members'],
                    lambda members: len(members) == 2 and not any(m['pending'] for m in members))
    for i, change in enumerate(changes):
        status, = (member for member in done if member['change_id'] == change['id'])
        previous, = (member for member in pending if member['change_id'] == change['id'])
        assert status['verified'], status.get('error_code')
        assert status['operation_id'] == previous['operation_id'] and status['received_at']
        assert status['change_id'] == changes[i]['id'] and status['machine_id'] == routers[i].id
        assert status['revision'] == changes[i]['revision'] == '1'
    blocked = first.request(b, BGP + '/changes/' + changes[0]['id'] + '/rollbacks',
                            dict(target_revision='1', reason='single endpoint rollback'), want=409)
    assert b'linked_rollback_required' in blocked
    committed = author.request(b, BGP + '/changes')['items']
    assert len(committed) == 2 and {c['id'] for c in committed} == {c['id'] for c in changes}
    assert all(c['state'] == 'committed' for c in committed)
    print('OK  Encrypted delivery to two EdgeNodes and verified routing worker receipts')
    return changes


def traffic(stack, base, left, right):
    # Both socket endpoints are /32 addresses inside the advertised /24s.
    # A successful TCP exchange tests actual Linux next-hop selection, WG
    # encryption and both directions of the peer's AllowedIPs policy.
    ready = base / 'listening'
    receiver = right.net.launch(stack, sys.executable, '-I', '-c', """
import socket, sys
from pathlib import Path
with socket.socket() as listener:
    listener.bind((sys.argv[1], 0))
    listener.listen()
    listener.settimeout(10)
    Path(sys.argv[3]).write_text(str(listener.getsockname()[1]))
    conn, peer = listener.accept()
    with conn:
        conn.settimeout(3)
        assert peer[0] == sys.argv[2] and conn.recv(1) == b'Q'
        conn.sendall(b'R')
""", SERVICE[1], SERVICE[0], ready)
    port = wait_for(lambda: ready.read_text() if ready.is_file() else '', str.isdecimal)
    left.net.run(sys.executable, '-I', '-c', """
import socket, sys
with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=3, source_address=(sys.argv[1], 0)) as conn:
    conn.sendall(b'Q')
    assert conn.recv(1) == b'R'
""", SERVICE[0], SERVICE[1], port)
    assert receiver.wait(timeout=3) == 0
    ready.unlink()


def check_kernel(routers):
    for router in routers:
        i = router.index
        assert router.connected(), 'expected established BGP, live BFD and a usable next hop'
        route, = router.routes()
        assert route['protocol'] == 'bird'
        interface = route['dev']
        assert router.net.links() == {'lo', f'lab{i}', interface}
        data, = json.loads(router.net.run('ip', '-j', '-s', '-d', 'link', 'show', 'dev', interface))
        assert data['linkinfo']['info_kind'] == 'wireguard' and data['mtu'] == 1400
        assert data['ifalias'] == 'EdgePlatform/edge-router'
        assert all(data['stats64'][direction]['packets'] > 0 for direction in ('rx', 'tx'))


def restart_controllers(stack, directory, routers, staff, cfg, env):
    # Capture establishment times as well as process identity. A quick flap
    # could otherwise be hidden by the time the controller reconnects.
    def sessions():
        result = []
        for router in routers:
            assert router.bird.poll() is None and router.worker.poll() is None
            bgp, = (line.split() for line in router.query('show protocols').splitlines()
                    if 'Established' in line and 'BGP' in line)
            bfd, = (line.split() for line in router.query('show bfd sessions').splitlines()
                    if 'edgewg' in line and 'Up' in line)
            # BIRD can round the same monotonic start time by 1 ms.
            result.append((bgp[4].split('.')[0], bfd[3].split('.')[0], router.routes()))
        return result

    before = sessions()
    for router in routers:
        args = router.node.args
        stop(router.node)
        assert router.node.returncode == 0
        check_kernel(routers)
        traffic(stack, directory, *routers)
        router.node = start(stack, args, env)
        epoch = int(router.online['session_epoch'])
        router.online = wait_for(lambda: staff.request(cfg, router.path), lambda m:
                                 m['lifecycle'] == 'online' and int(m['session_epoch']) > epoch)
        assert sessions() == before
        traffic(stack, directory, *routers)
    print('OK  TCP over WireGuard survived each controller outage with stable BGP, BFD and kernel routes')


def check_failover(processes, routers, changes, staff, author, b):
    assert routers[0].online['owner_api'] == routers[1].online['owner_api']
    processes[0].kill()
    processes[0].wait(timeout=5)
    for router in routers:
        switched = wait_for(lambda: staff.request(b, router.path), lambda m:
                            m['lifecycle'] == 'online' and m['owner_api'] != router.online['owner_api'])
        assert int(switched['session_epoch']) > int(router.online['session_epoch'])
        assert router.node.poll() is None and router.worker.poll() is None

    def has_session(item):
        peers = item['peers']
        return (item['worker_ready'] and item['worker_reachable'] and len(peers) == 1
                and peers[0]['state'] == 'established' and peers[0]['accepted_count'] == 1
                and peers[0]['exported_count'] == 1)

    health = wait_for(lambda: author.request(b, BGP + '/health')['items'],
                      lambda items: len(items) == 2 and all(has_session(v) for v in items))
    by_machine = {h['machine_id']: h for h in health}
    for i, change in enumerate(changes):
        h = by_machine[change['machine_id']]
        assert h['release_state'] == 'verified' and h['verified'] and h['release_revision'] == '1'
        peer, = h['peers']
        assert peer['peer_ip'] == TUNNEL[1 - i]
        assert peer['peer_id'] == change['config']['peers'][0]['id']
        assert h['fib_count'] == peer['fib_count'] >= 1
    print('OK  Complete API process loss, both EdgeNodes reconnected, live per-peer telemetry')


def bfd_withdrawal(left, right):
    # Stop only the BIRD child started above, keeping its TCP session open.
    # Detection must precede the configured 90-second hold timer.
    deadline = monotonic() + 10
    right.bird.send_signal(signal.SIGSTOP)
    try:
        while left.routes():
            if monotonic() > deadline:
                raise RuntimeError('BFD did not withdraw the learned route in time')
            sleep(0.1)
        assert PREFIX[1] not in left.query('show route')
    finally:
        right.bird.send_signal(signal.SIGCONT)
    print('OK  BFD withdrew the learned route from BIRD and Linux before the hold timer')


def exercise(stack, directory):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith('EDGE_') and k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy')}
    networks = setup_pair(stack, env)
    admin, app, sql = database(stack, directory)
    cert = certificates(directory / 'primary')
    env['SSL_CERT_FILE'] = cert['ca_file']
    smtp, code = stack.enter_context(mailbox(cert))
    cfgs = configuration(directory, app, cert, smtp)
    migration = write(directory / 'migration.json', dict(database=admin))
    subprocess.run([env_bin('EDGE_API_BIN'), 'migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql'],
                   env=env, capture_output=True, timeout=30, check=True)
    processes, (staff, author, first, second) = login(stack, directory, cfgs, env, cert, code)
    b = cfgs[1]
    routers = [Router(stack, directory, env, net, i, staff, b) for i, net in enumerate(networks)]
    changes = publish(routers, cfgs, author, first, second)
    wait_for(lambda: all(r.connected() for r in routers), bool)
    check_kernel(routers)
    traffic(stack, directory, *routers)
    print('OK  Single-hop iBGP, BFD and TCP over the learned prefixes on isolated kernel WireGuard')
    restart_controllers(stack, directory, routers, staff, b, env)
    check_failover(processes, routers, changes, staff, author, b)
    check_kernel(routers)
    traffic(stack, directory, *routers)
    assert sql("""SELECT COUNT(DISTINCT receipt_id) FROM routing_releases
        WHERE verified=1 AND executed_under_epoch IS NOT NULL AND result_digest IS NOT NULL""") == '2'
    bfd_withdrawal(*routers)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix='routing-')))
        exercise(stack, work.resolve())
