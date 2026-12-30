"""Crash a real node on either side of the commit of a durable probe receipt."""
from base64 import b64decode
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
from select import select
import signal
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Thread

from replica_smoke import (LOOPBACK, ROOT, Website, certificates, configuration, database,
                           enroll, login, mailbox, serve, start, wait_for, write)


@contextmanager
def forward(endpoint):
    # Pause a direction at the TCP level. No TLS termination, protocol changes,
    # or interception of application messages in the node or API is needed.
    host, port = endpoint.split(':')
    assert host == LOOPBACK
    upstream, downstream, done = Event(), Event(), Event()

    class Handler(BaseRequestHandler):
        def handle(self):
            try:
                with socket.create_connection((LOOPBACK, int(port)), timeout=3) as backend:
                    client = self.request
                    client.settimeout(3)
                    pending = {}
                    directions = {client: (backend, upstream), backend: (client, downstream)}
                    while not done.is_set():
                        # Buffer at most one chunk per direction. An unrelated
                        # heartbeat must not block delivery of the probe.
                        sources = [s for s in directions if s not in pending]
                        readable, _, _ = select(sources, [], [], 0.05)
                        for source in readable:
                            pending[source] = source.recv(65536)
                            if not pending[source]:
                                return
                        for source, (target, pause) in directions.items():
                            if source in pending and not pause.is_set():
                                target.sendall(pending.pop(source))
            except OSError:
                pass  # The test deliberately kills both sides of a TCP connection.

    with ThreadingTCPServer((LOOPBACK, 0), Handler) as listener:
        thread = Thread(target=listener.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield f'{LOOPBACK}:{listener.server_address[1]}', upstream, downstream
        finally:
            done.set()
            listener.shutdown()
            thread.join(timeout=5)


def exercise(stack, work):
    env = {k: v for k, v in os.environ.items() if not k.startswith('EDGE_')}
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    node = Path(os.environ['EDGE_NODE_BIN']).resolve(strict=True)
    admin, app, sql = database(stack, work)
    cert = certificates(work / 'tls')
    env['SSL_CERT_FILE'] = cert['ca_file']
    smtp, code = stack.enter_context(mailbox(cert))
    configs = configuration(work, app, cert, smtp)
    migration = write(work / 'migration.json', dict(database=admin))
    subprocess.run([api, 'migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql'],
                   env=env, timeout=30, check=True)
    portal, staff = Website('portal', cert), Website('console', cert)
    relays = [stack.enter_context(forward(cfg['control']['listen'])) for cfg in configs]
    for cfg in configs:
        cfg['control']['endpoints'] = [relay[0] for relay in relays]
    a, b = configs
    paths = [write(work / f'api-{index}.json', cfg) for index, cfg in enumerate(configs)]
    operator = dict(email='machine@example.test', password=secrets.token_urlsafe(24))
    password = write(work / 'password', operator['password'])
    subprocess.run([api, 'create-staff', '--email-mfa', '--config', paths[0], '--role', 'machine',
                    '--email', operator['email'], '--password-file', password],
                   env=env, timeout=15, check=True)

    def launch(i):
        return serve(stack, api, env, paths[i], configs[i], (portal, staff))

    first, second = launch(0), launch(1)
    login(a, b, portal, staff, operator, code)
    machines = '/api/v1/admin/machines'
    machine = staff.request(b, machines, dict(name='restart', fault_domain='loopback'))['resource_id']
    resource = machines + '/' + machine
    proc = enroll(stack, work, env, a, staff, resource)
    original = wait_for(lambda: staff.request(a, resource), lambda m: m['lifecycle'] == 'online')
    state = work / 'node' / 'state.json'
    credential = json.loads(state.read_bytes())['Leaf']
    for i, api_proc in enumerate((first, second)):
        src, dest = configs[i], configs[1-i]
        _, upstream, downstream = relays[i]
        upstream.set()
        job = staff.request(src, resource + '/probes', {})['resource_id']
        path = resource + '/probes/' + job
        receipt, = wait_for(lambda: json.loads(state.read_bytes()).get('Receipts', []), bool)
        identifier = b64decode(receipt['ID']).hex()
        assert b64decode(receipt['Job']).hex() == job
        assert str(receipt['Epoch']) == original['session_epoch']
        assert staff.request(src, path)['state'] == 'running'
        if i == 1:
            # The second attempt reaches the DB but no ACK can reach the node.
            downstream.set()
            upstream.clear()
            committed = wait_for(lambda: staff.request(src, path), lambda r: r['state'] == 'completed')
            assert committed['receipt_id'] == identifier
            assert json.loads(state.read_bytes())['Receipts'] == [receipt]
        proc.kill()
        proc.wait(timeout=5)
        api_proc.kill()
        api_proc.wait(timeout=5)
        upstream.clear()
        downstream.clear()
        if i == 0:
            assert staff.request(dest, path)['state'] == 'running'
        proc = start(stack, [node, 'run', '--state', state.parent], env)
        current = wait_for(lambda: staff.request(dest, resource), lambda m: m['lifecycle'] == 'online'
                           and m['owner_api'] != original['owner_api'])
        assert int(current['session_epoch']) > int(original['session_epoch'])
        result = wait_for(lambda: staff.request(dest, path), lambda r: r['state'] == 'completed')
        assert result['receipt_id'] == identifier and result['executed_under_epoch'] == str(receipt['Epoch'])
        restored = wait_for(lambda: json.loads(state.read_bytes()), lambda s: not s.get('Receipts'))
        assert restored['Leaf'] == credential and restored['Epoch'] == int(current['session_epoch'])
        assert proc.poll() is None and sql('SELECT COUNT(*) FROM machine_probes WHERE received_at IS NOT NULL') == str(i + 1)
        if i == 0:
            print('OK  Node and API crashed before commit, the peer accepted the original durable receipt')
            launch(0)
        else:
            assert result == committed
            print('OK  Node and API crashed before acknowledgement, the peer deduplicated the committed receipt')
        original = current
    new_job = staff.request(a, resource + '/probes', {})['resource_id']
    last = wait_for(lambda: staff.request(a, resource + '/probes/' + new_job), lambda r: r['state'] == 'completed')
    assert last['executed_under_epoch'] == original['session_epoch'] and last['receipt_id'] != identifier
    print('OK  Original certificate survived both restarts and the new session completed a fresh probe')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = stack.enter_context(TemporaryDirectory(prefix='edge-replay-'))
        exercise(stack, Path(work).resolve())
