"""Planned MariaDB switchover using two disposable servers and one local TLS passthrough."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import secrets
from select import select
import signal
import socket
import socketserver
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import sleep

from database_restart_smoke import LocalMariaDB, migrate, private_environment
from replica_smoke import (LOOPBACK, Website, certificates, configuration, enroll, login,
                           mailbox, serve, wait_for, write)


@contextmanager
def writer_endpoint(primary):
    """A test-only manual switch. No health checks, writer election or TLS termination."""
    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            db = self.server.target
            proc = db.proc if db is not None else None
            if proc is None or proc.poll() is not None:
                return
            try:
                with socket.create_connection((LOOPBACK, db.port), timeout=3) as sql:
                    self.request.settimeout(3)
                    peers = {self.request: sql, sql: self.request}
                    while self.server.target is db:
                        for source in select(list(peers), [], [], 0.2)[0]:
                            data = source.recv(65536)
                            if not data:
                                return
                            peers[source].sendall(data)
            except OSError:
                # Existing pooled connections to a stopped writer must close.
                return

    with socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay) as server:
        server.target = primary
        thread = Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.05), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.target = None
            server.shutdown()
            thread.join(timeout=5)


def position(primary):
    filename, raw, *_ = primary.sql('SHOW MASTER STATUS').split('\t')
    assert re.fullmatch(r'edge-bin\.\d+', filename)
    return filename, int(raw)


def replicate(primary, standby):
    assert primary.sql('SELECT @@server_id, @@read_only, @@binlog_format') == '101\t0\tROW'
    assert standby.sql('SELECT @@server_id, @@read_only, @@binlog_format') == '102\t1\tROW'
    user = 'repl' + secrets.token_hex(8)
    password = secrets.token_hex(24)
    # The replication user belongs to the first server alone. Start the
    # replica from a known position before creating any application tables.
    primary.sql(f"CREATE USER '{user}'@'{LOOPBACK}' IDENTIFIED BY '{password}' REQUIRE SSL; "
                f"GRANT REPLICATION SLAVE ON *.* TO '{user}'@'{LOOPBACK}'")
    file, pos = position(primary)
    ca = primary.cert['ca_file']
    if "'" in ca or '\\' in ca:
        raise ValueError('Use a simple private temporary directory path for the MariaDB CA')
    standby.sql(f"CHANGE MASTER TO MASTER_HOST='{LOOPBACK}', MASTER_PORT={primary.port}, "
                f"MASTER_USER='{user}', MASTER_PASSWORD='{password}', MASTER_USE_GTID=no, "
                f"MASTER_LOG_FILE='{file}', MASTER_LOG_POS={pos}, MASTER_CONNECT_RETRY=1, "
                f"MASTER_SSL=1, MASTER_SSL_CA='{ca}', MASTER_SSL_VERIFY_SERVER_CERT=1; START SLAVE")
    wait_for(lambda: standby.sql('SELECT Slave_IO_Running, Slave_SQL_Running, Master_Server_Id, '
                                 'Master_SSL_Allowed, Master_SSL_Verify_Server_Cert '
                                 'FROM information_schema.SLAVE_STATUS'),
             lambda v: v == 'Yes\tYes\t101\tYes\tYes')


def fence_and_sync(primary, standby):
    # EdgeAPI only has schema-local DML privileges. No privileged writer
    # exists in this isolated test after the migration has exited.
    primary.sql('SET GLOBAL read_only=1')
    assert primary.sql('SELECT @@GLOBAL.read_only') == '1'
    wait_for(lambda: primary.sql('SELECT COUNT(*) FROM information_schema.INNODB_TRX '
                                'WHERE trx_rows_modified>0'), lambda count: count == '0')
    file, pos = position(primary)
    waited = standby.sql(f"SELECT MASTER_POS_WAIT('{file}',{pos},7)")
    assert waited.isdigit(), 'replica did not apply the fenced writer position'
    executed = standby.sql('SELECT Relay_Master_Log_File, Exec_Master_Log_Pos, Last_IO_Errno, '
                           'Last_SQL_Errno, Slave_IO_Running, Slave_SQL_Running '
                           'FROM information_schema.SLAVE_STATUS')
    assert executed == f'{file}\t{pos}\t0\t0\tYes\tYes'
    standby.sql('STOP SLAVE')
    assert position(primary) == (file, pos), 'writer advanced after fencing'
    return file, pos


def exercise(stack, work):
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    env = private_environment(work)

    def server(name, server_id, standby=False):
        path = work / name
        path.mkdir(mode=0o700)
        db = LocalMariaDB(stack, path, env, server_id=server_id, standby=standby)
        db.start()
        return db

    primary = server('primary', 101)
    standby = server('standby', 102, standby=True)
    replicate(primary, standby)
    proxy = stack.enter_context(writer_endpoint(primary))
    roots = write(work / 'db-ca.pem', ''.join(Path(db.cert['ca_file']).read_text()
                                              for db in (primary, standby)))
    app = migrate(work, env, api, primary, proxy.server_address[1], roots)
    cert = certificates(work / 'service-tls')
    env['SSL_CERT_FILE'] = cert['ca_file']
    smtp, code = stack.enter_context(mailbox(cert))
    a, b = configuration(work, app, cert, smtp)
    files = [write(work / f'replica-{i}.json', cfg) for i, cfg in enumerate((a, b))]
    operator = dict(email='switchover@example.test', password=secrets.token_urlsafe(24))
    password = write(work / 'staff-password', operator['password'])
    subprocess.run([api, 'create-staff', '--email-mfa', '--config', files[0], '--role', 'machine',
                    '--email', operator['email'], '--password-file', password],
                   env=env, check=True, timeout=20)
    portal, staff = Website('portal', cert), Website('console', cert)
    processes = [serve(stack, api, env, path, cfg, (portal, staff)) for path, cfg in zip(files, (a, b))]
    org = login(a, b, portal, staff, operator, code)
    customer, employee = portal.profile(a), staff.profile(b)
    projects = portal.request(a, org + '/projects')

    machines = '/api/v1/admin/machines'
    body = dict(name='before', fault_domain='local')
    key = {'Idempotency-Key': secrets.token_hex(16)}
    machine_id = staff.request(a, machines, body, headers=key)['resource_id']
    resource = machines + '/' + machine_id
    node = enroll(stack, work, env, a, staff, resource)
    before = wait_for(lambda: staff.request(b, resource), lambda item: item['lifecycle'] == 'online')

    def probe(machine):
        path = resource + '/probes'
        job = staff.request(a, path, {})['resource_id']
        path += '/' + job
        result = wait_for(lambda: staff.request(b, path), lambda item: item['state'] == 'completed')
        assert result['receipt_id'] and result['executed_under_epoch'] == machine['session_epoch']
        return path, result

    previous, receipt = probe(before)
    file, pos = fence_and_sync(primary, standby)
    name = app['name']
    check = f'SELECT COUNT(*) FROM {name}.machine_probes WHERE receipt_id IS NOT NULL'
    assert standby.sql(check) == primary.sql(check) == '1'
    print(f'OK  TLS replication reached the fenced primary at {file}:{pos} with the first probe committed')

    def health(status):
        for cfg in (a, b):
            for site in (portal, staff):
                assert not site.request(cfg, '/livez')
                if status == 200:
                    site.wait_ready(cfg)
                else:
                    assert not site.request(cfg, '/readyz', want=status)

    health(503)
    proxy.target = None
    primary.shutdown()
    assert primary.proc is None and not primary.socket.exists()
    standby.sql('RESET SLAVE ALL')
    assert standby.sql('SELECT COUNT(*) FROM information_schema.SLAVE_STATUS') == '0'
    assert standby.sql('SELECT @@GLOBAL.read_only') == '1'
    proxy.target = standby
    health(503)
    # Even public reads must not get a new pool connection to the standby.
    for cfg in (a, b):
        for site, path in ((portal, '/api/v1/public/catalog'), (staff, '/api/v1/admin/me')):
            error = json.loads(site.request(cfg, path, want=503))
            assert error['code'] == 'service_unavailable' and error['retryable']
    sleep(3)  # allow the old device stream to observe a failed lease renewal
    health(503)
    print('OK  Old writer stopped and both API replicas stayed unready on the reachable read-only standby')

    # Simulate a misdirected writer endpoint without altering a real
    # deployment. Preserve and restore only this temporary database's key.
    marker = f"{name}.settings_versions WHERE category='edge-api.cluster' AND revision=1"
    expected = standby.sql('SELECT HEX(digest) FROM ' + marker)
    assert re.fullmatch('[A-F0-9]{64}', expected)

    def set_digest(value):
        standby.sql(f"UPDATE {name}.settings_versions SET digest=UNHEX('{value}') "
                    "WHERE category='edge-api.cluster' AND revision=1")

    set_digest(secrets.token_hex(32))
    standby.sql('SET GLOBAL read_only=0')
    assert standby.sql('SELECT @@GLOBAL.read_only') == '0'
    health(503)
    for cfg in (a, b):
        staff.request(cfg, machines, dict(name='wrong-writer', fault_domain='local'), want=503)
        portal.request(cfg, '/api/v1/public/catalog', want=503)
    assert standby.sql(f"SELECT COUNT(*) FROM {name}.machines") == '1'
    print('OK  Both pools rejected a writable target with the wrong cluster identity')
    set_digest(expected)
    health(200)
    for cfg in (a, b):
        assert portal.profile(cfg) == customer and staff.profile(cfg) == employee
        assert portal.request(cfg, org + '/projects') == projects
        assert staff.request(cfg, previous) == receipt
    assert staff.request(b, machines, body, headers=key)['resource_id'] == machine_id
    added = staff.request(b, machines, dict(name='after', fault_domain='local'))['resource_id']
    assert staff.request(a, machines + '/' + added)['name'] == 'after'
    after = wait_for(lambda: staff.request(b, resource), lambda item:
                     item['lifecycle'] == 'online' and int(item['session_epoch']) > int(before['session_epoch']))
    assert probe(after)[1]['receipt_id'] != receipt['receipt_id'] and standby.sql(check) == '2'
    assert all(p.poll() is None for p in (node, *processes))
    print('OK  Promotion preserved sessions, idempotent writes, device reconnect and receipts without API restart')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        directory = stack.enter_context(TemporaryDirectory(prefix='edge-fo-'))
        exercise(stack, Path(directory).resolve())
