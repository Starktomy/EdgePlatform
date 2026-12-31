"""Exercise two complete HTTPS and gRPC replicas through the EdgeNode executable."""
from cdn_smoke import CDN
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import signal
import subprocess
import tempfile
from time import monotonic, sleep


def wait_for(read, condition, timeout=15):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        result = read()
        if condition(result):
            return result
        sleep(0.1)
    raise AssertionError("timed out waiting for device transition")


def test_fleet(directory, console, browser, staff, code):
    operator = browser(console)
    email = 'machine@example.test'
    auth = operator.request('/admin/auth/sessions', {
        'email': email, 'password': (directory / 'machine-password').read_text().strip()})
    operator.request('/admin/auth/mfa', {'challenge_id': auth['challenge_id'],
                                       'code': code(email, 'staff_mfa')})
    assert operator.profile()['roles'] == ['machine']
    operator.request('/admin/payments', want=403)
    base = '/admin/machines'
    staff.request(base, want=403)
    body = {'name': 'loopback', 'fault_domain': 'local-a'}
    staff.request(base, body, want=403)
    machine = operator.request(base, body, key='new')['resource_id']
    assert operator.request(base, body, key='new')['resource_id'] == machine
    operator.request(base, dict(body, name='another'), key='new', want=409)
    resource = base + '/' + machine
    assert operator.request(base)['items'][0]['lifecycle'] == 'created'
    staff.request(resource, want=403)
    assert operator.request(base + '/summary')['pending'] >= 1
    assert operator.request(resource + '/deployments')['items'] == []
    staff.request(resource + '/resources', want=403)
    initial = operator.request(resource + '/resources')
    assert not initial['configured'] and not initial['fresh']
    version = {'If-Match': '"' + initial['revision'] + '"'}
    operator.request(resource + '/resources', {}, method='PUT', headers=version, want=400)
    policy = dict(initial['policy'], region='hk', facility='hk-a', capacity_mbps=1000, cdn_mbps=600, proxy_mbps=400)
    operator.request(resource + '/resources', policy, method='PUT', headers=version)
    operator.request(resource + '/resources', policy, method='PUT', headers=version, want=412)
    changed = operator.request(resource + '/resources')
    assert changed['policy'] == policy and changed['configured']
    operator.request(resource, body, method='PATCH', headers={'If-Match': '"' + changed['revision'] + '"'})
    assert operator.request(resource)['footprint']['free_mbps'] == 0
    issue = resource + '/enrollments'
    expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
    data = {'expires_at': expiry.isoformat()}
    discovery = base + '/discovery-tokens'
    issued = [operator.request(discovery, dict(**data, name_prefix='qa', fault_domain='local-a', max_uses=2))
              for _ in range(2)]
    page = operator.request(discovery + '?active=true&limit=1')
    assert page['control_version'] and page['items'][0]['id'] == issued[1]['id']
    assert 'value' not in page['items'][0]
    after = operator.request(discovery + '?active=true&limit=1&cursor=' + page['next_cursor'])
    assert after['items'][0]['id'] == issued[0]['id']
    for entry in issued:
        assert operator.request(discovery + '/' + entry['id'] + '/revocations', {})['status'] == 'revoked'
    assert operator.request(discovery + '?active=true')['items'] == []
    first = operator.request(issue, data, key='issue')
    operator.request(issue, data, key='issue', want=409)
    current = operator.request(issue, data)
    assert current['value'] != first['value'] and current['id'] == machine
    endpoints = [(directory / f'control-{i}.addr').read_text().strip() for i in (1, 2)]
    assert current['endpoints'] == endpoints
    probe = resource + '/probes'
    operator.request(probe, {}, want=409)
    node = directory / 'edge-node'
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        token = work / 'token'
        state = work / 'state'

        def enroll(key, folder, success):
            token.write_text(key)
            token.chmod(0o600)
            result = subprocess.run([node, 'enroll', '--ca', directory / 'machine-ca.pem',
                                     '--token-file', token, '--state', folder,
                                     '--endpoints', ','.join(endpoints)],
                                    capture_output=True, text=True, timeout=20)
            assert (result.returncode == 0) == success
            if success:
                assert result.stdout.strip() == machine

        enroll(first['value'], work / 'old', False)
        enroll(current['value'], state, True)
        enroll(current['value'], work / 'duplicate', False)
        token.unlink()
        assert (state / 'state.json').stat().st_mode & 0o777 == 0o600
        operator.request(issue, data, want=409)
        assert operator.request(resource)['lifecycle'] == 'enrolled'
        renewed = subprocess.run([node, 'renew', '--state', state],
                                 capture_output=True, text=True, timeout=16)
        assert renewed.returncode == 0 and renewed.stdout.strip() == machine

        def read():
            return operator.request(resource)

        def queue(key):
            result = operator.request(probe, {}, key=key)
            assert operator.request(probe, {}, key=key)['resource_id'] == result['resource_id']
            return probe + '/' + result['resource_id']

        def completed(path, epoch):
            job = wait_for(lambda: operator.request(path), lambda v: v['state'] == 'completed')
            assert job['executed_under_epoch'] == epoch and job['receipt_id']
            assert operator.request(path) == job
            return job['receipt_id']

        pending = queue('offline-probe')
        assert operator.request(pending)['state'] == 'queued'
        cdn = CDN(directory, work, machine) if os.getenv('EDGE_CDN_BIN') else None
        cmd = [node, 'run', '--state', state]
        if cdn:
            cmd.extend(['--cdn-state', cdn.state])
        proc = subprocess.Popen(cmd, stderr=None if cdn else subprocess.DEVNULL)
        try:
            if cdn:
                cdn.start()
            online = wait_for(read, lambda m: m['lifecycle'] == 'online')
            epoch = online['session_epoch']
            receipt = completed(pending, epoch)
            wait_for(read, lambda m: m.get('lease_until', '') > online['lease_until'])
            required = {'telemetry_v1'}
            if cdn:
                required.add('cdn_https_v1')
            reported = wait_for(read, lambda m: bool(m.get('inventory')) and bool(m.get('capacity'))
                                and required <= set(m.get('capabilities', [])), timeout=15)
            assert operator.request(resource + '/history?limit=1')['items']
            assert operator.request(resource + '/drain', {})['status'] == 'draining'
            assert operator.request(resource + '/undrain', {})['status'] == 'online'
            inventory = reported['inventory']
            capacity = reported['capacity']
            assert inventory['hostname'] and inventory['os'] and inventory['arch'] and inventory['agent_version']
            assert 1 <= inventory['logical_cpus'] <= 4096
            assert isinstance(inventory['cpu_model'], str)
            for field in ('memory_total_bytes', 'disk_total_bytes'):
                assert isinstance(inventory[field], int) and inventory[field] >= 0
            for field in ('cpu_millis', 'memory_used_bytes', 'disk_used_bytes', 'open_fds'):
                assert isinstance(capacity[field], int) and capacity[field] >= 0
            assert capacity['memory_used_bytes'] <= inventory['memory_total_bytes']
            assert capacity['disk_used_bytes'] <= inventory['disk_total_bytes']
            if cdn:
                telemetry = wait_for(read, lambda m: any(
                    worker.get('module') == 'cdn' and worker.get('reachable')
                    for worker in m.get('modules', [])), timeout=15)
                cdn_worker, = [worker for worker in telemetry['modules'] if worker.get('module') == 'cdn']
                assert cdn_worker['ready'] is False and isinstance(cdn_worker['last_probe_unix_ms'], int)
                cdn.exercise()
            # Stop only the replica launched by this invocation of tools/dev.sh.
            index, = [n for n in (1, 2) if 'owner ' + online['owner_api'] in
                      (directory / f'control-{n}.log').read_text()]
            pid = int((directory / f'control-{index}.pid').read_text())
            assert Path(f'/proc/{pid}/exe').samefile(directory / 'edge-api')
            assert Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[1:3] == [
                b'replica-dev', str(index).encode()]
            # Make sure this exact owner serves the existing staff cookie too.
            wait_for(lambda: operator.profile(), lambda _: operator.owner == online['owner_api'])
            os.kill(pid, signal.SIGKILL)
            wait_for(lambda: Path(f'/proc/{pid}').exists(), lambda alive: not alive)
            assert operator.profile()['roles'] == ['machine']
            assert operator.owner != online['owner_api']
            switched = wait_for(read, lambda m: m['lifecycle'] == 'online'
                                and m['owner_api'] != online['owner_api'])
            assert int(switched['session_epoch']) > int(epoch)
            assert operator.owner == switched['owner_api']
            assert completed(queue('after-switch'), switched['session_epoch']) != receipt
            if cdn:
                cdn.after_switch()
                cdn.short_lease()
            revoke = resource + '/revocations'
            operator.request(revoke, {'reason': 'local integration test'})
            assert read()['lifecycle'] == 'revoked'
            operator.request(probe, {}, want=409)
            operator.request(issue, data, want=409)
            sleep(2.5)
            assert 'owner_api' not in read() and read()['session_epoch'] == switched['session_epoch']
            if cdn:
                proc.terminate()
                proc.wait(timeout=8)
                cdn.offline_expiry()
        finally:
            proc.terminate()
            proc.wait(timeout=8)
            if cdn:
                cdn.close()
        denied = subprocess.run([node, 'renew', '--state', state], capture_output=True, timeout=15)
        assert denied.returncode != 0
    operator.logout()
    print("OK  Real Ed25519 enrollment, renewal, heartbeat, offline queue, two-process failover, probe receipts and revocation")
