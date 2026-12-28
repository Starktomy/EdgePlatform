"""Exercise staged key rotation across two live EdgeAPI replicas."""
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from replica_smoke import (ROOT, Website, certificates, configuration,
                           database, mailbox, serve, write)


def command(api, args, *, reject=False):
    result = subprocess.run([api, *args], capture_output=True, text=True, timeout=30)
    assert (result.returncode != 0) == reject, (args[:2], result.returncode, result.stderr.strip())
    return result


def key_command(api, cfg, operation, purpose, *extra, reject=False):
    return command(api, ['keys', operation, '--config', str(cfg), '--purpose', purpose, *extra], reject=reject)


def wait_key_command(api, cfg, operation, purpose, *extra, timeout=15):
    deadline = monotonic() + timeout
    last = None
    while monotonic() < deadline:
        result = subprocess.run([api, 'keys', operation, '--config', str(cfg), '--purpose', purpose, *extra],
                                capture_output=True, text=True, timeout=30)
        if result.returncode == 0:
            return result
        last = result
        sleep(0.2)
    raise RuntimeError(f'{operation} {purpose} was not accepted: {last.stderr.strip() if last else "no result"}')


def wait_ready(configs, sites, processes, timeout=15):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        assert all(process.poll() is None for process in processes), 'replica exited during key rotation'
        try:
            for cfg in configs:
                for site in sites:
                    site.request(cfg, '/readyz')
            return
        except (AssertionError, OSError):
            sleep(0.1)
    raise RuntimeError('replicas did not return to readiness after key rotation')


def replace_server_certificate(cluster, old_cert, old_key, work):
    """Issue a replacement control leaf from the new CA, then install it atomically."""
    openssl = ['openssl']
    temp = work / 'issued-control'
    temp.mkdir(mode=0o700)
    new_ca = temp / 'machine-ca-new.pem'
    new_key = temp / 'machine-ca-new.key'
    subprocess.run(openssl + ['x509', '-in', str(cluster / 'machine-ca.pem.next'), '-out', str(new_ca)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15)
    new_key.write_bytes((cluster / 'machine-ca.key.next').read_bytes())
    new_key.chmod(0o400)
    subprocess.run(openssl + ['req', '-new', '-newkey', 'ed25519', '-nodes', '-subj', '/CN=EdgePlatform Control',
                              '-keyout', str(temp / 'server.key'), '-out', str(temp / 'request.csr')],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15)
    (temp / 'server.ext').write_text(
        'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n'
        'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n')
    subprocess.run(openssl + ['x509', '-req', '-in', str(temp / 'request.csr'), '-CA', str(new_ca),
                              '-CAkey', str(new_key), '-set_serial', '0x02', '-days', '5',
                              '-extfile', str(temp / 'server.ext'), '-out', str(temp / 'server.pem')],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=15)
    (temp / 'server.key').chmod(0o400)
    (temp / 'server.pem').chmod(0o600)
    os.replace(temp / 'server.key', old_key)
    os.replace(temp / 'server.pem', old_cert)


def exercise(stack, work):
    api = Path(os.environ['EDGE_API_BIN']).resolve(strict=True)
    keys_script = ROOT / 'deploy' / 'keys.sh'
    rotate_script = ROOT / 'deploy' / 'rotate-keys.sh'
    env = {k: v for k, v in os.environ.items() if not k.startswith('EDGE_')}
    admin, app, query = database(stack, work)
    cert = certificates(work / 'primary')
    smtp, _ = stack.enter_context(mailbox(cert))
    configs = configuration(work, app, cert, smtp)

    cluster = work / 'cluster'
    command(keys_script, ['init', str(cluster)])
    # Use the test CA so the packaged serving leaf chains to the cluster overlap bundle.
    (cluster / 'machine-ca.pem').write_bytes(Path(cert['ca_file']).read_bytes())
    (cluster / 'machine-ca.key').write_bytes(Path(cert['ca_key_file']).read_bytes())
    (cluster / 'machine-ca.pem').chmod(0o600)
    (cluster / 'machine-ca.key').chmod(0o600)
    control = work / 'control-tls'
    control.mkdir(mode=0o700)
    (control / 'server.pem').write_bytes(Path(cert['cert_file']).read_bytes())
    (control / 'server.key').write_bytes(Path(cert['key_file']).read_bytes())
    (control / 'server.pem').chmod(0o600)
    (control / 'server.key').chmod(0o400)
    for cfg in configs:
        cfg['web_secret_file'] = str(cluster / 'web.key')
        cfg['control_secret_file'] = str(cluster / 'control.key')
        cfg['control']['ca_file'] = str(cluster / 'machine-ca.pem')
        cfg['control']['ca_key_file'] = str(cluster / 'machine-ca.key')
        cfg['control']['cert_file'] = str(control / 'server.pem')
        cfg['control']['key_file'] = str(control / 'server.key')
    paths = [work / 'a.json', work / 'b.json']
    for path, cfg in zip(paths, configs):
        write(path, cfg)

    migration = write(work / 'migration.json', {'database': admin})
    command(api, ['migrate', '--config', migration, '--schema', ROOT / 'db/schema.sql'])
    sites = [Website(site, cert) for site in ('portal', 'console')]
    processes = [serve(stack, api, env, path, cfg, sites) for path, cfg in zip(paths, configs)]
    assert query("SELECT COUNT(*) FROM platform_key_versions WHERE state='active'") == '3'

    def cycle(purpose, extra_stage=()):
        command(rotate_script, [str(cluster), purpose])
        secret_paths = [cluster / 'web.key.next', cluster / 'control.key.next',
                        cluster / 'machine-ca.key.next', cluster / 'machine-ca.pem.next']
        secret_texts = [path.read_text().strip() for path in secret_paths if path.exists()]
        staged = key_command(api, paths[0], 'stage', purpose, *extra_stage)
        for text in secret_texts:
            assert text not in staged.stdout and text not in staged.stderr
        committed = wait_key_command(api, paths[0], 'commit', purpose)
        for text in secret_texts:
            assert text not in committed.stdout and text not in committed.stderr
        wait_ready(configs, sites, processes)
        revision = query(f"SELECT revision FROM platform_key_versions WHERE purpose='{purpose}' AND state='retiring'")
        retired = wait_key_command(api, paths[0], 'retire', purpose, '--revision', revision)
        assert 'state=retired' in retired.stdout
        wait_ready(configs, sites, processes)
        return secret_texts

    cycle('web')
    cycle('control')

    # Machine CA rotation keeps the old CA trusted through commit. Before
    # retiring it, devices and the control leaf must move to the new CA.
    command(rotate_script, [str(cluster), 'machine_ca'])
    machine_secret = (cluster / 'machine-ca.key.next').read_text().strip()
    staged = key_command(api, paths[0], 'stage', 'machine_ca')
    assert machine_secret not in staged.stdout and machine_secret not in staged.stderr
    committed = wait_key_command(api, paths[0], 'commit', 'machine_ca')
    assert machine_secret not in committed.stdout and machine_secret not in committed.stderr
    wait_ready(configs, sites, processes)
    replace_server_certificate(cluster, control / 'server.pem', control / 'server.key', work)
    wait_key_command(api, paths[0], 'retire', 'machine_ca', '--revision', '1')
    wait_ready(configs, sites, processes)
    assert query("SELECT state FROM platform_key_versions WHERE purpose='machine_ca' AND revision=1") == 'retired'
    assert query("SELECT state FROM platform_key_versions WHERE purpose='web' AND revision=2") == 'active'
    assert query("SELECT state FROM platform_key_versions WHERE purpose='control' AND revision=2") == 'active'
    print('OK  Two live replicas stage, validate, activate and retire web, control and overlapping machine CA material')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix='edge-rotation-')))
        exercise(stack, work.resolve())
