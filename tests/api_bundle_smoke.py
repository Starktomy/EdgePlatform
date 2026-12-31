"""Install the local Linux archive twice using its templates and device CA tools."""
from contextlib import ExitStack
import hashlib
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from replica_smoke import (ROOT, Website, certificates, configuration, database, login,
                           mailbox, serve, write)


def unpack(work):
    arch = subprocess.check_output(['go', 'env', 'GOARCH'], text=True).strip()
    name = 'edge-api-linux-' + arch
    with tarfile.open(ROOT / 'dist' / (name + '.tar.gz')) as package:
        for entry in package:
            path = Path(entry.name)
            assert path.parts[0] == name and '..' not in path.parts
            assert entry.isdir() or entry.isfile()
            assert entry.mode == (0o755 if entry.isdir() or path.name in {'edge-api', 'keys.sh', 'install.sh', 'install-node.sh', 'install-node-alpine.sh', 'upgrade.sh', 'auto-update.sh', 'rotate-keys.sh', 'setup-systemd.py', 'setup-openrc.py', 'openrc-launch.py'} else 0o644)
            assert path.suffix not in {'.pem', '.key', '.cnf', '.env', '.token'}
        package.extractall(work, filter='data')
    release = work / name
    expected = {p.relative_to(release).as_posix() for p in release.rglob('*') if p.is_file()}
    expected.remove('SHA256SUMS')
    assert expected == {line[66:] for line in (release / 'SHA256SUMS').read_text().splitlines()}
    subprocess.run(['sha256sum', '--quiet', '-c', 'SHA256SUMS'], cwd=release, check=True)
    assert (release / 'schema.sql').read_bytes() == (ROOT / 'db/schema.sql').read_bytes()
    assert (release / 'setup-openrc.py').read_bytes() == (ROOT / 'deploy/setup-systemd.py').read_bytes()
    for name in ['compose.yaml', 'README.md']:
        relative = Path('docker/edge-api') / name
        assert (release / relative).read_bytes() == (ROOT / 'deploy' / relative).read_bytes()
    return release


def check_installer(site, cfg, release):
    console = cfg['console']
    host, port = console['listen'].split(':')
    conn = HTTPSConnection(host, int(port), context=site.context, timeout=12)
    try:
        conn.request('GET', '/api/v1/public/node-installer', headers={'Host': console['origin'].removeprefix('https://')})
        response = conn.getresponse()
        assert response.status == 200 and response.getheader('Content-Type').startswith('text/x-shellscript')
        script = response.read().decode()
    finally:
        conn.close()
    control = cfg['control']
    endpoints = ','.join(control['endpoints'])
    ca = Path(control['ca_file']).read_text().strip()
    expected = (release / 'install-node.sh').read_text().replace('__EDGE_CA_PLACEHOLDER__', ca, 1)
    expected = expected.replace('DEFAULT_ENDPOINTS=""', f'DEFAULT_ENDPOINTS="{endpoints}"', 1)
    assert 'PRIVATE KEY-----' not in script and script == expected
    subprocess.run(['sh', '-n'], input=script, text=True, check=True)
    if root := os.environ.get('EDGE_NODE_ARCHIVES'):
        for target in ['linux', 'alpine']:
            for arch in ['amd64', 'arm64']:
                with (Path(root) / f'edge-node-{target}-{arch}.tar.gz').open('rb') as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                assert f'SHA_{target.upper()}_{arch.upper()}="{digest}"' in script


def exercise(stack, work):
    release = unpack(work)
    env = {k: v for k, v in os.environ.items() if not k.startswith('EDGE_')}
    admin, app, _ = database(stack, work)
    api = release / 'edge-api'
    script = release / 'keys.sh'
    cluster = work / 'cluster'

    def command(*args, reject=False):
        result = subprocess.run(args, cwd=work, env=env, capture_output=True, timeout=30)
        assert (result.returncode != 0) == reject, (args[0].name, args[1], result.returncode)

    migration = json.loads((release / 'migrate.example.json').read_text())
    migration['database'] = admin
    command(api, 'migrate', '--config', write(work / 'migrate.json', migration),
            '--schema', release / 'schema.sql')
    command(script, 'init', cluster)
    command(script, 'init', cluster, reject=True)
    command(script, 'issue', cluster, 'bad,dns', work / 'invalid', reject=True)
    assert not (work / 'invalid').exists()
    print('OK  Archive inventory, permissions, checksums, packaged schema and CA initialization')

    template = (release / 'edge-api.example.json').read_text()
    hosts = [json.loads(template)[site]['origin'].removeprefix('https://') for site in ('portal', 'console')]
    cert = certificates(work / 'web-tls', hosts)
    smtp, code = stack.enter_context(mailbox(cert))
    env['SSL_CERT_FILE'] = cert['ca_file']
    sites = [Website(site, cert) for site in ('portal', 'console')]
    configs, keys = [], []
    for i, local in enumerate(configuration(work, app, cert, smtp)):
        dest = work / ('host-' + str(i))
        dest.mkdir()
        cfg = json.loads(template.replace('/opt/edge-api/current', str(release)).replace('/etc/edge-api', str(dest)))
        cfg.update(database=app, smtp=smtp)
        (dest / 'cluster').mkdir()
        for source in cluster.iterdir():
            assert source.stat().st_mode & 0o777 == 0o600
            (dest / 'cluster' / source.name).write_bytes(source.read_bytes())
        control = cfg['control']
        control['node_installer'] = str(release / 'install-node.sh')
        hostname = control['endpoints'][i].split(':')[0]
        control['listen'] = local['control']['listen']
        command(script, 'issue', cluster, hostname, dest / 'control')
        command(script, 'issue', cluster, hostname, dest / 'control', reject=True)
        keys.append(Path(control['key_file']).read_bytes())
        for site in ('portal', 'console'):
            cfg[site]['listen'] = local[site]['listen']
            for field in ('cert_file', 'key_file'):
                Path(cfg[site][field]).write_bytes(Path(cert[field]).read_bytes())
        path = write(dest / 'server.json', cfg)
        configs.append(cfg)
        if i == 0:
            operator = dict(email='machine@example.test', password=secrets.token_urlsafe(24))
            password = write(work / 'staff-password', operator['password'])
            verify = (api, 'check-config', '--config', path, '--admin-password-file', password)
            command(*verify, reject=True)
            command(*verify, '--admin-email', 'invalid', reject=True)
            command(*verify, '--admin-email', operator['email'], '--join', reject=True)
            command(*verify, '--admin-email', operator['email'])
            command(api, 'create-staff', '--email-mfa', '--config', path, '--role', 'machine', '--email', operator['email'],
                    '--password-file', password)
        command(api, 'check-config', '--config', path)
        command(api, 'check-config', '--config', path, '--empty', reject=True)
        command(api, 'check-config', '--config', path, '--join', reject=(i == 0))
        command(api, 'ready', '--config', path, reject=True)
        serve(stack, api, env, path, cfg, sites, control_host=hostname)
        command(api, 'ready', '--config', path)
        check_installer(sites[1], cfg, release)
        invalid = dict(cfg, console=dict(cfg['console'], origin='https://wrong.example.test'))
        command(api, 'ready', '--config', write(dest / 'bad-host.json', invalid), reject=True)
        command(api, 'check-config', '--config', dest / 'bad-host.json', reject=True)
        command(api, 'check-config', '--config', path, '--join')
    assert keys[0] != keys[1]
    login(*configs, *sites, operator, code)
    print('OK  Two packaged replicas with distinct device endpoints, both web assets, registration and MFA')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Run this test with assertions enabled')
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with ExitStack() as stack:
        work = stack.enter_context(TemporaryDirectory(prefix='edge-bundle-'))
        exercise(stack, Path(work).resolve())
