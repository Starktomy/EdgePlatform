"""Assemble a native Linux EdgeAPI artifact from an explicit file list."""
from hashlib import sha256
import os
import re
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

if __package__:
    from .release_installers import pinned_scripts
else:
    from release_installers import pinned_scripts

ROOT = Path(__file__).resolve().parents[1]


def install_mode(info):
    # A restrictive build umask must not break read access for the service UID.
    info.uid = info.gid = 0
    info.uname = info.gname = 'root'
    scripts = {'edge-api', 'keys.sh', 'install.sh', 'install-node.sh', 'install-node-alpine.sh', 'upgrade.sh', 'auto-update.sh', 'rotate-keys.sh',
               'setup-systemd.py', 'setup-openrc.py', 'openrc-launch.py'}
    info.mode = 0o755 if info.isdir() or Path(info.name).name in scripts else 0o644
    return info


def build():
    archives = os.environ.get('EDGE_NODE_ARCHIVES')
    tag = os.environ.get('EDGE_RELEASE_TAG')
    if tag and not archives:
        raise ValueError('a release requires EDGE_NODE_ARCHIVES with all node archives')
    if archives:
        version = re.search(r'const Version = "([^"]+)"', (ROOT / 'contracts/release/version.go').read_text())
        if not version or (tag and tag != 'v' + version[1]):
            raise ValueError('release tag must match the version advertised to the node wizard')
        repo = os.environ.get('GITHUB_REPOSITORY', 'Starktomy/EdgePlatform')
        alpine, unified = pinned_scripts('v' + version[1], Path(archives), repo)
    env = dict(os.environ, CGO_ENABLED='0', GOOS='linux')
    arch = subprocess.check_output(['go', 'env', 'GOARCH'], text=True, env=env).strip()
    if arch not in ('amd64', 'arm64'):
        raise ValueError('supported release architectures are amd64 and arm64')
    name = f'edge-api-linux-{arch}'
    dist = ROOT / 'dist'
    dist.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=dist, prefix='.api-') as stage:
        output = Path(stage) / name
        output.mkdir()
        subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-o', output / 'edge-api',
                        './apps/api/cmd/edge-api'], cwd=ROOT, env=env, check=True)
        for site in ('portal', 'console'):
            static = ROOT / 'apps' / site / 'dist'
            if static.is_symlink() or not (static / 'index.html').is_file() or any(p.is_symlink() for p in static.rglob('*')):
                raise ValueError('expected a built frontend with no symlinks')
            for asset in static.rglob('*'):
                if asset.is_dir() or asset == static / 'index.html':
                    continue
                if asset.parent != static / 'assets' or asset.suffix not in {'.js', '.css', '.svg', '.woff2'}:
                    raise ValueError(f'unexpected frontend artifact {asset.name}')
            shutil.copytree(static, output / site)
        shutil.copyfile(ROOT / 'db/schema.sql', output / 'schema.sql')
        for filename in ('README.md', 'edge-node.README.md', 'edge-api.example.json', 'edge-api.single.json', 'migrate.example.json',
                         'edge-api.service', 'edge.openrc', 'openrc-launch.py', 'keys.sh', 'haproxy.cfg', 'install.sh',
                         'install-node.sh', 'install-node-alpine.sh',
                         'upgrade.sh', 'auto-update.sh', 'edge-update@.service', 'edge-update@.timer', 'updates.md', 'rotate-keys.sh', 'setup-systemd.py'):
            shutil.copy(ROOT / 'deploy' / filename, output / filename)
        # Published API archives and images must serve the exact scripts in the
        # release. Source-only builds can still use --archive for offline tests.
        if archives:
            (output / 'install-node.sh').write_bytes(unified)
            (output / 'install-node-alpine.sh').write_bytes(alpine)
        shutil.copyfile(output / 'setup-systemd.py', output / 'setup-openrc.py')
        compose = Path('docker/edge-api')
        (output / compose).mkdir(parents=True)
        for filename in ('compose.yaml', 'README.md'):
            shutil.copyfile(ROOT / 'deploy' / compose / filename, output / compose / filename)
        files = sorted(f for f in output.rglob('*') if f.is_file())
        with (output / 'SHA256SUMS').open('w') as sums:
            for f in files:
                sums.write(f'{sha256(f.read_bytes()).hexdigest()}  {f.relative_to(output)}\n')
        archive = Path(stage) / (name + '.tar.gz')
        with tarfile.open(archive, 'w:gz') as tar:
            tar.add(output, arcname=name, filter=install_mode)
        os.replace(archive, dist / archive.name)
        print(dist / archive.name)


if __name__ == '__main__':
    build()
