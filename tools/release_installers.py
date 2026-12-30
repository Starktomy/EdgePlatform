"""Pin deployment assets to the verified archives staged by the release workflow."""
import hashlib
from pathlib import Path
import re
import sys
import zipfile

DEPLOY = Path(__file__).resolve().parents[1] / 'deploy'
PANEL = DEPLOY / 'docker' / '1panel'
PANEL_FILES = ('.env.example', 'docker-compose.yml', 'docker-compose.socket.yml', 'prepare.py',
               'upgrade.py', 'init-db.sh', 'staff.sh', 'README.md')


def replace_one(text, pattern, replacement):
    result, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f'Expected exactly one occurrence of {pattern}')
    return result


def installer(tag, release, repo):
    text = (DEPLOY / 'install-node-alpine.sh').read_text()
    text = replace_one(text, r'^VERSION = "v[^"]+"$', f'VERSION = "{tag}"')
    text = text.replace('github.com/Starktomy/EdgePlatform/releases/', f'github.com/{repo}/releases/')
    for machine, arch in (('x86_64', 'amd64'), ('aarch64', 'arm64')):
        archive = release / f'edge-node-alpine-{arch}.tar.gz'
        if not archive.stat().st_size:
            raise ValueError(f'Empty node archive: {archive}')
        with archive.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        text = replace_one(text, rf'^    "{machine}": \("{arch}", "[0-9a-f]{{64}}"\),$',
                           f'    "{machine}": ("{arch}", "{digest}"),')
    for key in ('DEFAULT_ENDPOINTS', 'DEFAULT_CA'):
        if text.count(f'{key} = ""') != 1:
            raise ValueError('Only an unconfigured bootstrap template can be published')
    compile(text.split("<<'PYTHON'\n", 1)[1].rsplit('\nPYTHON', 1)[0], 'install-node-alpine.sh', 'exec')
    return text.encode()


def unified_installer(tag, release, repo):
    text = (DEPLOY / 'install-node.sh').read_text()
    text = replace_one(text, r'^VERSION = "v[^"]+"$', f'VERSION = "{tag}"')
    text = text.replace('github.com/Starktomy/EdgePlatform/releases/', f'github.com/{repo}/releases/')
    for kind, prefix in (('alpine', 'edge-node-alpine'), ('linux', 'edge-node-linux')):
        for machine, arch in (('x86_64', 'amd64'), ('aarch64', 'arm64')):
            archive = release / f'{prefix}-{arch}.tar.gz'
            if not archive.stat().st_size:
                raise ValueError(f'Empty node archive: {archive}')
            with archive.open('rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            text = replace_one(text, rf'^    \("{kind}", "{machine}"\): \("{arch}", "[0-9a-f]{{64}}"\),$',
                               f'    ("{kind}", "{machine}"): ("{arch}", "{digest}"),')
    for key in ('DEFAULT_ENDPOINTS', 'DEFAULT_CA'):
        if text.count(f'{key} = ""') != 1:
            raise ValueError('Only an unconfigured bootstrap template can be published')
    compile(text.split("<<'PYTHON'\n", 1)[1].rsplit('\nPYTHON', 1)[0], 'install-node.sh', 'exec')
    return text.encode()


def build(tag, release, repo):
    if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?', tag):
        raise ValueError('Invalid release tag')
    if not re.fullmatch(r'[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+', repo):
        raise ValueError('Invalid release repository')
    script = installer(tag, release, repo)
    unified = unified_installer(tag, release, repo)
    (release / 'install-node-alpine.sh').write_bytes(script)
    (release / 'install-node.sh').write_bytes(unified)
    files = {name: (PANEL / name).read_bytes() for name in PANEL_FILES}
    for name in ('keys.sh', 'edge-api.single.json'):
        files[name] = (DEPLOY / name).read_bytes()
    files['install-node-alpine.sh'] = script
    files['install-node.sh'] = unified
    image = f'ghcr.io/{repo.lower()}/edge-api:{tag}'
    for name in ('.env.example', 'docker-compose.yml', 'docker-compose.socket.yml'):
        content, count = re.subn(r'ghcr.io/starktomy/edgeplatform/edge-api:v[0-9a-zA-Z.-]+',
                                 image, files[name].decode())
        if count != (1 if name == '.env.example' else 2):
            raise ValueError(f'Unexpected image references in {name}')
        files[name] = content.encode()
    files['SHA256SUMS'] = ''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n'
                                   for name, data in sorted(files.items())).encode()
    with zipfile.ZipFile(release / 'edge-api-1panel.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.mkdir('edgeplatform/', mode=0o700)
        for name, data in files.items():
            archive.writestr('edgeplatform/' + name, data)


if __name__ == '__main__':
    build(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
