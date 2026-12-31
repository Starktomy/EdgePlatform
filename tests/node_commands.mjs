// Run the copyable upgrade command with local fixtures and no network or host installation.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createRequire } from 'node:module'

// Use the console's locked compiler even on distributions without Node's TS loader.
const source = new URL('../apps/console/src/nodeCommands.ts', import.meta.url)
const ts = createRequire(source)('typescript')
const { outputText } = ts.transpileModule(readFileSync(source, 'utf8'), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext }
})
const { installCommand, upgradeCommand } = await import('data:text/javascript,' + encodeURIComponent(outputText))

const version = '1.2.3-rc.1'
const options = {
  docker: false, endpoints: ['api.example.test:7443'], origin: 'https://console.example.test', version,
  router: false, routerId: '', proxy: true, egress: true, cdn: true, listen: '', allowOrigin: '', http3: true,
  token: 'synthetic-enrollment-value'
}
for (const docker of [false, true]) {
  const cmd = installCommand({ ...options, docker })
  assert.ok(cmd.includes('/root/edge-enroll/enrollment.token') && !cmd.includes(options.token))
  assert.equal(spawnSync('/bin/sh', ['-n', '-c', cmd]).status, 0)
  if (docker) {
    assert.match(cmd, /EDGE_MODULES=proxy,cdn/)
    assert.match(cmd, /EDGE_CDN_ARGS=--listen 0\.0\.0\.0:443 --http3/)
    assert.match(cmd, /EDGE_PROXY_ARGS=--public-egress/)
  }
  for (const listen of ['0.0.0.0:443', '[::]:443']) {
    const ok = installCommand({ ...options, docker, listen })
    assert.ok(ok, listen)
  }
  for (const listen of ['0.0.0.0:0', '[::]:0', '127.0.0.1:0', '127.0.0.1:443; true']) {
    assert.equal(installCommand({ ...options, docker, listen }), '')
  }
}
const access = installCommand({ ...options, access: true })
assert.ok(access.includes("'access,proxy,cdn'") && !access.includes('--router-id'))
assert.equal(installCommand({ ...options, router: true, routerId: '192.0.2.1', access: true }), '')
assert.ok(installCommand({ ...options, listen: '192.0.2.1:443,[2001:db8::1]:443' }))
for (const listen of ['0.0.0.0:443,127.0.0.1:443', '127.0.0.1:443,127.0.0.1:443', '127.0.0.1:443,127.0.0.2:8443']) {
  assert.equal(installCommand({ ...options, listen }), '')
}
assert.equal(installCommand({ ...options, router: true, routerId: '$(hostname)' }), '')
assert.equal(installCommand({ ...options, allowOrigin: 'example.test:443 || true' }), '')
assert.equal(installCommand({ ...options, origin: 'http://console.example.test' }), '')
for (const bad of ['', 'latest', '1.2.3; true', '1.2.3\nexit 0']) {
  assert.equal(upgradeCommand(bad), '')
  assert.equal(installCommand({ ...options, docker: true, version: bad }), '')
}

const dir = mkdtempSync(join(tmpdir(), 'edge-commands-'))
try {
  const marker = join(dir, 'installed')
  const digest = createHash('sha256').update('package').digest('hex')
  const archive = `edge-node-${existsSync('/etc/alpine-release') ? 'alpine' : 'linux'}-${process.arch}.tar.gz`
    .replace('-x64.', '-amd64.')
  const command = upgradeCommand(version).replace('/opt/edge-node/current/upgrade.sh', 'mock-upgrade')
  assert.ok(command.includes('mock-upgrade'))
  writeFileSync(join(dir, 'curl'), `#!/bin/sh
set -eu
[ "$#" = 9 ] && [ "$1 $2 $3 $4 $5 $6" = "-q -fsSL --proto =https --proto-redir =https" ] && [ "$8" = -o ] || exit 30
case "$7" in
  https://github.com/Starktomy/EdgePlatform/releases/download/v${version}/SHA256SUMS)
    [ "$SCENARIO" != no_manifest ] || exit 31
    printf '%s\\n' "$MANIFEST" > "$9" ;;
  https://github.com/Starktomy/EdgePlatform/releases/download/v${version}/${archive})
    [ "$SCENARIO" != no_archive ] || exit 32
    printf package > "$9" ;;
  *) exit 33 ;;
esac
`, { mode: 0o700 })
  writeFileSync(join(dir, 'mock-upgrade'), `#!/bin/sh
set -eu
[ "$1" = node ] && [ "$3" = v${version} ] && [ "$(cat "$2")" = package ] || exit 34
printf %s "$EDGE_RELEASE_SHA256" > installed
[ "$SCENARIO" != installer_failed ] || exit 35
`, { mode: 0o700 })
  const good = `${digest}  ${archive}`
  writeFileSync(join(dir, archive), 'package')
  writeFileSync(join(dir, 'SHA256SUMS'), good)
  for (const [scenario, manifest, runs] of [
    ['success', good, true], ['installer_failed', good, true],
    ['no_manifest', good], ['no_archive', good], ['missing_entry', good + '.other'],
    ['duplicate', good + '\n' + good], ['extra_field', good + ' other'], ['invalid_digest', good.slice(1)],
    ['mismatch', good.replace(digest, '0'.repeat(64))]
  ]) {
    rmSync(marker, { force: true })
    const result = spawnSync('/bin/sh', ['-c', command], {
      cwd: dir, env: { PATH: dir + ':/usr/bin:/bin', TMPDIR: dir, MANIFEST: manifest, SCENARIO: scenario },
      encoding: 'utf8', timeout: 5000
    })
    assert.ifError(result.error)
    assert.equal(result.status === 0, scenario === 'success', scenario + ' ' + result.stderr)
    if (scenario === 'installer_failed') assert.equal(result.status, 35)
    assert.equal(existsSync(marker), !!runs, scenario)
    if (runs) assert.equal(readFileSync(marker, 'utf8'), digest)
    assert.ok(!readdirSync(dir, { withFileTypes: true }).some(entry => entry.isDirectory()), scenario)
  }
  console.log('OK  Node commands, strict HTTPS, unique digest, isolated downloads and upgrade exit status')
} finally {
  rmSync(dir, { recursive: true, force: true })
}
