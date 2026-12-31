// Only public metadata is accepted. Enrollment secrets are delivered as files.
export function releaseTag(version: string) {
  return /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(version) ? 'v' + version : ''
}

function quote(value: string) {
  return "'" + value.replaceAll("'", "'\\''") + "'"
}

export function address(value: string, withPort = true, allowUnspecified = false) {
  const match = (withPort ? /^(\[[0-9a-fA-F:]+\]|[0-9.]+):([0-9]{1,5})$/ : /^([0-9.]+)$/).exec(value)
  if (!match || (withPort && (+match[2] < 1 || +match[2] > 65535))) return false
  const ip = match[1]
  if (ip.startsWith('[')) {
    try {
      const host = new URL('https://' + ip).hostname
      return (allowUnspecified || host !== '[::]') && !host.startsWith('[ff') && !host.startsWith('[::ffff:')
    } catch { return false }
  }
  const parts = ip.split('.')
  if (!(parts.length === 4 && parts.every(n => String(Number(n)) === n && Number(n) <= 255))) return false
  if (allowUnspecified && ip === '0.0.0.0') return true
  return Number(parts[0]) < 224 && Number(parts[0]) > 0
}

export function upgradeCommand(version: string) {
  const tag = releaseTag(version)
  if (!tag) return ''
  return [
    '(', 'set -eu', 'umask 077',
    'tmp=$(mktemp -d)',
    `trap 'rm -rf -- "$tmp"' EXIT`,
    `trap 'exit 1' HUP INT TERM`,
    'case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) exit 1 ;; esac',
    'os=linux',
    'if [ -f /etc/alpine-release ]; then os=alpine; fi',
    'archive="edge-node-$os-$arch.tar.gz"',
    `base=https://github.com/Starktomy/EdgePlatform/releases/download/${tag}`,
    'curl -q -fsSL --proto =https --proto-redir =https "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"',
    `digest=$(awk -v file="$archive" '$2 == file {n++; hash=$1; if (NF!=2) exit 1} END {if (n!=1 || length(hash)!=64 || hash !~ /^[a-f0-9]+$/) exit 1; print hash}' "$tmp/SHA256SUMS")`,
    'curl -q -fsSL --proto =https --proto-redir =https "$base/$archive" -o "$tmp/$archive"',
    'actual=$(sha256sum "$tmp/$archive")',
    'if [ "${actual%% *}" != "$digest" ]; then echo "SHA-256 mismatch" >&2; exit 1; fi',
    `EDGE_RELEASE_SHA256="$digest" /opt/edge-node/current/upgrade.sh node "$tmp/$archive" ${tag}`,
    ')'
  ].join('\n')
}

export type InstallOptions = {
  docker: boolean; endpoints: string[]; origin: string; version: string
  access?: boolean; router: boolean; routerId: string; proxy: boolean; egress: boolean
  cdn: boolean; listen: string; allowOrigin: string; http3: boolean
}

export function installCommand(o: InstallOptions) {
  const modules: string[] = []
  if (o.access && !o.docker) {
    if (o.router) return ''
    modules.push('access')
  }
  if (o.router && !o.docker) {
    if (!address(o.routerId, false)) return ''
    modules.push('router')
  }
  if (o.proxy) modules.push('proxy')
  if (o.cdn) {
    if (o.listen) {
      const listeners = o.listen.split(',')
      if (listeners.length > 8 || !listeners.every(value => address(value, true, listeners.length === 1))) return ''
      const ports = listeners.map(value => Number(value.slice(value.lastIndexOf(':') + 1)))
      const hosts = listeners.map(value => new URL('https://' + value).hostname)
      if (new Set(ports).size !== 1 || new Set(hosts).size !== listeners.length) return ''
    }
    if (!o.docker && o.allowOrigin && !address(o.allowOrigin)) return ''
    modules.push('cdn')
  }
  if (!o.origin.startsWith('https://') || !o.endpoints.length) return ''
  const tokenFile = '/root/edge-enroll/enrollment.token'
  if (o.docker) {
    const tag = releaseTag(o.version)
    if (!tag || !modules.length) return ''
    const image = 'ghcr.io/starktomy/edgeplatform/edge-node:' + tag
    const flags = [
      'EDGE_ENDPOINTS=' + o.endpoints.join(','),
      'EDGE_CA_URL=' + o.origin + '/api/v1/public/control-ca.pem',
      'EDGE_MODULES=' + modules.join(',')
    ]
    if (o.cdn) flags.push('EDGE_CDN_ARGS=--listen ' + (o.listen || '0.0.0.0:443') + (o.http3 ? ' --http3' : ''))
    if (o.proxy && o.egress) flags.push('EDGE_PROXY_ARGS=--public-egress')
    const volume = '-v edge_node_state:/var/lib/edge-node'
    return [
      '(', 'set -eu', `test -s ${tokenFile}`,
      `docker run --rm -i ${volume} --entrypoint sh ${image} -ec 'umask 077; cat > /var/lib/edge-node/enrollment.token' < ${tokenFile}`,
      `rm -f -- ${tokenFile}`,
      'docker run -d --name edge-node --restart unless-stopped --network host --read-only \\',
      '  --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true \\',
      ...flags.map(flag => '  -e ' + quote(flag) + ' \\'),
      `  ${volume} ${image}`,
      ')'
    ].join('\n')
  }
  const args: string[] = []
  if (modules.length) args.push('--modules', modules.join(','))
  if (o.router) args.push('--router-id', o.routerId)
  if (o.proxy && o.egress) args.push('--public-egress')
  if (o.cdn && o.listen) args.push('--cdn-listen', o.listen)
  if (o.cdn && o.allowOrigin) args.push('--allow-origin', o.allowOrigin)
  if (o.cdn && o.http3) args.push('--http3')
  return [
    '(', 'set -eu', 'umask 077', `test -s ${tokenFile}`, `chmod 600 ${tokenFile}`,
    'tmp=$(mktemp)', `trap 'rm -f -- "$tmp"' EXIT`,
    `curl -q -fsSL --proto =https --proto-redir =https ${quote(o.origin + '/api/v1/public/node-installer')} -o "$tmp"`,
    ['sh "$tmp"', ...args.map(quote)].join(' '), ')'
  ].join('\n')
}
