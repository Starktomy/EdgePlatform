import { onScopeDispose, ref, shallowRef, watch } from 'vue'
import { message, pages, request, RequestError } from '../../../packages/ui/http'

export const proxyBase = '/api/v1/admin/proxy'
export type ProxyGroup = { id: string; revision: string; name: string; region: string; endpoint_ids: string[] }
export type ProxyService = {
  id: string; revision: string; name: string; protocol: string; min_ready: number; link_transport: string
  security_mode: string; flow_key?: string; client_options: Record<string, unknown>
}
export type ProxyEndpoint = {
  node_id: string; enabled: boolean
  id: string; revision: string; service_id: string; host: string; port: number; transport: string
  machine_id: string; listen_port: number; weight: number; published_revision?: string
}
export type ProxyMachine = {
  id: string; name: string; fault_domain: string; mode: 'forward' | 'subscription'
  online: boolean; pool_id?: string; revision: string; desired_revision: string
  active_revision: string; ready: boolean; rejected: boolean
}

// Match the DNS-only inputs in contracts/netpolicy. IP literals are valid
// endpoint addresses except when the client uses that host as its ECH name.
export function proxyDNSName(value: string) {
  const host = value.toLowerCase()
  const labels = host.split('.')
  return host.length <= 253 && labels.length > 1 && !/^\d+$/.test(labels[labels.length - 1]) &&
    !/\.(localhost|local|internal|home\.arpa|onion|invalid)$/.test(host) &&
    labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
}

export function proxyFeatures(options: Record<string, unknown>) {
  const features: string[] = []
  if (options.ech_public_name) features.push('ECH')
  if (options.reality_max_time_difference) features.push('时钟偏差 ' + options.reality_max_time_difference)
  if (options.kernel_tx || options.kernel_rx) features.push('kTLS ' + (options.kernel_tx ? (options.kernel_rx ? '双向' : '发送') : '接收'))
  if (options.multiplex_enabled) features.push(options.multiplex_padding ? 'smux 填充' : 'smux')
  if (options.brutal_enabled) features.push('TCP Brutal')
  if (options.masquerade_type) features.push('HTTP/3 回落')
  if (options.obfs === 'salamander') features.push('Salamander')
  if (options.zero_rtt_handshake) features.push('0-RTT')
  if (options.multiplexing && options.multiplexing !== 'MULTIPLEXING_DEFAULT') {
    features.push('Mieru ' + String(options.multiplexing).replace('MULTIPLEXING_', ''))
  }
  if (options.traffic_pattern) features.push('流量模式')
  return features.join(' · ')
}

export function releaseState(machine: ProxyMachine) {
  if (machine.rejected) return '节点拒绝'
  if (machine.desired_revision === '0') return '待首次发布'
  if (machine.ready && machine.active_revision === machine.desired_revision) return '已生效'
  return machine.active_revision === machine.desired_revision ? '等待就绪' : '等待回执'
}

// Selectors must include matches beyond the first page. Publish a complete
// result only if the operation still belongs to the current selection.
export function proxyOptions<T>(path: () => string, expired: () => void, interval = 0) {
  const items = shallowRef<T[]>([])
  const error = ref('')
  const loading = ref(false)
  let current: AbortController | undefined

  async function reload(background = false) {
    const url = path()
    if (background && (document.hidden || current)) return
    current?.abort()
    if (!url) { current = undefined; loading.value = false; return }
    const controller = new AbortController()
    current = controller
    loading.value = !background
    try {
      const result = await pages<T>(proxyBase + url, controller.signal)
      if (!controller.signal.aborted) {
        items.value = result
        error.value = ''
      }
    } catch (err) {
      if (controller.signal.aborted) return
      if (err instanceof RequestError && err.status === 401) expired()
      else error.value = message(err)
    } finally {
      if (current === controller) {
        current = undefined
        loading.value = false
      }
    }
  }

  watch(path, () => {
    items.value = []
    error.value = ''
    void reload()
  }, { immediate: true })
  const timer = interval ? window.setInterval(() => void reload(true), interval) : undefined
  onScopeDispose(() => { current?.abort(); window.clearInterval(timer) })
  return { items, loading, error, reload: () => reload() }
}

type Mutation = { method: 'PATCH' | 'POST' | 'DELETE' | 'PUT'; path: string; body?: object; revision?: string }
export function proxyActions(csrf: () => string, expired: () => void) {
  const busy = ref(false)
  const error = ref('')
  const notice = ref('')
  const controller = new AbortController()
  const retries = new Map<string, string>()
  onScopeDispose(() => controller.abort())

  async function mutate<T = { resource_id: string }>(change: Mutation, done: (result: T) => Promise<void>) {
    if (busy.value) return
    const signature = JSON.stringify(change)
    const key = retries.get(signature) ?? crypto.randomUUID()
    retries.set(signature, key)
    busy.value = true
    error.value = notice.value = ''
    try {
      const result = await request<T>(proxyBase + change.path, {
        csrf: csrf(), key, method: change.method, body: change.body, signal: controller.signal,
        ifMatch: change.revision ? '"' + change.revision + '"' : undefined
      })
      retries.delete(signature)
      if (!controller.signal.aborted) await done(result)
    } catch (err) {
      if (err instanceof RequestError && err.status < 500) retries.delete(signature)
      if (controller.signal.aborted) return
      if (err instanceof RequestError && err.status === 401) expired()
      else if (err instanceof RequestError && err.status === 412) error.value = '代理配置已被其他人更改，请取消并刷新后重新确认。'
      else error.value = message(err)
    } finally { busy.value = false }
  }
  return { busy, error, notice, mutate }
}

export type NodeAddress = { host: string; port: number }
export type ProxyNode = NodeAddress & {
  id: string; name: string; revision: string; machine_id: string; service_id: string
  endpoint_id: string; endpoint_revision: string; listen_port: number; transport: string
  tls_certificate_sha256?: string; weight: number; enabled: boolean; ready: boolean; aliases: NodeAddress[]
  migration?: { source_machine_id: string; target_machine_id: string; listen_port: number
    prepared_revision: string; target_ready: boolean; switched: boolean; quota_handoff: boolean }
}

export function nodeAddress(a: NodeAddress) {
  return (a.host.includes(':') ? '[' + a.host + ']' : a.host) + ':' + a.port
}
