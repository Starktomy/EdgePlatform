<script setup lang="ts">
import { computed, nextTick, onScopeDispose, proxyRefs, ref, watch } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { installCommand, releaseTag, upgradeCommand } from './nodeCommands'
import { collection, pager } from '../../../packages/ui/pager'
import { message, request, RequestError } from '../../../packages/ui/http'
import MachineDetails from './MachineDetails.vue'
import MachineMaintenance from './MachineMaintenance.vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'

type Machine = {
  revision: string
  id: string
  name: string
  fault_domain: string
  lifecycle: string
  session_epoch: string
  forward_proxy: boolean
  owner_api?: string
  lease_until?: string
  capabilities?: string[]
  inventory?: Inventory
  capacity?: Capacity
  footprint?: { region: string; facility: string; free_mbps: number; budgeted: boolean; clusters: number; proxy_nodes: number; peers: number; tunnels: number; addresses: number }
  modules?: WorkerHealth[]
}
type Inventory = {
  hostname: string
  os: string
  arch: string
  agent_version: string
  logical_cpus: number
  cpu_model: string
  memory_total_bytes: number
  disk_total_bytes: number
  sampled_at: string
  received_at: string
}
type Capacity = {
  sampled_at: string
  cpu_millis: number
  memory_used_bytes: number
  disk_used_bytes: number
  open_fds: number
}
type CacheStats = Record<'memory_bytes' | 'memory_limit' | 'disk_bytes' | 'disk_limit' | 'memory_hits' | 'disk_hits' | 'misses' | 'bypasses' | 'memory_evictions' | 'disk_evictions' | 'coalesced' | 'disk_writes' | 'disk_write_errors' | 'disk_write_micros' | 'disk_pending_bytes', number>
function hitRate(c: CacheStats) {
  const hits = c.memory_hits + c.disk_hits
  return hits + c.misses ? (100 * hits / (hits + c.misses)).toFixed(1) + '%' : '—'
}
type WorkerHealth = {
  cdn_cache?: CacheStats
  module: 'cdn' | 'proxy' | 'routing'
  reachable: boolean
  ready: boolean
  build_id?: string
  features: string[]
  active_revision?: string
  active_content_sha256?: string
  reason_code?: string
  last_probe_unix_ms: number
}
type Token = { id: string; value: string; expires_at: string; endpoints: string[] }
type DiscoveryToken = {
  id: string
  name_prefix: string
  fault_domain: string
  max_uses: number
  used_count: number
  expires_at: string
  revoked_at?: string
  created_at: string
  value?: string
  endpoints?: string[]
}
type Receipt = { resource_id: string; status: string }
type Probe = { id: string; state: string; receipt_id?: string; executed_under_epoch?: string; received_at?: string }
const states: Record<string, string> = {
  created: '待注册', enrolled: '已注册', online: '在线', unknown: '离线', draining: '排空中', revoked: '已撤销',
  queued: '等待连接', running: '等待回执', completed: '探测成功', failed: '探测失败', cancelled: '已取消'
}
const capabilityLabels: Record<string, string> = {
  cdn_https_v1: 'CDN', proxy_forward_v1: '代理', routing_bird_v1: '路由', singbox_v1: '订阅', singbox_v114: 'sing-box 1.14',
  host_network_v1: '主机网络', telemetry_v1: '遥测', link_probe: '探测', security_v1: '主机安全'
}
function capabilityLabel(value: string) { return capabilityLabels[value] ?? value.slice(0, 16) }
function bytes(value?: number) {
  if (value === undefined) return '—'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let amount = value
  let index = 0
  while (amount >= 1024 && index < units.length - 1) {
    amount /= 1024
    index++
  }
  return (amount >= 10 || index === 0 ? amount.toFixed(0) : amount.toFixed(1)) + ' ' + units[index]
}
function percent(used?: number, total?: number) {
  if (used === undefined || total === undefined || total <= 0) return 0
  return Math.max(0, Math.min(100, Math.round(used * 100 / total)))
}
function cpuPercent(m: Machine) {
  if (!m.inventory || !m.capacity || m.inventory.logical_cpus <= 0) return 0
  return Math.min(100, Math.round(m.capacity.cpu_millis * 100 / (m.inventory.logical_cpus * 1000)))
}
function visibleCapabilities(m: Machine) { return m.capabilities ?? [] }
const moduleLabels: Record<string, string> = { cdn: 'CDN', proxy: '代理', routing: '路由' }
const workerStates: Record<string, string> = { ready: '正常', degraded: '未就绪', down: '不可达' }
const workerReasons: Record<string, string> = {
  worker_unavailable: '工作进程不可达', module_mismatch: '工作进程模块不匹配',
  invalid_capability: '能力信息无效', target_unknown: '尚未取得活动目标',
  probe_timeout: '健康探测超时', status_unavailable: '状态接口不可用',
  invalid_status: '状态信息无效', not_serving: '尚无可用配置', not_ready: '尚未就绪'
}
function moduleLabel(value: string) { return moduleLabels[value] ?? value }
function workerState(value: WorkerHealth) { return value.ready ? 'ready' : value.reachable ? 'degraded' : 'down' }
function workerStateLabel(value: WorkerHealth) { return workerStates[workerState(value)] ?? workerState(value) }
function workerReason(value: string) { return workerReasons[value] ?? value }
function lastProbe(ms: number) { return localTime(new Date(ms).toISOString()) }
const props = defineProps<{ csrf: string; tokens: boolean; actor: string; roles: string[] }>()
const detail = ref<Machine>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/machines'
const search = ref('')
const term = ref('')
const lifecycle = ref('')
const capability = ref('')
const list = collection<Machine>(() => {
  if (props.tokens) return ''
  const params = new URLSearchParams()
  if (term.value) params.set('search', term.value)
  if (lifecycle.value) params.set('lifecycle', lifecycle.value)
  if (capability.value) params.set('capability', capability.value)
  return base + (params.size ? '?' + params : '')
}, () => emit('expired'))
const maintenance = ref<InstanceType<typeof MachineMaintenance>>()
const selected = ref<string[]>([])
const selectable = computed(() => list.items.filter(node => ['online', 'unknown', 'draining'].includes(node.lifecycle)))
const selection = computed(() => selectable.value.filter(node => selected.value.includes(node.id)))
watch(selectable, () => { selected.value = selection.value.map(node => node.id) })
function resetFilter() {
  search.value = term.value = lifecycle.value = capability.value = ''
}
type Summary = { total: number; online: number; offline: number; draining: number; pending: number; revoked: number; forward_assigned: boolean }
const summary = ref<Summary>()
const summaryError = ref('')
let summaryRequest: AbortController | undefined
async function refreshSummary() {
  if (props.tokens || signal.aborted) return
  summaryRequest?.abort()
  const controller = new AbortController()
  summaryRequest = controller
  try {
    const data = await request<Summary>(base + '/summary', { signal: controller.signal })
    if (!controller.signal.aborted) {
      summary.value = data
      summaryError.value = ''
    }
  } catch (err) {
    if (controller.signal.aborted) return
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else summaryError.value = '节点统计读取失败，' + message(err)
  }
}
function changed(detail: string) {
  selected.value = []
  notice.value = detail
  error.value = ''
  void list.reload()
  void refreshSummary()
}
const controller = new AbortController()
const { signal } = controller
const name = ref('')
const domain = ref('')
const forwardProxy = ref(false)
const httpPort = ref('')
const socksPort = ref('')
const assigned = computed(() => summary.value?.forward_assigned || list.items.some(m => m.forward_proxy && m.lifecycle !== 'revoked'))
const busy = ref(false)
const error = ref('')
const notice = ref('')
type Enrollment = { id: string; bulk: boolean; label: string; expiresAt: string; endpoints: string[] }
const activeOnboarding = ref<Enrollment>()
const onboardingPanel = ref<HTMLElement>()
const historyPanel = ref<HTMLElement>()
const probePanel = ref<HTMLElement>()
// Keep plaintext outside template state and clear it on download or navigation.
let tokenSecret = ''
const downloadable = ref(false)
const controlVersion = ref('')
const activeOnly = ref(true)
const discovery = proxyRefs(pager<DiscoveryToken>(async (cursor, signal) => {
  const params = new URLSearchParams({ active: String(activeOnly.value) })
  if (cursor) params.set('cursor', cursor)
  const result = await request<{ items: DiscoveryToken[]; next_cursor?: string; control_version: string }>(
    base + '/discovery-tokens?' + params, { signal })
  if (!signal.aborted) controlVersion.value = releaseTag(result.control_version) ? result.control_version : ''
  return result
}, () => emit('expired')))
watch(activeOnly, () => { discovery.resetPage(); void discovery.refresh() }, { immediate: true })
const discPrefix = ref('edge')
const discDomain = ref('local-a')
const discMaxUses = ref(10)
const discHours = ref(6)
const wizMode = ref<'linux' | 'docker'>('linux')
const wizCdn = ref(true)
const wizProxy = ref(false)
const wizAccess = ref(false)
const wizRouter = ref(false)
const wizRouterId = ref('')
const wizPublicEgress = ref(false)
const wizHttp3 = ref(false)
const wizCdnListen = ref('')
const wizAllowOrigin = ref('')
const upgradeTarget = ref<Machine>()
const upgradeDialog = ref<HTMLDialogElement>()
const probe = ref<Probe>()
const target = ref('')
const removal = ref<Machine>()
const dialog = ref<HTMLDialogElement>()
const reason = ref('')
let timer: number | undefined
let tokenExpiry: number | undefined
let generation = 0
void refreshSummary()
const summaryInterval = window.setInterval(() => {
  if (!document.hidden && !busy.value) void refreshSummary()
}, 20000)
const refreshInterval = window.setInterval(() => {
  if (!props.tokens && !detail.value && !document.hidden && !busy.value && !dialog.value?.open) void list.poll()
}, 4000)
onScopeDispose(() => {
  controller.abort()
  clearInterval(refreshInterval)
  clearInterval(summaryInterval)
  summaryRequest?.abort()
  clearTimeout(timer)
  forgetEnrollment()
  document.removeEventListener('visibilitychange', onVisibility)
  window.removeEventListener('pagehide', forgetEnrollment)
})
let issuance = 0
function forgetEnrollment() {
  ++issuance
  clearTimeout(tokenExpiry)
  activeOnboarding.value = undefined
  downloadable.value = false
  tokenSecret = ''
}
function onVisibility() {
  if (document.hidden) forgetEnrollment()
}
document.addEventListener('visibilitychange', onVisibility)
window.addEventListener('pagehide', forgetEnrollment)
function rememberEnrollment(seq: number, metadata: Enrollment, value: string) {
  if (seq !== issuance || signal.aborted || document.hidden) {
    notice.value = '令牌已签发，页面切换后无法再次下载。请撤销或重新签发。'
    return
  }
  tokenSecret = value
  activeOnboarding.value = metadata
  downloadable.value = true
  void nextTick(() => onboardingPanel.value?.focus())
  tokenExpiry = window.setTimeout(forgetEnrollment, Math.min(600000, Math.max(0, Date.parse(metadata.expiresAt) - Date.now())))
}

function failure(err: unknown) {
  if (signal.aborted) return
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}
async function write<T>(path: string, body: unknown) {
  return request<T>(base + path, { method: 'POST', csrf: props.csrf, signal, body })
}

async function submit(action: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  try { await action() } catch (err) { failure(err) }
  finally { busy.value = false; void refreshSummary() }
}
async function create() {
  if (forwardProxy.value && assigned.value) {
    error.value = '已有正向代理节点，请取消勾选或先撤销原节点。'
    return
  }
  const ports = forwardProxy.value && (httpPort.value || socksPort.value)
  if (ports && (!httpPort.value || !socksPort.value || Number(httpPort.value) === Number(socksPort.value))) {
    error.value = '请同时填写两个不同的端口，或都留空。'
    return
  }
  await write<Receipt>('', {
    name: name.value, fault_domain: domain.value, forward_proxy: forwardProxy.value,
    http_port: ports ? Number(httpPort.value) : undefined, socks5_port: ports ? Number(socksPort.value) : undefined
  })
  forwardProxy.value = false
  httpPort.value = socksPort.value = ''
  notice.value = '已创建 ' + name.value + '，请签发注册令牌。'
  name.value = domain.value = ''
  resetFilter()
  await list.refresh()
}
async function issue(m: Machine) {
  forgetEnrollment()
  const seq = issuance
  const issued = await write<Token>('/' + m.id + '/enrollments', {
    expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString()
  })
  rememberEnrollment(seq, { id: issued.id, bulk: false, label: '单机令牌 ' + m.name,
    expiresAt: issued.expires_at, endpoints: issued.endpoints }, issued.value)
}
async function createDiscovery() {
  forgetEnrollment()
  const seq = issuance
  const issued = await write<DiscoveryToken>('/discovery-tokens', {
    name_prefix: discPrefix.value,
    fault_domain: discDomain.value,
    max_uses: Number(discMaxUses.value),
    expires_at: new Date(Date.now() + Number(discHours.value) * 3600 * 1000).toISOString()
  })
  notice.value = '已签发受限批量令牌，请单独下载并安全保存。'
  rememberEnrollment(seq, { id: issued.id, bulk: true, label: '批量令牌 ' + issued.name_prefix,
    expiresAt: issued.expires_at, endpoints: issued.endpoints ?? [] }, issued.value!)
  await discovery.refresh()
}
async function revokeDiscovery(d: DiscoveryToken) {
  await write<Receipt>('/discovery-tokens/' + d.id + '/revocations', {})
  if (activeOnboarding.value?.id === d.id) forgetEnrollment()
  notice.value = '批量令牌 ' + d.name_prefix + ' 已撤销。'
  await discovery.refresh()
}
function discoveryStatus(d: DiscoveryToken) {
  if (d.revoked_at) return '已撤销'
  if (new Date(d.expires_at).getTime() <= Date.now()) return '已过期'
  if (d.used_count >= d.max_uses) return '已用尽'
  return '有效'
}
const onboardingCommand = computed(() => installCommand({
  docker: wizMode.value === 'docker', origin: window.location.origin,
  endpoints: activeOnboarding.value?.endpoints ?? [], version: controlVersion.value,
  access: wizAccess.value, router: wizRouter.value, routerId: wizRouterId.value, proxy: wizProxy.value, egress: wizPublicEgress.value,
  cdn: wizCdn.value, listen: wizCdnListen.value, allowOrigin: wizAllowOrigin.value, http3: wizHttp3.value
}))
function parseSemver(raw: string) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(raw.trim())
  if (!m) return undefined
  return {
    core: [Number(m[1]), Number(m[2]), Number(m[3])] as const,
    pre: m[4] ? m[4].split('.') : []
  }
}

function compareSemver(aRaw: string, bRaw: string) {
  const a = parseSemver(aRaw)
  const b = parseSemver(bRaw)
  if (!a || !b) return aRaw.localeCompare(bRaw, 'en', { numeric: true })
  for (let i = 0; i < 3; i++) {
    if (a.core[i] !== b.core[i]) return a.core[i] - b.core[i]
  }
  if (!a.pre.length && !b.pre.length) return 0
  if (!a.pre.length) return 1
  if (!b.pre.length) return -1
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i]
    const y = b.pre[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    if (x === y) continue
    const xNum = /^\d+$/.test(x)
    const yNum = /^\d+$/.test(y)
    if (xNum && yNum) return Number(x) - Number(y)
    if (xNum) return -1
    if (yNum) return 1
    return x < y ? -1 : 1
  }
  return 0
}

function isOutdated(m: Machine) {
  const version = m.inventory?.agent_version.replace(/^edge-node\//, '')
  if (!version || !releaseTag(version) || !controlVersion.value) return false
  return compareSemver(version, controlVersion.value) < 0
}
async function copyText(text: string, msg: string) {
  try {
    await navigator.clipboard.writeText(text)
    notice.value = msg
  } catch {
    error.value = '浏览器未授权剪贴板，请手动复制。'
  }
}
function download() {
  const issued = activeOnboarding.value
  if (!issued || !tokenSecret) return
  const url = URL.createObjectURL(new Blob([tokenSecret], { type: 'application/octet-stream' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = (issued.bulk ? 'discovery-' : 'enroll-') + issued.id + '.token'
  tokenSecret = ''
  downloadable.value = false
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
async function startProbe(m: Machine) {
  const current = ++generation
  clearTimeout(timer)
  target.value = m.name
  probe.value = undefined
  const path = '/' + m.id + '/probes'
  const result = await write<Receipt>(path, {})
  const url = base + path + '/' + result.resource_id
  const poll = async () => {
    try {
      const report = await request<Probe>(url, { signal })
      if (current !== generation || signal.aborted) return
      const firstReport = !probe.value
      probe.value = report
      if (firstReport) void nextTick(() => probePanel.value?.focus())
      if (['queued', 'running'].includes(report.state)) timer = window.setTimeout(poll, 1500)
      else await list.reload()
    } catch (err) { failure(err) }
  }
  await poll()
}
async function revoke() {
  const m = removal.value
  if (!m) return
  await write<Receipt>('/' + m.id + '/revocations', { reason: reason.value })
  if (activeOnboarding.value?.id === m.id) forgetEnrollment()
  notice.value = m.name + ' 的证书和注册令牌已撤销。'
  await list.reload()
}
const historyTarget = ref<Machine>()
const historyItems = ref<Capacity[]>([])
const historyLoading = ref(false)
let historyRequest: AbortController | undefined
onScopeDispose(() => historyRequest?.abort())
function hideHistory() {
  historyRequest?.abort()
  historyTarget.value = undefined
}
async function loadHistory(m: Machine) {
  historyRequest?.abort()
  historyRequest = new AbortController()
  const { signal } = historyRequest
  historyItems.value = []
  historyTarget.value = m
  void nextTick(() => historyPanel.value?.focus())
  historyLoading.value = true
  try {
    const res = await request<{ items: Capacity[] }>(base + '/' + m.id + '/history?limit=60', { signal })
    if (!signal.aborted) historyItems.value = res.items ?? []
  } catch (err) {
    if (!signal.aborted) failure(err)
  } finally {
    if (!signal.aborted) historyLoading.value = false
  }
}
function sparkline(vals: number[]) {
  if (!vals.length) return ''
  const w = 240, h = 44
  return vals.map((v, i) => {
    const x = vals.length === 1 ? w / 2 : (i * w) / (vals.length - 1)
    const y = h - Math.max(0, Math.min(100, v)) * (h - 6) / 100 - 3
    return `${x.toFixed(1)},${y.toFixed(1)}`
  }).join(' ')
}
async function undrainMachine(m: Machine) {
  const result = await write<Receipt>('/' + m.id + '/undrain', {})
  notice.value = m.name + (result.status === 'online' ? ' 已恢复上线调度。' : ' 已退出排空，等待节点重新连接。')
  await list.reload()
}
function confirmRevoke() {
  dialog.value?.close()
  void submit(revoke)
}
</script>

<template>
  <MachineDetails v-if="detail" :key="detail.id" :node="detail" :csrf :actor :roles
    @expired="emit('expired')" @back="detail = undefined; list.reload(); refreshSummary()" @changed="list.reload()"/>
  <template v-else>
  <template v-if="tokens">
    <h1>批量接入</h1>
    <p class="muted">签发受限令牌，为同一故障域中的多台机器自动分配名称并接入控制台。</p>
  </template>
  <template v-else>
  <h1>边缘节点</h1>
  <p class="muted">通过双向 gRPC 检查控制连接。链路探测不会更改节点配置。</p>
  <div v-if="summary" class="ops-metrics" aria-label="全平台节点统计">
    <div><span>全部节点</span><b>{{ summary.total }}</b></div>
    <div><span>在线节点</span><b class="good">{{ summary.online }}</b></div>
    <div><span>离线节点</span><b :class="{warn: summary.offline}">{{ summary.offline }}</b></div>
    <div><span>待接入或连接</span><b>{{ summary.pending }}</b></div>
    <div><span>排空节点</span><b>{{ summary.draining }}</b></div>
    <div><span>已撤销节点</span><b>{{ summary.revoked }}</b></div>
  </div>
  <p v-if="summaryError" class="error" role="alert">{{ summaryError }}</p>
  <form class="panel create" @submit.prevent="submit(create)">
    <label>节点名称<input v-model.trim="name" name="machine" required maxlength="96" placeholder="edge-01" :disabled="busy"/></label>
    <label>故障域<input v-model.trim="domain" name="domain" required maxlength="96" placeholder="local-a" :disabled="busy"/></label>
    <label class="proxy-toggle">
      <span class="row">
        <input type="checkbox" name="forward_proxy" v-model="forwardProxy" :disabled="busy || (assigned && !forwardProxy)"/>
        启用正向代理
      </span>
      <small class="muted">{{ assigned ? '已有代理节点，撤销后可重新分配。' : '仅一台节点可提供本机 HTTP / SOCKS5 入口。' }}</small>
    </label>
    <button :disabled="busy">创建节点</button>
    <div class="row between ports" v-if="forwardProxy">
      <label>HTTP 端口<input type="number" min="1024" max="65535" v-model="httpPort" :disabled="busy" placeholder="18080"/></label>
      <label>SOCKS5 端口<input type="number" min="1024" max="65535" v-model="socksPort" :disabled="busy" placeholder="18081"/></label>
      <small class="muted">留空沿用已有配置。首次分配默认使用 18080 和 18081，仅监听本机。</small>
    </div>
  </form>
  </template>
  <p v-if="notice" role="status" class="notice">{{ notice }}</p>
  <p v-if="error" role="alert" class="error">{{ error }}</p>
  <RecordsPanel v-if="!tokens" :list title="节点列表" name="节点">
    <template #notice>
      <form class="ops-filter" @submit.prevent="term = search">
        <label>查找节点<input v-model.trim="search" type="search" placeholder="名称、主机名、故障域或编号" maxlength="128" @search="term = search"/></label>
        <label>节点状态<select v-model="lifecycle">
          <option value="">全部状态</option>
          <option v-for="value in ['created','enrolled','online','unknown','draining','revoked']" :key="value" :value="value">{{ states[value] }}节点</option>
        </select></label>
        <label>节点能力<select v-model="capability">
          <option value="">全部能力</option>
          <option v-for="(label, value) in capabilityLabels" :key="value" :value="value">{{ label }}能力</option>
        </select></label>
        <button>查询</button><button type="button" class="quiet" @click="resetFilter">重置</button>
      </form>
      <div class="row batch-tools">
        <label class="inline-check"><input type="checkbox" :disabled="!selectable.length || list.loading"
          :checked="!!selection.length && selectable.length === selection.length" :indeterminate="!!selection.length && selection.length !== selectable.length"
          @change="selected = selection.length === selectable.length ? [] : selectable.map(node => node.id)"/>本页可调度节点 · 已选 {{ selection.length }}</label>
        <MachineMaintenance ref="maintenance" :base :signal :csrf :selection @expired="emit('expired')" @changed="changed"/>
      </div>
    </template>
    <table class="node-list">
      <thead><tr><th>节点与故障域</th><th>连接状态</th><th>系统与资源</th><th>操作</th></tr></thead>
      <tbody>
        <tr v-for="m in list.items" :key="m.id">
          <td data-label="节点"><div class="identity">
            <div class="row"><input v-if="['online', 'unknown', 'draining'].includes(m.lifecycle)" type="checkbox" v-model="selected" :value="m.id" :aria-label="'选择节点 ' + m.name"/><b>{{ m.name }}</b><span v-if="m.forward_proxy" class="tag proxy-role">正向代理</span></div>
            <span>故障域 · {{ m.fault_domain }}</span>
            <template v-if="m.footprint">
              <span v-if="m.footprint.region || m.footprint.facility">{{ [m.footprint.region, m.footprint.facility].filter(Boolean).join(' · ') }}</span>
              <small>集群 {{ m.footprint.clusters }} · 代理节点 {{ m.footprint.proxy_nodes }} · 业务 IP {{ m.footprint.addresses }}</small>
              <small v-if="m.footprint.peers || m.footprint.tunnels">BGP 邻居 {{ m.footprint.peers }} · WG 隧道 {{ m.footprint.tunnels }}</small>
              <small v-if="m.footprint.budgeted">剩余带宽预算 {{ m.footprint.free_mbps }} Mbps</small>
            </template>
            <code class="muted">{{ m.id }}</code>
            <div v-if="visibleCapabilities(m).length" class="capability-list">
              <span v-for="capability in visibleCapabilities(m)" :key="capability" class="tag capability" :title="capability">
                {{ capabilityLabel(capability) }}
              </span>
            </div>
          </div></td>
          <td data-label="连接状态">
            <div class="connection">
              <div><span class="tag" :class="m.lifecycle">{{ states[m.lifecycle] ?? m.lifecycle }}</span></div>
              <template v-if="m.owner_api">
                <span>第 {{ m.session_epoch }} 代会话</span>
                <code :title="m.owner_api">实例 {{ m.owner_api.slice(0, 10) }}</code>
                <small class="muted">租约至 {{ localTime(m.lease_until ?? null) }}</small>
              </template>
            </div>
          </td>
          <td data-label="系统与资源" class="resources">
            <div v-if="m.inventory" class="telemetry">
              <div class="resource-head"><b>{{ m.inventory.hostname }}</b>
                <span>{{ m.inventory.os }}/{{ m.inventory.arch }} · {{ m.inventory.agent_version }}
                  <span v-if="isOutdated(m)" class="tag outdated">可升级 v{{ controlVersion }}</span>
                </span></div>
              <div class="resource-line"><span>CPU</span><b>{{ m.inventory.logical_cpus }} 核</b></div>
              <div class="cpu-model muted" :title="m.inventory.cpu_model">{{ m.inventory.cpu_model }}</div>
              <template v-if="m.capacity">
                <div class="resource-line"><span>CPU 使用率</span><b>{{ cpuPercent(m) }}%</b></div>
                <div class="meter" role="progressbar" aria-label="CPU 使用率" aria-valuemin="0" aria-valuemax="100" :aria-valuenow="cpuPercent(m)">
                  <i :style="{ width: cpuPercent(m) + '%' }"></i>
                </div>
                <div class="resource-line"><span>内存</span><b>{{ bytes(m.capacity.memory_used_bytes) }} / {{ bytes(m.inventory.memory_total_bytes) }}</b></div>
                <div class="meter" role="progressbar" aria-label="内存使用率" aria-valuemin="0" aria-valuemax="100"
                  :aria-valuenow="percent(m.capacity.memory_used_bytes, m.inventory.memory_total_bytes)">
                  <i :style="{ width: percent(m.capacity.memory_used_bytes, m.inventory.memory_total_bytes) + '%' }"></i>
                </div>
                <div class="resource-line"><span>磁盘</span><b>{{ bytes(m.capacity.disk_used_bytes) }} / {{ bytes(m.inventory.disk_total_bytes) }}</b></div>
                <div class="meter" role="progressbar" aria-label="磁盘使用率" aria-valuemin="0" aria-valuemax="100"
                  :aria-valuenow="percent(m.capacity.disk_used_bytes, m.inventory.disk_total_bytes)">
                  <i :style="{ width: percent(m.capacity.disk_used_bytes, m.inventory.disk_total_bytes) + '%' }"></i>
                </div>
                <div class="resource-foot">开放文件 {{ m.capacity.open_fds }} · 更新 {{ localTime(m.capacity.sampled_at) }}</div>
              </template>
              <p v-else class="muted">等待资源采样</p>
              <div v-if="!m.capacity" class="resource-foot">上报于 {{ localTime(m.inventory.sampled_at) }}</div>
            </div>
            <span v-else class="muted">等待节点上报</span>
            <div v-if="m.modules?.length" class="worker-health" aria-label="工作进程状态">
              <details v-for="worker in m.modules" :key="worker.module" class="worker-row">
                <summary>
                  <b>{{ moduleLabel(worker.module) }}</b>
                  <span class="tag" :class="workerState(worker)">{{ workerStateLabel(worker) }}</span>
                </summary>
                <div class="worker-meta">{{ worker.build_id || '版本未知' }}<template v-if="worker.active_revision"> · 生效 v{{ worker.active_revision }}</template></div>
                <div v-if="worker.features?.length" class="muted">{{ worker.features.join(" · ") }}</div>
                <div v-if="worker.reason_code" class="worker-reason">{{ workerReason(worker.reason_code) }}</div>
                <div v-if="worker.cdn_cache" class="cache-metrics">
                  <strong>{{ m.lifecycle === 'online' && Date.now() - worker.last_probe_unix_ms < 60000 ? '缓存' : '上次缓存采样' }} · 命中率 {{ hitRate(worker.cdn_cache) }}</strong>
                  <div>内存 {{ bytes(worker.cdn_cache.memory_bytes) }} / {{ bytes(worker.cdn_cache.memory_limit) }} · 命中 {{ worker.cdn_cache.memory_hits }} · 淘汰 {{ worker.cdn_cache.memory_evictions }}</div>
                  <div>磁盘 {{ bytes(worker.cdn_cache.disk_bytes) }} / {{ bytes(worker.cdn_cache.disk_limit) }} · 命中 {{ worker.cdn_cache.disk_hits }} · 淘汰 {{ worker.cdn_cache.disk_evictions }}</div>
                  <div>未命中 {{ worker.cdn_cache.misses }} · 旁路 {{ worker.cdn_cache.bypasses }} · 合并 {{ worker.cdn_cache.coalesced }}</div>
                  <div>预留 {{ bytes(worker.cdn_cache.disk_pending_bytes) }} · 写入 {{ worker.cdn_cache.disk_writes }} · 失败 {{ worker.cdn_cache.disk_write_errors }} · 平均耗时 {{ worker.cdn_cache.disk_writes ? (worker.cdn_cache.disk_write_micros / worker.cdn_cache.disk_writes / 1000).toFixed(2) + ' ms' : '—' }}</div>
                  <small>进程启动以来，命中率排除旁路与预热</small>
                </div>
                <div class="worker-time">探测于 {{ lastProbe(worker.last_probe_unix_ms) }}</div>
              </details>
            </div>
          </td>
          <td data-label="操作">
            <div v-if="m.lifecycle !== 'revoked'" class="row actions">
              <button type="button" class="quiet" :disabled="busy" @click="forgetEnrollment(); detail = m">机器详情</button>
              <button type="button" class="quiet" :disabled="busy" @click="maintenance?.show('edit', m)">编辑节点</button>
              <button type="button" class="quiet" :disabled="busy" @click="maintenance?.show('deployments', m)">部署状态</button>
              <button v-if="m.lifecycle === 'created'" :disabled="busy" @click="submit(() => issue(m))">签发令牌</button>
              <button v-else-if="m.lifecycle !== 'draining'" :disabled="busy" @click="submit(() => startProbe(m))">链路探测</button>
              <button v-if="m.lifecycle !== 'created'" type="button" class="quiet" :disabled="busy" @click="loadHistory(m)">负载趋势</button>
              <button v-if="m.lifecycle === 'online' || m.lifecycle === 'unknown'" type="button" class="quiet" :disabled="busy" @click="maintenance?.show('drain', m)">排空</button>
              <button v-else-if="m.lifecycle === 'draining'" type="button" class="quiet" :disabled="busy" @click="submit(() => undrainMachine(m))">恢复调度</button>
              <button v-if="m.lifecycle !== 'created'" type="button" class="quiet" :disabled="busy" @click="upgradeTarget = m; upgradeDialog?.showModal()">升级命令</button>
              <button class="quiet danger" :disabled="busy" @click="removal = m; reason = ''; dialog?.showModal()">撤销</button>
            </div>
            <span v-else>—</span>
          </td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
  <section class="panel records" v-if="probe" ref="probePanel" tabindex="-1" aria-label="探测结果">
    <div class="row between">
      <h2>链路探测 · {{ target }}</h2>
      <span class="tag" role="status">{{ states[probe.state] ?? probe.state }}</span>
    </div>
    <p>任务编号 <code>{{ probe.id }}</code></p>
    <p v-if="probe.receipt_id">回执编号 <code>{{ probe.receipt_id }}</code></p>
    <p v-if="probe.received_at" class="muted">第 {{ probe.executed_under_epoch }} 代会话 · 收到于 {{ localTime(probe.received_at) }}</p>
  </section>
  <section class="panel records" v-if="historyTarget" ref="historyPanel" tabindex="-1" aria-label="节点负载历史">
    <div class="row between">
      <h2>负载历史 · {{ historyTarget.name }}</h2>
      <div class="row">
        <button type="button" class="quiet" :disabled="historyLoading" @click="loadHistory(historyTarget)">刷新</button>
        <button type="button" class="quiet" @click="hideHistory">收起</button>
      </div>
    </div>
    <p v-if="historyLoading" class="muted">正在加载最近采样…</p>
    <p v-else-if="!historyItems.length" class="muted">暂无历史采样记录。</p>
    <div v-else class="row" style="gap: 18px; flex-wrap: wrap">
      <div>
        <div class="muted">CPU 使用率（最近 {{ historyItems.length }} 次采样）</div>
        <svg width="240" height="44" viewBox="0 0 240 44" aria-label="CPU 历史曲线">
          <polyline fill="none" stroke="currentColor" stroke-width="2"
            :points="sparkline(historyItems.map(c => historyTarget?.inventory?.logical_cpus ? Math.round(c.cpu_millis * 100 / (historyTarget.inventory.logical_cpus * 1000)) : 0))" />
        </svg>
      </div>
      <div>
        <div class="muted">内存使用率</div>
        <svg width="240" height="44" viewBox="0 0 240 44" aria-label="内存历史曲线">
          <polyline fill="none" stroke="currentColor" stroke-width="2"
            :points="sparkline(historyItems.map(c => percent(c.memory_used_bytes, historyTarget?.inventory?.memory_total_bytes)))" />
        </svg>
      </div>
      <div>
        <div class="muted">磁盘使用率</div>
        <svg width="240" height="44" viewBox="0 0 240 44" aria-label="磁盘历史曲线">
          <polyline fill="none" stroke="currentColor" stroke-width="2"
            :points="sparkline(historyItems.map(c => percent(c.disk_used_bytes, historyTarget?.inventory?.disk_total_bytes)))" />
        </svg>
      </div>
    </div>
  </section>
  <section class="panel records wizard" v-if="activeOnboarding" ref="onboardingPanel" tabindex="-1" data-sensitive>
    <div class="row between">
      <h2>一键接入向导 · {{ activeOnboarding.label }}</h2>
      <div class="row">
        <button type="button" :disabled="!onboardingCommand" @click="copyText(onboardingCommand, '已复制节点接入命令。')">复制接入命令</button>
        <button v-if="downloadable" type="button" class="quiet" @click="download">{{ activeOnboarding.bulk ? '下载批量令牌' : '下载一次性令牌' }}</button>
        <button type="button" class="quiet" @click="forgetEnrollment">关闭向导</button>
      </div>
    </div>
    <p>控制地址 <code>{{ activeOnboarding.endpoints.join(',') }}</code> · 有效至 {{ localTime(activeOnboarding.expiresAt) }}</p>
    <div class="wizard-controls">
      <div class="row">
        <button type="button" :class="wizMode === 'linux' ? '' : 'quiet'" @click="wizMode = 'linux'">Linux 一键脚本 (Debian/Ubuntu/Alpine)</button>
        <button type="button" :class="wizMode === 'docker' ? '' : 'quiet'" @click="wizMode = 'docker'">Docker 容器 (纯 CDN/代理)</button>
      </div>
      <div class="row wizard-modules">
        <label class="inline-check"><input type="checkbox" v-model="wizCdn"/> CDN 节点</label>
        <label class="inline-check"><input type="checkbox" v-model="wizProxy"/> 代理节点</label>
        <label v-if="wizMode === 'linux'" class="inline-check"><input type="checkbox" v-model="wizRouter" :disabled="wizAccess"/> 路由节点 (BGP/WG)</label>
        <label v-if="wizMode === 'linux'" class="inline-check"><input type="checkbox" v-model="wizAccess" :disabled="wizRouter"/> 业务网络接入 (IP 与 WireGuard，无 BGP)</label>
      </div>
      <div class="row wizard-options">
        <label v-if="wizMode === 'linux' && wizRouter">Router ID<input v-model.trim="wizRouterId" placeholder="192.0.2.10"/></label>
        <label v-if="wizProxy" class="inline-check"><input type="checkbox" v-model="wizPublicEgress"/> 允许公网出口 (--public-egress)</label>
        <label v-if="wizCdn" class="inline-check"><input type="checkbox" v-model="wizHttp3"/> 启用 HTTP/3</label>
        <label v-if="wizCdn">CDN 监听 (可选)<input v-model.trim="wizCdnListen" placeholder="192.0.2.1:443,[2001:db8::1]:443"/></label>
        <label v-if="wizMode === 'linux' && wizCdn">源站白名单 (可选)<input v-model.trim="wizAllowOrigin" placeholder="留空表示放行控制台下发的公网源站"/></label>
      </div>
    </div>
    <p>将下载的令牌单独传至节点 <code>/root/edge-enroll/enrollment.token</code>，目录权限设为 0700，文件设为 0600。页面隐藏、离开页面或十分钟后清除下载入口。</p>
    <pre v-if="onboardingCommand" class="cmd-box"><code>{{ onboardingCommand }}</code></pre>
    <p v-else role="alert">请检查节点地址、端口、模块选择与控制版本。Docker 需要至少一个模块，路由需要有效的 Router ID。</p>
    <p class="muted">命令不包含令牌。请在接入完成后删除各处副本，并撤销未用完的批量令牌。</p>
  </section>
  <section v-if="tokens" class="panel records">
    <div class="row between">
      <h2>受限批量接入令牌 (Discovery Token)</h2>
      <span class="muted">仅限指定前缀、故障域、次数上限与有效期</span>
    </div>
    <form class="create bulk" @submit.prevent="submit(createDiscovery)">
      <label>名称前缀<input v-model.trim="discPrefix" required maxlength="48" pattern="[a-z0-9][a-z0-9-]{0,47}" placeholder="edge-hk" :disabled="busy"/></label>
      <label>故障域<input v-model.trim="discDomain" required maxlength="96" placeholder="hk-a" :disabled="busy"/></label>
      <label>最大台数<input type="number" min="1" max="100" v-model="discMaxUses" required :disabled="busy"/></label>
      <label>有效小时<input type="number" min="1" max="24" v-model="discHours" required :disabled="busy"/></label>
      <button :disabled="busy">签发批量令牌</button>
    </form>
    <div class="row between summary">
      <label class="inline-check"><input type="checkbox" v-model="activeOnly"/> 只看有效令牌</label>
      <button type="button" class="quiet" :disabled="discovery.loading" @click="discovery.refresh">刷新令牌</button>
    </div>
    <p v-if="discovery.error" class="error" role="alert">{{ discovery.error }}</p>
    <p v-else-if="!discovery.items.length" class="muted">{{ discovery.loading ? '正在读取令牌…' : '暂无符合条件的令牌。' }}</p>
    <table v-else>
      <thead><tr><th>前缀</th><th>故障域</th><th>已用 / 上限</th><th>过期时间</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
        <tr v-for="d in discovery.items" :key="d.id">
          <td data-label="前缀"><code>{{ d.name_prefix }}</code></td>
          <td data-label="故障域">{{ d.fault_domain }}</td>
          <td data-label="已用 / 上限">{{ d.used_count }} / {{ d.max_uses }}</td>
          <td data-label="过期时间">{{ localTime(d.expires_at) }}</td>
          <td data-label="状态"><span class="tag">{{ discoveryStatus(d) }}</span></td>
          <td data-label="操作">
            <button v-if="discoveryStatus(d) === '有效'" type="button" class="quiet danger" :disabled="busy" @click="submit(() => revokeDiscovery(d))">撤销</button>
            <span v-else>—</span>
          </td>
        </tr>
      </tbody>
    </table>
    <div v-if="discovery.hasPrevious || discovery.hasNext" class="row pager">
      <button type="button" class="quiet" :disabled="discovery.loading || !discovery.hasPrevious" @click="discovery.previous">上一页</button>
      <button type="button" class="quiet" :disabled="discovery.loading || !discovery.hasNext" @click="discovery.next">下一页</button>
    </div>
  </section>
  <dialog ref="upgradeDialog">
    <form method="dialog">
      <h2>节点升级命令 · {{ upgradeTarget?.name }}</h2>
      <p>当前版本 {{ upgradeTarget?.inventory?.agent_version || '未知' }}，目标版本 {{ controlVersion || '暂不可用，请刷新令牌列表重试' }}。</p>
      <pre class="cmd-box"><code>{{ upgradeCommand(controlVersion) }}</code></pre>
      <div class="row between" style="margin-top: 14px">
        <button type="button" class="quiet" :disabled="!controlVersion" @click="copyText(upgradeCommand(controlVersion), '已复制升级命令。')">复制命令</button>
        <button>关闭</button>
      </div>
    </form>
  </dialog>
  <dialog ref="dialog">
    <form @submit.prevent="confirmRevoke">
      <h2>撤销节点</h2>
      <p>撤销后，{{ removal?.name }} 的控制连接和证书将失效。此操作无法撤回。</p>
      <label>撤销原因<input required maxlength="256" v-model.trim="reason"/></label>
      <div class="row between">
        <button type="button" class="quiet" @click="dialog?.close()">取消</button>
        <button class="remove" :disabled="!reason || busy">确认撤销</button>
      </div>
    </form>
  </dialog>
  </template>
</template>

<style scoped>
.batch-tools { margin-top: 14px; flex-wrap: wrap; }
.batch-tools label { margin-right: auto; }
.identity .row { flex-wrap: wrap; gap: 5px; }
.ports { grid-column: 1/-1; justify-content: flex-start; align-items: end; }
.ports label { flex: 1; min-width: 105px; }
.ports input { width: 100%; }
.create { display: flex; flex-wrap: wrap; align-items: end; gap: 16px; margin-top: 26px; }
.create label { flex: 1 1 200px; min-width: 0; }
.bulk { margin-top: 16px; }
.bulk label { flex-basis: 145px; }
.bulk input[type=number] { width: 100%; }
.wizard .row { flex-wrap: wrap; }
section[tabindex] { scroll-margin-top: 16px; }
section[tabindex]:focus { outline: 1px solid var(--accent); }
.proxy-toggle span { gap: 8px; }
.proxy-toggle input { width: 18px; min-height: 18px; margin: 0; accent-color: var(--accent); }
.proxy-toggle small { font-weight: 400; font-size: 12px; }
.proxy-role { margin-left: 8px; }
.actions { flex-wrap: wrap; gap: 8px; }
.actions button { padding-inline: 9px; }
.danger { color: var(--danger); }
.remove { background: var(--destructive); }
td, td div, p, h2 { overflow-wrap: anywhere; min-width: 0; }
td { white-space: normal; }
.identity, .connection { display: grid; gap: 6px; }
.identity b { font-size: 14px; }
.identity code, .connection code { font-size: 12px; }
@media (min-width: 781px) {
  .node-list { table-layout: fixed; }
  .node-list td { vertical-align: top; padding-block: 16px; }
  .node-list th:first-child { width: 26%; }
  .node-list th:nth-child(2) { width: 20%; }
  .node-list th:last-child { width: 178px; }
}
@media (min-width: 781px) and (max-width: 1120px) {
  .node-list th:last-child { width: 104px; }
}
.capability-list { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 7px; }
.capability { padding: 2px 7px; font-size: 12px; }
.telemetry { display: grid; gap: 5px; }
.resource-head { display: grid; gap: 2px; }
.resource-head b { overflow-wrap: anywhere; }
.resource-head span, .cpu-model, .resource-foot { color: var(--muted); font-size: 12px; }
.cpu-model { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.resource-line { display: flex; justify-content: space-between; gap: 12px; font-size: 13px; }
.resource-line span { color: var(--muted); }
.resource-line b { font-weight: 600; text-align: right; }
.meter { height: 5px; overflow: hidden; background: var(--rule); border-radius: 999px; }
.meter i { display: block; height: 100%; background: var(--accent); border-radius: inherit; }
.telemetry p { margin: 3px 0 0; font-size: 13px; }
.worker-health { display: grid; gap: 6px; margin-top: 10px; padding-top: 9px; border-top: 1px solid var(--rule); }
.cache-metrics { font-size: 12px; color: var(--muted); overflow-wrap: anywhere; line-height: 1.7; padding: 6px 0; }
.cache-metrics strong { color: var(--ink); }
.worker-row summary { color: var(--accent); }
.worker-row .tag { margin-left: 8px; }
.worker-row > div { margin-top: 4px; }
.worker-meta, .worker-time { color: var(--muted); font-size: 12px; overflow-wrap: anywhere; }
.worker-reason { color: var(--warning); font-size: 12px; overflow-wrap: anywhere; }
.worker-health .ready { background: var(--success-bg); color: var(--success); }
.worker-health .degraded { background: var(--warning-bg); color: var(--warning); }
.worker-health .down { background: var(--danger-bg); color: var(--danger); }
.online { background: var(--success-bg); color: var(--success); }
.unknown, .revoked { background: var(--surface-2); color: var(--muted); }
.outdated { background: var(--warning-bg); color: var(--warning); margin-left: 6px; }
.wizard-controls { display: grid; gap: 10px; margin: 10px 0; }
.wizard-modules, .wizard-options { flex-wrap: wrap; gap: 12px; align-items: end; }
.inline-check { display: inline-flex; flex-direction: row; align-items: center; gap: 6px; font-size: 14px; }
.inline-check input { width: 16px; min-height: 16px; margin: 0; }
.cmd-box { margin: 8px 0; padding: 12px; border-radius: var(--radius); background: #102637; color: #eef5f9; overflow-x: auto; font-size: 13px; line-height: 1.5; }
dialog { border: none; padding: 24px; border-radius: var(--radius); max-width: min(560px, 92%); color: var(--ink); }
dialog::backdrop { background: var(--overlay); }
dialog label { margin: 20px 0; }
@media (max-width: 780px) {
  .create button { width: 100%; }
  .actions { justify-content: flex-end; }
  .resources { display: block; text-align: left; }
  .resources::before { display: block; margin-bottom: 6px; }
  .capability-list { justify-content: flex-end; }
  .resource-head span, .cpu-model, .resource-foot { font-size: 13px; }
  .worker-meta, .worker-time, .worker-reason { font-size: 13px; }
}
</style>
