<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'
import { message, request, RequestError } from '../../../packages/ui/http'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'

type Machine = {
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
type Receipt = { resource_id: string }
type Probe = { id: string; state: string; receipt_id?: string; executed_under_epoch?: string; received_at?: string }
const states: Record<string, string> = {
  created: '待注册', enrolled: '已注册', online: '在线', unknown: '离线', revoked: '已撤销',
  queued: '等待连接', running: '等待回执', completed: '探测成功', failed: '探测失败', cancelled: '已取消'
}
const capabilityLabels: Record<string, string> = {
  cdn_https_v1: 'CDN', proxy_forward_v1: '代理', routing_bird_v1: '路由', singbox_v1: '订阅', telemetry_v1: '遥测', link_probe: '探测'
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
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/machines'
const list = collection<Machine>(() => base, () => emit('expired'))
const controller = new AbortController()
const { signal } = controller
const name = ref('')
const domain = ref('')
const forwardProxy = ref(false)
const httpPort = ref('')
const socksPort = ref('')
const assigned = computed(() => list.items.some(m => m.forward_proxy && m.lifecycle !== 'revoked'))
const busy = ref(false)
const error = ref('')
const notice = ref('')
const token = ref<Token>()
const probe = ref<Probe>()
const target = ref('')
const removal = ref<Machine>()
const dialog = ref<HTMLDialogElement>()
const reason = ref('')
let timer: number | undefined
let tokenExpiry: number | undefined
let generation = 0
const refreshInterval = window.setInterval(() => {
  if (!document.hidden && !busy.value && !dialog.value?.open) void list.poll()
}, 4000)
onScopeDispose(() => {
  controller.abort()
  clearInterval(refreshInterval)
  clearTimeout(timer)
  clearTimeout(tokenExpiry)
  token.value = undefined
})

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
  finally { busy.value = false }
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
  await list.refresh()
}
async function issue(m: Machine) {
  token.value = undefined
  clearTimeout(tokenExpiry)
  token.value = await write<Token>('/' + m.id + '/enrollments', {
    expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString()
  })
  tokenExpiry = window.setTimeout(() => { token.value = undefined }, 600000)
}
function download() {
  const issued = token.value
  if (!issued) return
  const url = URL.createObjectURL(new Blob([issued.value], { type: 'application/octet-stream' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'enroll-' + issued.id + '.token'
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  token.value = undefined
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
      probe.value = report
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
  if (token.value?.id === m.id) token.value = undefined
  notice.value = m.name + ' 的证书和注册令牌已撤销。'
  await list.reload()
}
function confirmRevoke() {
  dialog.value?.close()
  void submit(revoke)
}
</script>

<template>
  <div class="eyebrow">设备管理</div>
  <h1>边缘节点</h1>
  <p class="muted">通过双向 gRPC 检查控制连接。链路探测不会更改节点配置。</p>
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
  <p v-if="notice" role="status" class="notice">{{ notice }}</p>
  <p v-if="error" role="alert" class="error">{{ error }}</p>
  <RecordsPanel :list title="节点列表" name="节点">
    <table class="machines-table">
      <thead><tr><th>名称与节点编号</th><th>故障域</th><th>状态</th><th>控制实例与会话代次</th><th>系统与资源</th><th>操作</th></tr></thead>
      <tbody>
        <tr v-for="m in list.items" :key="m.id">
          <td data-label="节点"><div><b>{{ m.name }}</b>
            <span v-if="m.forward_proxy" class="tag proxy-role">正向代理</span><br/><code>{{ m.id }}</code>
            <div v-if="visibleCapabilities(m).length" class="capability-list">
              <span v-for="capability in visibleCapabilities(m)" :key="capability" class="tag capability" :title="capability">
                {{ capabilityLabel(capability) }}
              </span>
            </div>
          </div></td>
          <td data-label="故障域">{{ m.fault_domain }}</td>
          <td data-label="状态"><span class="tag" :class="m.lifecycle">{{ states[m.lifecycle] ?? m.lifecycle }}</span></td>
          <td data-label="会话">
            <div v-if="m.owner_api"><code :title="m.owner_api">{{ m.owner_api.slice(0, 10) }}</code> · 第 {{ m.session_epoch }} 代
              <br/><small class="muted">租约至 {{ localTime(m.lease_until ?? null) }}</small></div>
            <span v-else>—</span>
          </td>
          <td data-label="系统与资源">
            <div v-if="m.modules?.length" class="worker-health" aria-label="工作进程状态">
              <div v-for="worker in m.modules" :key="worker.module" class="worker-row">
                <div class="worker-head"><b>{{ moduleLabel(worker.module) }}</b>
                  <span class="tag" :class="workerState(worker)">{{ workerStateLabel(worker) }}</span>
                </div>
                <div class="worker-meta">{{ worker.build_id || '版本未知' }}<template v-if="worker.active_revision"> · 生效 v{{ worker.active_revision }}</template></div>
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
              </div>
            </div>
            <div v-if="m.inventory" class="telemetry">
              <div class="resource-head"><b>{{ m.inventory.hostname }}</b>
                <span>{{ m.inventory.os }}/{{ m.inventory.arch }} · {{ m.inventory.agent_version }}</span></div>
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
          </td>
          <td data-label="操作">
            <div v-if="m.lifecycle !== 'revoked'" class="row actions">
              <button v-if="m.lifecycle === 'created'" :disabled="busy" @click="submit(() => issue(m))">签发令牌</button>
              <button v-else :disabled="busy" @click="submit(() => startProbe(m))">链路探测</button>
              <button class="quiet danger" :disabled="busy" @click="removal = m; reason = ''; dialog?.showModal()">撤销</button>
            </div>
            <span v-else>—</span>
          </td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
  <section class="panel records" v-if="token">
    <div class="row between">
      <h2>注册文件</h2>
      <button @click="download">下载一次性令牌</button>
    </div>
    <p>节点 <code>{{ token.id }}</code> · 有效至 {{ localTime(token.expires_at) }}</p>
    <p>控制地址 <code>{{ token.endpoints.join(',') }}</code></p>
    <p class="muted">仅可下载一次。重新签发将立即作废旧令牌。请妥善保管文件，注册成功后删除。</p>
  </section>
  <section class="panel records" v-if="probe" aria-label="探测结果">
    <div class="row between">
      <h2>链路探测 · {{ target }}</h2>
      <span class="tag" role="status">{{ states[probe.state] ?? probe.state }}</span>
    </div>
    <p>任务编号 <code>{{ probe.id }}</code></p>
    <p v-if="probe.receipt_id">回执编号 <code>{{ probe.receipt_id }}</code></p>
    <p v-if="probe.received_at" class="muted">第 {{ probe.executed_under_epoch }} 代会话 · 收到于 {{ localTime(probe.received_at) }}</p>
  </section>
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

<style scoped>
.ports { grid-column: 1/-1; justify-content: flex-start; align-items: end; }
.ports label { flex: 1; min-width: 105px; }
.ports input { width: 100%; }
.create { display: flex; flex-wrap: wrap; align-items: end; gap: 16px; margin-top: 26px; }
.create label { flex: 1 1 230px; min-width: 0; }
.proxy-toggle span { gap: 8px; }
.proxy-toggle input { width: 18px; min-height: 18px; margin: 0; accent-color: var(--accent); }
.proxy-toggle small { font-weight: 400; font-size: 12px; }
.proxy-role { margin-left: 8px; }
.actions { flex-wrap: wrap; gap: 8px; }
.actions button { padding-inline: 13px; font-size: 14px; }
.danger { color: #ad2738; }
.remove { background: #ad2738; }
td, td div, p, h2 { overflow-wrap: anywhere; min-width: 0; }
td { white-space: normal; }
.machines-table td:first-child { min-width: 170px; }
.capability-list { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 7px; }
.capability { padding: 2px 7px; font-size: 12px; }
.telemetry { display: grid; gap: 5px; min-width: 210px; }
.resource-head { display: grid; gap: 2px; }
.resource-head b { overflow-wrap: anywhere; }
.resource-head span, .cpu-model, .resource-foot { color: var(--muted); font-size: 12px; }
.cpu-model { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.resource-line { display: flex; justify-content: space-between; gap: 12px; font-size: 13px; }
.resource-line span { color: var(--muted); }
.resource-line b { font-weight: 600; text-align: right; }
.meter { height: 5px; overflow: hidden; background: #e0eaf0; border-radius: 999px; }
.meter i { display: block; height: 100%; background: var(--accent); border-radius: inherit; }
.telemetry p { margin: 3px 0 0; font-size: 13px; }
.worker-health { display: grid; gap: 6px; margin-bottom: 10px; padding-bottom: 9px; border-bottom: 1px solid #dbe6ed; }
.cache-metrics { font-size: 12px; color: var(--muted); overflow-wrap: anywhere; line-height: 1.7; padding: 6px 0; }
.cache-metrics strong { color: var(--text); }
.worker-row { display: grid; gap: 2px; }
.worker-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.worker-meta, .worker-time { color: var(--muted); font-size: 12px; overflow-wrap: anywhere; }
.worker-reason { color: #9b4b00; font-size: 12px; overflow-wrap: anywhere; }
.worker-health .ready { background: #e5f7f1; color: #016152; }
.worker-health .degraded { background: #fff3d6; color: #805900; }
.worker-health .down { background: #fde8eb; color: #ad2738; }
.online { background: #e5f7f1; color: #016152; }
.unknown, .revoked { background: #eef1f4; color: var(--muted); }
dialog { border: none; padding: 24px; border-radius: 14px; max-width: min(440px, 90%); color: var(--ink); }
dialog::backdrop { background: #10263788; }
dialog label { margin: 20px 0; }
@media (max-width: 780px) {
  .create button { width: 100%; }
  .actions { justify-content: flex-end; }
  .telemetry { min-width: 0; }
  .resource-head span, .cpu-model, .resource-foot { font-size: 13px; }
  .worker-meta, .worker-time, .worker-reason { font-size: 13px; }
}
</style>
