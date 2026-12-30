<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'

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
type Machine = {
  id: string
  name: string
  fault_domain: string
  lifecycle: string
  inventory?: Inventory
  capacity?: Capacity
}
type Certificate = {
  id: string
  sha256: string
  label?: string
  not_before: string
  not_after: string
  expires_at: string
  hosts: string[]
  material_available?: boolean
}
type Placement = {
  site_id: string
  machine_id: string
  certificate_sha256: string
  cache_namespace: string
  revision: string
  public_cache_ttl_seconds: number
  denied_paths: string[]
  updated_at: string
}
type CacheLimits = { memory_mib: number, disk_mib: number }
type Release = {
  listen?: string
  renew_seconds?: number
  cache_limits?: CacheLimits
  revision: string
  assignment_id: string
  state: 'pending' | 'verified' | 'failed' | 'expired' | string
  verified: boolean
  pending: boolean
  expired: boolean
  auto_renew: boolean
  expires_at: string
  received_at?: string
  error_code?: string
}
type Replica = {
  placement_id: string
  machine_id: string
  fault_domain: string
  state: string
  revision: string
  verified: boolean
  auto_renew: boolean
  expires_at?: string
}

const props = defineProps<{ csrf: string; siteId: string; siteLabel: string }>()
const emit = defineEmits<{ expired: []; refreshed: [] }>()
const base = '/api/v1/admin/cdn'
const controller = new AbortController()
const { signal } = controller

const machines = ref<Machine[]>([])
const certificates = ref<Certificate[]>([])
const placement = ref<Placement>()
const replicas = ref<Replica[]>([])
const release = ref<Release>()
const loading = ref(true)
const busy = ref(false)
const releaseBusy = ref(false)
const releaseLoading = ref(false)
let releaseRead = 0
const replicaBusy = ref(false)
const releasePolling = ref(false)
const error = ref('')
const notice = ref('')
const pollNote = ref('')
let releaseTimer: number | undefined
let pollGeneration = 0

const machineID = ref('')
const certificateID = ref('')
const ttl = ref(0)
const deniedPaths = ref('')
const certificateLabel = ref('')
const certificateSHA = ref('')
const certificateNotBefore = ref(localInput(new Date()))
const certificateNotAfter = ref(localInput(new Date(Date.now() + 365 * 24 * 60 * 60 * 1000)))
const releaseMachineID = ref('')
const cacheEdit = ref(false)
const memoryMiB = ref(32)
const diskMiB = ref(0)
function startCacheEdit() {
  memoryMiB.value = release.value?.cache_limits?.memory_mib ?? 32
  diskMiB.value = release.value?.cache_limits?.disk_mib ?? 0
  cacheEdit.value = true
}
function formatLimit(value: number) {
  return value === 0 ? '关闭' : value + ' MiB'
}
const listen = ref('127.0.0.1:18443')
const expiresInSeconds = ref(86400)
const autoRenew = ref(false)
const replicaMachineID = ref('')
const replicaCertificateID = ref('')
const replicaListen = ref('127.0.0.1:18444')
const replicaTTL = ref(60)
const replicaDeniedPaths = ref('')
const replicaExpires = ref(300)
const replicaAutoRenew = ref(false)

const placementForSite = computed(() => placement.value?.site_id === props.siteId ? placement.value : undefined)
const selectedMachine = computed(() => machines.value.find(m => m.id === machineID.value))
const releaseMachine = computed(() => machines.value.find(m => m.id === releaseMachineID.value))
const replicaMachine = computed(() => machines.value.find(m => m.id === replicaMachineID.value))
const availableReplicaMachines = computed(() => machines.value.filter(machine =>
  ['online', 'enrolled', 'unknown'].includes(machine.lifecycle) &&
  !replicas.value.some(replica => replica.machine_id === machine.id)))
const states: Record<string, string> = {
  created: '待注册', enrolled: '已注册', online: '在线', unknown: '离线', revoked: '已撤销'
}
const releaseStates: Record<string, string> = {
  pending: '等待节点回执', verified: '已验证', failed: '失败', expired: '已过期'
}
const replicaStates: Record<string, string> = {
  healthy: '已验证', pending: '等待回执', failed: '失败', expired: '已过期', not_released: '尚未发布'
}

function localInput(date: Date) {
  const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
  return shifted.toISOString().slice(0, 16)
}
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
function machineSummary(machine: Machine) {
  const parts = [states[machine.lifecycle] ?? machine.lifecycle]
  if (machine.inventory) parts.push(machine.inventory.hostname, `${machine.inventory.os}/${machine.inventory.arch}`)
  return parts.join(' · ')
}
function short(value: string, size = 16) {
  return value.length > size ? value.slice(0, size) + '…' : value
}
function certificateLabelOf(cert: Certificate) {
  return (cert.label ? cert.label + ' · ' : '') + `${short(cert.sha256, 12)} · 至 ${localTime(cert.not_after)}`
}
function handle(err: unknown) {
  if (signal.aborted) return ''
  if (err instanceof RequestError && err.status === 401) {
    emit('expired')
    return ''
  }
  if (err instanceof RequestError && err.status === 403) return '当前账户没有 CDN 部署权限。'
  return message(err)
}
function clearMessages() { error.value = notice.value = pollNote.value = '' }
function stopPolling() {
  if (releaseTimer !== undefined) window.clearTimeout(releaseTimer)
  releaseTimer = undefined
  pollGeneration++
  releasePolling.value = false
}

async function loadPlacement() {
  try {
    const current = await request<Placement>(base + '/sites/' + props.siteId + '/placement', { signal })
    if (signal.aborted) return
    placement.value = current
    machineID.value = current.machine_id
    certificateID.value = current.certificate_sha256
    ttl.value = current.public_cache_ttl_seconds
    deniedPaths.value = current.denied_paths.join('\n')
  } catch (err) {
    if (signal.aborted) return
    if (err instanceof RequestError && err.status === 404) {
      placement.value = undefined
      machineID.value = machines.value[0]?.id ?? ''
      certificateID.value = certificates.value[0]?.sha256 ?? ''
      ttl.value = 0
      deniedPaths.value = ''
      return
    }
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = handle(err)
  }
}

const releaseLoadFailed = ref(false)
async function loadLatestRelease(id: string, initialize = false) {
  if (!id || releaseBusy.value) return
  const read = ++releaseRead
  releaseLoading.value = true
  try {
    const latest = await request<Release>(base + '/machines/' + id + '/releases', { signal })
    if (signal.aborted || releaseMachineID.value !== id || read !== releaseRead) return
    release.value = latest
    if (initialize || releaseLoadFailed.value) {
      listen.value = latest.listen ?? listen.value
      autoRenew.value = latest.auto_renew
      expiresInSeconds.value = latest.renew_seconds ?? 86400
    }
    releaseLoadFailed.value = false
  } catch (err) {
    if (signal.aborted || releaseMachineID.value !== id || read !== releaseRead) return
    if (err instanceof RequestError && err.status === 404) {
      release.value = undefined
      releaseLoadFailed.value = false
      return
    }
    if (initialize) releaseLoadFailed.value = true
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = handle(err)
  } finally {
    if (read === releaseRead) releaseLoading.value = false
  }
}

async function loadCatalog() {
  loading.value = true
  clearMessages()
  try {
    const [machineList, certificateList, replicaList] = await Promise.all([
      pages<Machine>(base + '/machines', signal),
      pages<Certificate>(base + '/certificates', signal),
      pages<Replica>(base + '/sites/' + props.siteId + '/replicas', signal)
    ])
    if (signal.aborted) return
    machines.value = machineList
    certificates.value = certificateList
    replicas.value = replicaList
    if (!machineID.value || !machineList.some(m => m.id === machineID.value)) {
      machineID.value = machineList[0]?.id ?? ''
    }
    if (!certificateID.value || !certificateList.some(c => c.sha256 === certificateID.value)) {
      certificateID.value = certificateList[0]?.sha256 ?? ''
    }
    if (!releaseMachineID.value || !machineList.some(m => m.id === releaseMachineID.value)) {
      releaseMachineID.value = machineList[0]?.id ?? ''
    }
    if (!replicaCertificateID.value || !certificateList.some(c => c.sha256 === replicaCertificateID.value)) {
      replicaCertificateID.value = certificateList[0]?.sha256 ?? ''
    }
    if (!availableReplicaMachines.value.some(machine => machine.id === replicaMachineID.value)) {
      replicaMachineID.value = availableReplicaMachines.value[0]?.id ?? ''
    }
    await loadPlacement()
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

async function refresh() {
  const previous = releaseMachineID.value
  stopPolling()
  await loadCatalog()
  if (releaseMachineID.value && releaseMachineID.value === previous) {
    await loadLatestRelease(releaseMachineID.value)
  }
}

async function loadReplicas() {
  try {
    const items = await pages<Replica>(base + '/sites/' + props.siteId + '/replicas', signal)
    if (signal.aborted) return
    replicas.value = items
    if (!availableReplicaMachines.value.some(machine => machine.id === replicaMachineID.value)) {
      replicaMachineID.value = availableReplicaMachines.value[0]?.id ?? ''
    }
  } catch (err) {
    error.value = handle(err)
  }
}

async function createReplica() {
  if (replicaBusy.value || !replicaMachineID.value || !replicaCertificateID.value) return
  clearMessages()
  const seconds = Number(replicaExpires.value)
  const minimum = replicaAutoRenew.value ? 60 : 15
  if (!replicaListen.value.trim() || !Number.isInteger(seconds) || seconds < minimum || seconds > 86400) {
    error.value = `请填写监听地址，并把有效期设置为 ${minimum} 至 86400 秒。`
    return
  }
  const paths = replicaDeniedPaths.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
  replicaBusy.value = true
  try {
    const created = await request<Replica>(base + '/sites/' + props.siteId + '/replicas', {
      method: 'POST', csrf: props.csrf, signal, key: crypto.randomUUID(),
      body: {
        machine_id: replicaMachineID.value, certificate_sha256: replicaCertificateID.value,
        listen: replicaListen.value.trim(), public_cache_ttl_seconds: Number(replicaTTL.value),
        denied_paths: paths, expires_in_seconds: seconds, auto_renew: replicaAutoRenew.value
      }
    })
    if (signal.aborted) return
    notice.value = `已添加区域副本并发布到 ${created.fault_domain}，等待节点回执。`
    await loadReplicas()
    emit('refreshed')
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) replicaBusy.value = false
  }
}

async function publishReplicas() {
  if (replicaBusy.value || !replicas.value.length) return
  clearMessages()
  const seconds = Number(replicaExpires.value)
  const minimum = replicaAutoRenew.value ? 60 : 15
  if (!Number.isInteger(seconds) || seconds < minimum || seconds > 86400) {
    error.value = `请把有效期设置为 ${minimum} 至 86400 秒。`
    return
  }
  replicaBusy.value = true
  try {
    const result = await request<{ items: Replica[] }>(base + '/sites/' + props.siteId + '/replicas/publish', {
      method: 'POST', csrf: props.csrf, signal, key: crypto.randomUUID(),
      body: { expires_in_seconds: seconds, auto_renew: replicaAutoRenew.value }
    })
    if (signal.aborted) return
    replicas.value = result.items
    notice.value = `已向 ${result.items.length} 个区域副本发布当前站点，正在等待节点回执。`
    emit('refreshed')
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) replicaBusy.value = false
  }
}

async function createCertificate() {
  if (busy.value) return
  clearMessages()
  const sha = certificateSHA.value.trim().toLowerCase()
  const before = new Date(certificateNotBefore.value)
  const after = new Date(certificateNotAfter.value)
  if (!/^[a-f0-9]{64}$/.test(sha)) {
    error.value = '证书指纹必须是 64 位小写十六进制 SHA-256。'
    return
  }
  if (!Number.isFinite(before.getTime()) || !Number.isFinite(after.getTime()) || before >= after || after <= new Date()) {
    error.value = '请填写正确的证书生效时间和晚于当前时间的失效时间。'
    return
  }
  busy.value = true
  try {
    const created = await request<Certificate>(base + '/certificates', {
      method: 'POST', csrf: props.csrf, signal, key: crypto.randomUUID(),
      body: { sha256: sha, label: certificateLabel.value.trim(), not_before: before.toISOString(), not_after: after.toISOString() }
    })
    if (!signal.aborted) {
      certificateSHA.value = certificateLabel.value = ''
      notice.value = '已登记证书元数据，站点放置时可以选择该指纹。'
      certificates.value = await pages<Certificate>(base + '/certificates', signal)
      certificateID.value = created.sha256
    }
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) busy.value = false
  }
}

async function savePlacement() {
  if (busy.value || !machineID.value || !certificateID.value) return
  clearMessages()
  busy.value = true
  const paths = deniedPaths.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
  try {
    const saved = await request<Placement>(base + '/sites/' + props.siteId + '/placement', {
      method: 'PUT', csrf: props.csrf, signal, key: crypto.randomUUID(),
      ifMatch: placementForSite.value?.revision ?? '0',
      body: {
        machine_id: machineID.value, certificate_sha256: certificateID.value,
        public_cache_ttl_seconds: Number(ttl.value), denied_paths: paths
      }
    })
    if (signal.aborted) return
    placement.value = saved
    notice.value = '站点放置已保存，下一步可发布完整快照。'
    emit('refreshed')
  } catch (err) {
    if (err instanceof RequestError && (err.status === 409 || err.status === 412)) {
      error.value = err.status === 412 ? '放置版本已变化，已刷新最新放置信息，请确认后重试。' : handle(err)
      if (err.status === 412) await loadPlacement()
    } else {
      error.value = handle(err)
    }
  } finally {
    if (!signal.aborted) busy.value = false
  }
}

async function pollRelease(id: string, remaining = 30) {
  const generation = ++pollGeneration
  try {
    const latest = await request<Release>(base + '/machines/' + id + '/releases', { signal })
    if (signal.aborted || generation !== pollGeneration) return
    release.value = latest
    if (latest.pending && remaining > 0) {
      releasePolling.value = true
      releaseTimer = window.setTimeout(() => void pollRelease(id, remaining - 1), 1500)
      return
    }
    releasePolling.value = false
    releaseTimer = undefined
    if (latest.pending) pollNote.value = '已等待较长时间，节点尚未返回回执，可稍后手动查询。'
    else pollNote.value = ''
  } catch (err) {
    if (signal.aborted || generation !== pollGeneration) return
    releasePolling.value = false
    releaseTimer = undefined
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = handle(err)
  }
}

async function publish() {
  if (releaseBusy.value || releaseLoading.value || releasePolling.value || releaseLoadFailed.value || !releaseMachineID.value) return
  clearMessages()
  const seconds = Number(expiresInSeconds.value)
  const minimum = autoRenew.value ? 60 : 15
  if (!listen.value.trim() || !Number.isInteger(seconds) || seconds < minimum || seconds > 86400) {
    error.value = `请填写固定 IP 和端口，并把有效期设置为 ${minimum} 至 86400 秒。`
    return
  }
  if (cacheEdit.value && (!Number.isInteger(memoryMiB.value) || memoryMiB.value < 0 || memoryMiB.value > 4096 ||
      !Number.isInteger(diskMiB.value) || diskMiB.value < 0 || diskMiB.value > 16384)) {
    error.value = '内存上限须为 0 至 4096 MiB，磁盘上限须为 0 至 16384 MiB，请输入整数。'
    return
  }
  stopPolling()
  releaseBusy.value = true
  try {
    const created = await request<Release>(base + '/machines/' + releaseMachineID.value + '/releases', {
      method: 'POST', csrf: props.csrf, signal, key: crypto.randomUUID(),
      body: {
        listen: listen.value.trim(), expires_in_seconds: seconds, auto_renew: autoRenew.value,
        ...(cacheEdit.value ? { cache_limits: { memory_mib: memoryMiB.value, disk_mib: diskMiB.value } } : {})
      }
    })
    if (signal.aborted) return
    release.value = created
    cacheEdit.value = false
    notice.value = `已提交完整快照版本 v${created.revision}，正在等待节点回执。`
    if (created.pending) {
      releasePolling.value = true
      void pollRelease(releaseMachineID.value)
    }
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) releaseBusy.value = false
  }
}

watch(releaseMachineID, id => {
  stopPolling()
  release.value = undefined
  releaseLoadFailed.value = false
  cacheEdit.value = false
  autoRenew.value = false
  listen.value = '127.0.0.1:18443'
  expiresInSeconds.value = 86400
  releaseRead++
  releaseLoading.value = false
  if (id) void loadLatestRelease(id, true)
})
onMounted(() => void loadCatalog())
onScopeDispose(() => {
  stopPolling()
  controller.abort()
})
</script>

<template>
  <section class="records panel deployment" aria-label="CDN 节点部署">
    <div class="row between">
      <div><div class="eyebrow">节点部署</div><h2>{{ siteLabel }}</h2></div>
      <button class="quiet" type="button" :disabled="loading || busy" @click="refresh">刷新部署数据</button>
    </div>
    <p class="muted">节点预置证书只登记指纹与有效期；单域名站点也可由客户发起 ACME DNS-01 签发并自动下发。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <p v-if="pollNote" class="notice" role="status">{{ pollNote }}</p>
    <p v-if="loading" class="empty" role="status">正在读取 CDN 部署信息…</p>

    <div v-else class="deployment-grid">
      <section class="deployment-section" aria-label="预置证书元数据">
        <div class="row between">
          <h3>证书指纹</h3>
          <span class="muted">仅公开元数据</span>
        </div>
        <p class="muted">请先把 .crt 和 .key 放到目标节点私有证书目录，再在这里登记同一张证书的 SHA-256 指纹和有效期。</p>
        <form class="form-grid" @submit.prevent="createCertificate">
          <label>SHA-256 指纹<input v-model.trim="certificateSHA" name="certificate_sha256" required maxlength="64" pattern="[a-f0-9]{64}" placeholder="64 位小写十六进制" :disabled="busy"/></label>
          <label>标签<input v-model.trim="certificateLabel" name="certificate_label" maxlength="256" placeholder="例如 主站证书" :disabled="busy"/></label>
          <label>生效时间<input v-model="certificateNotBefore" name="certificate_not_before" type="datetime-local" required :disabled="busy"/></label>
          <label>失效时间<input v-model="certificateNotAfter" name="certificate_not_after" type="datetime-local" required :disabled="busy"/></label>
          <button type="submit" :disabled="busy || !certificateSHA">登记证书指纹</button>
        </form>
        <p v-if="!certificates.length" class="muted">尚未登记证书元数据。</p>
        <table v-else>
          <thead><tr><th>证书</th><th>有效期</th><th>已关联域名</th></tr></thead>
          <tbody><tr v-for="cert in certificates" :key="cert.id">
            <td data-label="证书"><code :title="cert.sha256">{{ short(cert.sha256, 20) }}</code><span class="subline">{{ cert.label ? cert.label + ' · ' : '' }}{{ cert.material_available ? '平台托管' : '节点预置' }}</span></td>
            <td data-label="有效期">{{ localTime(cert.not_before) }} 至 {{ localTime(cert.not_after) }}</td>
            <td data-label="域名">{{ cert.hosts.length ? cert.hosts.join('、') : '—' }}</td>
          </tr></tbody>
        </table>
      </section>

      <section class="deployment-section" aria-label="站点放置">
        <div class="row between">
          <h3>站点放置</h3>
          <span class="muted">一台站点对应一台节点</span>
        </div>
        <p class="muted">站点需处于启用状态、至少有一个已验证域名。每个源站必须是固定 IP 并配置合法回源 Host；当前快照支持每站点 1 至 8 个源站并按权重轮转。</p>
        <form class="form-grid" @submit.prevent="savePlacement">
          <label>目标节点
            <select v-model="machineID" name="cdn_placement_machine" required :disabled="busy || !machines.length">
              <option value="" disabled>选择 CDN 节点</option>
              <option v-for="machine in machines" :key="machine.id" :value="machine.id">{{ machine.name }} · {{ machineSummary(machine) }}</option>
            </select>
          </label>
          <label>证书指纹
            <select v-model="certificateID" name="cdn_placement_certificate" required :disabled="busy || !certificates.length">
              <option value="" disabled>选择已登记证书</option>
              <option v-for="cert in certificates" :key="cert.id" :value="cert.sha256">{{ certificateLabelOf(cert) }}</option>
            </select>
          </label>
          <label>公共缓存 TTL（秒）<input v-model.number="ttl" name="cdn_placement_ttl" type="number" min="0" max="3600" required :disabled="busy"/></label>
          <label class="paths-label">拒绝路径（每行一个）<textarea v-model="deniedPaths" name="cdn_placement_denied_paths" rows="3" maxlength="16384" placeholder="/private" :disabled="busy"/></label>
          <button type="submit" :disabled="busy || !machineID || !certificateID">保存放置</button>
        </form>
        <p v-if="selectedMachine" class="muted small">目标节点 {{ selectedMachine.name }} · {{ selectedMachine.id }}</p>
        <p v-if="placementForSite" class="muted small">当前放置 v{{ placementForSite.revision }} · 缓存命名空间 <code>{{ short(placementForSite.cache_namespace, 16) }}</code> · 更新于 {{ localTime(placementForSite.updated_at) }}</p>
        <p v-else class="muted small">该站点尚未放置到节点。</p>
      </section>

      <section class="deployment-section" aria-label="多区域副本">
        <div class="row between">
          <h3>多区域副本</h3>
          <button class="quiet" type="button" :disabled="replicaBusy" @click="loadReplicas">刷新副本状态</button>
        </div>
        <p class="muted">每个区域节点独立保留缓存并回传配置与 HTTPS 探测回执。新增副本会立即生成该节点的完整快照；发布全部副本会重发当前站点配置。</p>
        <p v-if="!replicas.length" class="muted small">该站点尚未放置到区域节点。</p>
        <table v-else>
          <thead><tr><th>区域与节点</th><th>状态</th><th>发布版本</th><th>有效期</th></tr></thead>
          <tbody>
            <tr v-for="replica in replicas" :key="replica.placement_id">
              <td data-label="区域与节点"><b>{{ replica.fault_domain }}</b><code>{{ replica.machine_id }}</code></td>
              <td data-label="状态"><span class="tag" :class="replica.state">{{ replicaStates[replica.state] ?? replica.state }}</span></td>
              <td data-label="发布版本">v{{ replica.revision }}</td>
              <td data-label="有效期">{{ replica.expires_at ? localTime(replica.expires_at) : '—' }}<span class="subline">{{ replica.auto_renew ? '自动续期' : '固定期限' }}</span></td>
            </tr>
          </tbody>
        </table>
        <form class="form-grid" @submit.prevent="createReplica">
          <label>新增节点
            <select v-model="replicaMachineID" name="cdn_replica_machine" required :disabled="replicaBusy || !availableReplicaMachines.length">
              <option value="" disabled>{{ availableReplicaMachines.length ? '选择 CDN 节点' : '没有未放置的 CDN 节点' }}</option>
              <option v-for="machine in availableReplicaMachines" :key="machine.id" :value="machine.id">{{ machine.name }} · {{ machineSummary(machine) }}</option>
            </select>
          </label>
          <label>区域证书
            <select v-model="replicaCertificateID" name="cdn_replica_certificate" required :disabled="replicaBusy || !certificates.length">
              <option value="" disabled>选择已登记证书</option>
              <option v-for="cert in certificates" :key="cert.id" :value="cert.sha256">{{ certificateLabelOf(cert) }}</option>
            </select>
          </label>
          <label>监听地址<input v-model.trim="replicaListen" name="cdn_replica_listen" required maxlength="64" placeholder="127.0.0.1:18444" :disabled="replicaBusy"/></label>
          <label>公共缓存 TTL（秒）<input v-model.number="replicaTTL" name="cdn_replica_ttl" type="number" min="0" max="3600" required :disabled="replicaBusy"/></label>
          <label>有效期（秒）<input v-model.number="replicaExpires" name="cdn_replica_expires" type="number" :min="replicaAutoRenew ? 60 : 15" max="86400" required :disabled="replicaBusy"/></label>
          <label>到期策略
            <select v-model="replicaAutoRenew" name="cdn_replica_renew" :disabled="replicaBusy">
              <option :value="false">到期停止服务</option>
              <option :value="true">自动续期（至少 60 秒）</option>
            </select>
          </label>
          <label class="paths-label">拒绝路径（每行一个）<textarea v-model="replicaDeniedPaths" name="cdn_replica_denied_paths" rows="2" maxlength="16384" placeholder="/private" :disabled="replicaBusy"/></label>
          <button type="submit" :disabled="replicaBusy || !replicaMachineID || !replicaCertificateID">{{ replicaBusy ? '处理中…' : '添加区域副本' }}</button>
        </form>
        <p v-if="replicaMachine" class="muted small">目标节点 {{ replicaMachine.name }} · {{ replicaMachine.id }}</p>
        <div class="row between replica-publish">
          <span class="muted small">向全部 {{ replicas.length }} 个副本重发当前站点</span>
          <button type="button" :disabled="replicaBusy || !replicas.length" @click="publishReplicas">发布全部副本</button>
        </div>
      </section>

      <section class="deployment-section release-section" aria-label="完整快照发布">
        <div class="row between">
          <h3>发布完整快照</h3>
          <button class="quiet" type="button" :disabled="!releaseMachineID || releaseLoading || releasePolling || releaseBusy" @click="loadLatestRelease(releaseMachineID)">查询最新回执</button>
        </div>
        <p class="muted">每次发布包含该节点的全部站点。发布空快照会下线该节点的所有站点。</p>
        <form class="form-grid" @submit.prevent="publish">
          <label>发布节点
            <select v-model="releaseMachineID" name="cdn_release_machine" required :disabled="releaseBusy || !machines.length">
              <option value="" disabled>选择 CDN 节点</option>
              <option v-for="machine in machines" :key="machine.id" :value="machine.id">{{ machine.name }} · {{ machineSummary(machine) }}</option>
            </select>
          </label>
          <label>监听地址<input v-model.trim="listen" name="cdn_release_listen" required maxlength="64" placeholder="127.0.0.1:18443" :disabled="releaseBusy || releaseLoading"/></label>
          <label>有效期（秒）<input v-model.number="expiresInSeconds" name="cdn_release_expires" type="number" :min="autoRenew ? 60 : 15" max="86400" step="1" required :disabled="releaseBusy || releaseLoading"/></label>
          <label>到期策略
            <select v-model="autoRenew" name="cdn_release_renew" :disabled="releaseBusy || releaseLoading">
              <option :value="false">到期停止服务</option>
              <option :value="true">自动续期（至少 60 秒）</option>
            </select>
          </label>
          <fieldset class="cache-budget" :disabled="releaseBusy || releaseLoading || !releaseMachineID">
            <legend>节点缓存上限</legend>
            <div class="row between">
              <span v-if="releaseLoading">正在读取节点配置…</span>
              <span v-else-if="release?.cache_limits">最近发布 · 内存 {{ formatLimit(release.cache_limits.memory_mib) }} · 磁盘 {{ formatLimit(release.cache_limits.disk_mib) }}</span>
              <span v-else>沿用节点配置</span>
              <button v-if="!cacheEdit" type="button" class="quiet" @click="startCacheEdit">调整缓存</button>
              <button v-else type="button" class="quiet" @click="cacheEdit = false">取消调整</button>
            </div>
            <template v-if="cacheEdit">
              <div class="form-grid">
                <label>内存上限（MiB）<input v-model.number="memoryMiB" name="cdn_cache_memory_mib" type="number" required min="0" max="4096" step="1"/></label>
                <label>磁盘上限（MiB）<input v-model.number="diskMiB" name="cdn_cache_disk_mib" type="number" required min="0" max="16384" step="1"/></label>
              </div>
              <p class="muted small">此节点的全部站点共享额度。填 0 关闭该层。发布后立即淘汰超额对象，超过本机允许的上限会拒绝发布。</p>
            </template>
          </fieldset>
          <button type="submit" :disabled="releaseBusy || releaseLoading || releasePolling || releaseLoadFailed || !releaseMachineID">{{ releaseBusy ? '提交中…' : '发布完整快照' }}</button>
        </form>
        <p v-if="autoRenew" class="muted small">仅续期在线节点已验证的非空快照。待发布的改动不会随续期上线。各站点受各自的合同和证书有效期限制。</p>
        <p v-if="releaseMachine" class="muted small">发布目标 {{ releaseMachine.name }} · {{ releaseMachine.id }}</p>
        <div v-if="release" class="release-result" role="status">
          <div class="row between">
            <b>最近回执 v{{ release.revision }}</b>
            <span class="tag" :class="release.state">{{ releaseStates[release.state] ?? release.state }}</span>
          </div>
          <p class="small">分配 <code>{{ release.assignment_id }}</code> · {{ release.auto_renew ? "已设置自动续期" : "固定有效期" }} · 到期 {{ localTime(release.expires_at) }}<template v-if="release.received_at"> · 接收 {{ localTime(release.received_at) }}</template></p>
          <p v-if="release.verified && !release.expired" class="muted small">节点已加载并验证本机 HTTPS 探测，未改变公网 DNS 或业务配置。</p>
          <p v-if="release.error_code" class="error small">失败原因 <code>{{ release.error_code }}</code></p>
          <p v-if="releasePolling" class="muted small">等待节点回执…</p>
        </div>
        <p v-else class="muted small">该节点尚无发布回执。</p>
      </section>
    </div>
  </section>
</template>

<style scoped>
.deployment { margin-top: 28px; }
.deployment > .notice, .deployment > .error { margin-top: 14px; }
.deployment .eyebrow { color: var(--accent); }
.deployment h2, .deployment h3 { margin: 0; }
.deployment h2 { font-size: 20px; }
.deployment h3 { font-size: 16px; }
.deployment-grid { display: grid; gap: 0; margin-top: 18px; }
.deployment-section { border-top: 1px solid var(--rule); padding: 20px 0; min-width: 0; }
.deployment-section:first-child { border-top: 0; padding-top: 4px; }
.deployment-section:last-child { padding-bottom: 4px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr)); gap: 14px; align-items: end; margin-top: 14px; }
.form-grid button { justify-self: start; }
.paths-label { grid-column: 1 / -1; }
textarea { min-height: 88px; resize: vertical; }
.small { font-size: 13px; }
.subline { display: block; color: var(--muted); margin-top: 3px; }
.cache-budget { grid-column: 1 / -1; min-width: 0; margin: 0; padding: 12px 16px; border: 1px solid var(--rule); border-radius: 8px; }
.cache-budget legend { padding: 0 6px; font-weight: 600; }
.cache-budget .form-grid { margin-top: 12px; }
.release-result { border: 1px solid var(--rule); background: #f8fafc; padding: 14px; margin-top: 16px; border-radius: 8px; overflow-wrap: anywhere; }
.release-result .error { margin-top: 8px; }
.release-result p { margin: 8px 0 0; }
.replica-publish { margin-top: 16px; }
.tag.pending { color: #874808; background: #fff2d7; }
.tag.healthy { color: #016152; background: #e5f7f1; }
.tag.not_released { color: #874808; background: #fff2d7; }
.tag.verified { color: #016152; background: #e5f7f1; }
.tag.failed, .tag.expired { color: #a52938; background: #fff0f1; }
td, td div, td code { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
td code { display: block; }
@media (max-width: 560px) {
  .form-grid button { justify-self: stretch; width: 100%; }
}
</style>
