<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import CDNOperations from './CDNOperations.vue'

type Entitlement = { id: string; kind: string; state: string; valid_until?: string }
type Domain = { id: string; domain: string; verified: boolean; expires_at: string; verified_at?: string }
type Origin = { scheme: 'http' | 'https' | 'h3'; host: string; port: number; weight: number; tls_name?: string; host_header?: string }
type OriginRow = { scheme: 'http' | 'https' | 'h3'; host: string; port: number; weight: number; tls_name: string; host_header: string }
type Site = {
  id: string
  project_id?: string
  entitlement_id?: string
  label?: string
  domain: string
  domains?: Domain[]
  origins?: Origin[]
  enabled: boolean
  revision: string
  state: string
}
type Challenge = {
  claim_id: string
  domain: string
  record_name: string
  record_type: string
  value?: string
  expires_at: string
  replayed?: boolean
}
type Verification = { claim_id: string; domain: string; verified: boolean; state: string; checked_at: string }
type Version = { revision: string; state: string; digest: string }
type SiteCreated = { site: Site; challenge?: Challenge }
type Receipt = { revision: string; resource_id: string }
type ReleaseJob = { id: string; state: string; error_code?: string }
type Deployment = {
  site_revision: string
  state: string
  placement_revision?: string
  release_revision?: string
  error_code?: string
  expires_at?: string
}

const props = defineProps<{ project: string; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/projects/' + encodeURIComponent(props.project) + '/cdn/sites'
const sites = ref<Site[]>([])
const selectedId = ref('')
const detail = ref<Site>()
const versions = ref<Version[]>([])
const deployment = ref<Deployment>()
const challenge = ref<Challenge>()
const loading = ref(true)
const detailLoading = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const releaseJob = ref<ReleaseJob>()
const copied = ref(false)
const label = ref('')
const enabled = ref(true)
const newDomain = ref('')
const originRows = ref<OriginRow[]>([blankOrigin()])
const createForm = ref({
  entitlement_id: '', domain: '', scheme: 'http' as 'http' | 'https' | 'h3', host: '',
  port: 80, weight: 1, tls_name: '', host_header: ''
})
let listRequest: AbortController | undefined
let detailRequest: AbortController | undefined
let receiptTimer: number | undefined
let disposed = false

const states: Record<string, string> = {
  pending_domain: '待验证域名', configured: '配置已保存', disabled: '已停用', draft: '草稿'
}
const domainStates: Record<string, string> = { verified: '已验证', pending: '待验证', expired: '已过期' }
const versionStates: Record<string, string> = {
  draft: '草稿', pending: '等待节点回执', active: '已生效', published: '已发布', failed: '发布失败'
}
const deploymentStates: Record<string, string> = {
  not_placed: '尚未分配节点', pending: '等待节点回执', verified: '已部署并验证',
  disabled: '已停用', failed: '部署失败', expired: '部署已过期'
}
const jobStates: Record<string, string> = { running: '等待节点回执', completed: '已完成', failed: '失败', expired: '已过期' }
const deploymentErrors: Record<string, string> = {
  invalid_cdn_snapshot: '节点拒绝了配置快照，请检查证书和源站配置。',
  tls_probe_failed: '节点 HTTPS 探测失败，请检查站点证书与域名。',
  expired_snapshot: '发布快照已过期，请重新发布。',
  invalid_cdn_artifact: '发布制品校验失败。',
  cdn_worker_unavailable: 'CDN 工作进程暂时不可用，请稍后重试。',
  checkpoint_failed: '节点无法保存配置，请检查磁盘权限与空间。'
}
const entitlements = ref<Entitlement[]>([])
const cdnRights = computed(() => entitlements.value.filter(right =>
  right.kind === 'cdn' && right.state === 'active' && !!right.valid_until && Date.parse(right.valid_until) > Date.now()))

function blankOrigin(): OriginRow {
  return { scheme: 'http', host: '', port: 80, weight: 1, tls_name: '', host_header: '' }
}
function originRow(origin: Origin): OriginRow {
  return { scheme: origin.scheme, host: origin.host, port: origin.port, weight: origin.weight,
    tls_name: origin.tls_name ?? '', host_header: origin.host_header ?? '' }
}
function originBody(row: OriginRow) {
  const value: { scheme: 'http' | 'https' | 'h3'; host: string; port: number; weight: number; tls_name?: string; host_header?: string } = {
    scheme: row.scheme, host: row.host.trim(), port: Number(row.port), weight: Number(row.weight)
  }
  const tlsName = row.tls_name.trim()
  if (row.scheme !== 'http' && tlsName) value.tls_name = tlsName
  const hostHeader = row.host_header.trim()
  if (hostHeader) value.host_header = hostHeader
  return value
}
function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  return message(err)
}
function stateName(value: string) { return states[value] ?? value }
function deploymentStateName(value: string) { return deploymentStates[value] ?? value }
function deploymentError(value?: string) {
  return value ? deploymentErrors[value] ?? value : ''
}
function domainState(domain: Domain) {
  if (domain.verified) return 'verified'
  return Date.parse(domain.expires_at) <= Date.now() ? 'expired' : 'pending'
}
function short(value: string, size = 14) { return value.length > size ? value.slice(0, size) + '…' : value }
function clearMessages() { error.value = notice.value = '' }
function stopReceiptPoll() {
  if (receiptTimer !== undefined) window.clearTimeout(receiptTimer)
  receiptTimer = undefined
}

async function pollReceipt(id: string, remaining = 30) {
  if (disposed || selectedId.value !== id) return
  try {
    const current = await request<Deployment>(base + '/' + id + '/deployment')
    if (disposed || selectedId.value !== id) return
    deployment.value = current
    if (current.state === 'pending' && remaining > 0) {
      receiptTimer = window.setTimeout(() => void pollReceipt(id, remaining - 1), 1500)
      return
    }
    receiptTimer = undefined
    if (current.state !== 'pending') {
      if (releaseJob.value?.state === 'running') {
        releaseJob.value = {
          ...releaseJob.value,
          state: current.state === 'verified' ? 'completed' : 'failed',
          error_code: current.error_code
        }
      }
      await loadSite(id)
      if (current.state === 'verified') notice.value = '节点已确认当前版本并完成本机 HTTPS 验证。'
    }
  } catch (err) {
    if (!disposed && selectedId.value === id) error.value = handle(err)
  }
}

async function loadDeployment(id: string, signal: AbortSignal) {
  try {
    return await request<Deployment>(base + '/' + id + '/deployment', { signal })
  } catch (err) {
    // Keep site editing usable with an older control server during rollout.
    if (err instanceof RequestError && err.status === 404) return undefined
    throw err
  }
}

watch(cdnRights, rights => {
  if (!rights.some(right => right.id === createForm.value.entitlement_id)) {
    createForm.value.entitlement_id = rights[0]?.id ?? ''
  }
})

async function loadSite(id: string, resetEditors = false) {
  if (disposed) return
  if (selectedId.value !== id) stopReceiptPoll()
  detailRequest?.abort()
  const read = new AbortController()
  detailRequest = read
  selectedId.value = id
  detailLoading.value = true
  try {
    const [site, history, deployed] = await Promise.all([
      request<Site>(base + '/' + id, { signal: read.signal }),
      pages<Version>(base + '/' + id + '/versions', read.signal),
      loadDeployment(id, read.signal)
    ])
    if (read.signal.aborted || disposed) return
    const changed = detail.value?.id !== site.id
    detail.value = site
    versions.value = history
    deployment.value = deployed
    if (resetEditors || changed) {
      label.value = site.label ?? ''
      enabled.value = site.enabled
      originRows.value = (site.origins?.length ? site.origins : [blankOrigin()]).map(originRow)
      newDomain.value = ''
    }
    if (deployed?.state === 'pending' && receiptTimer === undefined) {
      void pollReceipt(id)
    }
  } catch (err) {
    if (!read.signal.aborted) error.value = handle(err)
  } finally {
    if (detailRequest === read) detailLoading.value = false
  }
}

async function refresh(showLoading = true) {
  if (disposed) return
  listRequest?.abort()
  const read = new AbortController()
  listRequest = read
  if (showLoading) loading.value = true
  try {
    const [list, rights] = await Promise.all([
      pages<Site>(base, read.signal),
      showLoading ? pages<Entitlement>('/api/v1/projects/' + encodeURIComponent(props.project) + '/entitlements', read.signal) : undefined
    ])
    if (read.signal.aborted || disposed) return
    sites.value = list
    if (rights) entitlements.value = rights
    if (selectedId.value && list.some(site => site.id === selectedId.value)) {
      await loadSite(selectedId.value)
    } else {
      selectedId.value = ''
      detail.value = undefined
      versions.value = []
      deployment.value = undefined
      originRows.value = [blankOrigin()]
    }
  } catch (err) {
    if (!read.signal.aborted) error.value = handle(err)
  } finally {
    if (listRequest === read) loading.value = false
  }
}

async function createSite() {
  if (busy.value) return
  busy.value = true
  clearMessages()
  try {
    const form = createForm.value
    const created = await request<SiteCreated>(base, {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(),
      body: {
        entitlement_id: form.entitlement_id, domain: form.domain.trim(),
        origins: [originBody({ ...form, tls_name: form.tls_name, host_header: form.host_header })]
      }
    })
    if (created.challenge) challenge.value = created.challenge
    notice.value = '站点草稿已保存。请按页面显示的 TXT 记录验证域名。'
    createForm.value = { ...createForm.value, domain: '', host: '', tls_name: '', host_header: '' }
    await refresh(false)
    await loadSite(created.site.id, true)
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}

async function selectSite(id: string) {
  stopReceiptPoll()
  clearMessages()
  copied.value = false
  releaseJob.value = undefined
  await loadSite(id, true)
}

async function publishCurrent() {
  if (busy.value || !detail.value) return
  const version = versions.value.find(item => item.revision === detail.value?.revision)
  if (!version) {
    clearMessages()
    error.value = '未找到当前版本的配置摘要，请刷新后重试。'
    return
  }
  busy.value = true
  clearMessages()
  stopReceiptPoll()
  try {
    const job = await request<ReleaseJob>(base + '/' + detail.value.id + '/releases', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(),
      body: { revision: version.revision, digest: version.digest }
    })
    releaseJob.value = job
    notice.value = '发布任务已提交，正在等待各区域节点回执。'
    const id = detail.value.id
    await loadSite(id)
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}

async function rollbackTo(version: Version) {
  if (busy.value || !detail.value) return
  busy.value = true
  clearMessages()
  stopReceiptPoll()
  try {
    const job = await request<ReleaseJob>(base + '/' + detail.value.id + '/rollbacks', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(),
      body: { target_revision: version.revision }
    })
    releaseJob.value = job
    notice.value = '回滚快照已生成新版本并提交到各区域节点。'
    const id = detail.value.id
    await loadSite(id, true)
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}

async function saveSite() {
  if (busy.value || !detail.value) return
  busy.value = true
  clearMessages()
  try {
    await request<Receipt>(base + '/' + detail.value.id, {
      method: 'PATCH', csrf: props.csrf, ifMatch: detail.value.revision, key: crypto.randomUUID(),
      body: { label: label.value.trim(), enabled: enabled.value }
    })
    notice.value = '站点名称与启用状态已保存。'
    await refresh(false)
  } catch (err) {
    if (err instanceof RequestError && err.status === 412) error.value = '站点版本已变化，已刷新最新状态，请确认后重试。'
    else error.value = handle(err)
    if (err instanceof RequestError && err.status === 412) await refresh(false)
  } finally {
    busy.value = false
  }
}

async function addDomain() {
  if (busy.value || !detail.value || !newDomain.value.trim()) return
  busy.value = true
  clearMessages()
  copied.value = false
  try {
    const added = await request<Challenge>(base + '/' + detail.value.id + '/domains', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), body: { domain: newDomain.value.trim() }
    })
    challenge.value = added
    newDomain.value = ''
    notice.value = '域名已加入，请使用下方 TXT 记录完成验证。'
    await refresh(false)
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}

async function verifyDomain(domain: Domain) {
  if (busy.value || !detail.value) return
  busy.value = true
  clearMessages()
  try {
    const result = await request<Verification>(base + '/' + detail.value.id + '/verifications', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), body: { claim_id: domain.id }
    })
    notice.value = result.state === 'verified' ? domain.domain + ' 已验证。'
      : result.state === 'expired' ? '域名挑战已过期，请重新添加该域名生成新的记录。'
      : '尚未查到匹配的 TXT 记录，请确认记录已生效后重试。'
    await refresh(false)
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}

function addOrigin() { originRows.value.push(blankOrigin()) }
function removeOrigin(index: number) {
  if (originRows.value.length > 1) originRows.value.splice(index, 1)
}
async function saveOrigins() {
  if (busy.value || !detail.value) return
  busy.value = true
  clearMessages()
  try {
    await request<Receipt>(base + '/' + detail.value.id + '/origins', {
      method: 'PUT', csrf: props.csrf, ifMatch: detail.value.revision, key: crypto.randomUUID(),
      body: { origins: originRows.value.map(originBody) }
    })
    notice.value = '源站列表已保存。'
    await refresh(false)
  } catch (err) {
    if (err instanceof RequestError && err.status === 412) error.value = '站点版本已变化，已刷新最新状态，请重新检查源站后保存。'
    else error.value = handle(err)
    if (err instanceof RequestError && err.status === 412) await refresh(false)
  } finally {
    busy.value = false
  }
}

async function copyChallenge() {
  const value = challenge.value?.value
  if (!value) return
  try {
    await navigator.clipboard.writeText(value)
    copied.value = true
  } catch {
    error.value = '无法访问剪贴板，请手动选择并复制验证值。'
  }
}
function dismissChallenge() { challenge.value = undefined; copied.value = false }

onMounted(() => void refresh())

onScopeDispose(() => {
  disposed = true
  stopReceiptPoll()
  listRequest?.abort()
  detailRequest?.abort()
})

</script>

<template>
  <section class="records panel cdn-sites" aria-label="CDN 站点">
    <div class="row between">
      <h2>站点与域名</h2>
      <button class="quiet" type="button" :disabled="loading || busy" @click="refresh()">刷新站点</button>
    </div>
    <p class="muted">编辑站点域名、源站与策略后，把不可变版本发布到运营已放置的区域节点。部署状态只按节点真实回执更新。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <div v-if="challenge" class="notice challenge-panel" role="status">
      <div class="row between">
        <b>域名 TXT 验证记录</b>
        <button class="quiet" type="button" @click="dismissChallenge">隐藏</button>
      </div>
      <div class="challenge-grid">
        <span>域名</span><code>{{ challenge.domain }}</code>
        <span>记录类型</span><code>{{ challenge.record_type }}</code>
        <span>主机记录</span><code>{{ challenge.record_name }}</code>
        <template v-if="challenge.value"><span>验证值</span><code>{{ challenge.value }}</code></template>
        <span>有效期至</span><code>{{ localTime(challenge.expires_at) }}</code>
      </div>
      <p class="muted">验证值只在本次响应中展示。刷新页面后不会再次返回；过期后请重新添加域名生成新挑战。</p>
      <button v-if="challenge.value" type="button" @click="copyChallenge">{{ copied ? '已复制验证值' : '复制验证值' }}</button>
    </div>

    <p v-if="loading && !sites.length" class="empty" role="status">正在读取 CDN 站点…</p>
    <p v-else-if="!sites.length && !cdnRights.length" class="empty">当前项目暂无可用 CDN 权益，请先购买 CDN 套餐。</p>

    <form v-if="cdnRights.length" class="site-create" @submit.prevent="createSite">
      <h3>新建站点</h3>
      <div class="form-grid">
        <label>CDN 权益
          <select v-model="createForm.entitlement_id" name="cdn_entitlement" required :disabled="busy">
            <option v-for="right in cdnRights" :key="right.id" :value="right.id">
              {{ right.id.slice(0, 8) }} · 至 {{ localTime(right.valid_until ?? null) }}
            </option>
          </select>
        </label>
        <label>站点域名
          <input v-model.trim="createForm.domain" name="cdn_domain" required maxlength="253" placeholder="www.example.com" :disabled="busy"/>
        </label>
        <label>回源协议
          <select v-model="createForm.scheme" name="cdn_scheme" :disabled="busy">
            <option value="http">HTTP</option><option value="https">HTTPS</option><option value="h3">HTTP/3 (QUIC)</option>
          </select>
        </label>
        <label>源站公网 IP
          <input v-model.trim="createForm.host" name="cdn_origin_host" required maxlength="253" placeholder="固定公网 IPv4 或 IPv6" :disabled="busy"/>
        </label>
        <label>回源 Host
          <input v-model.trim="createForm.host_header" name="cdn_origin_host_header" maxlength="253" placeholder="部署到节点时必填，例如 origin.example.com" :disabled="busy"/>
        </label>
        <label>回源端口
          <input v-model.number="createForm.port" name="cdn_origin_port" type="number" min="1" max="65535" required :disabled="busy"/>
        </label>
        <label v-if="createForm.scheme !== 'http'">源站证书主机名
          <input v-model.trim="createForm.tls_name" name="cdn_tls_name" required maxlength="253" placeholder="origin.example.com" :disabled="busy"/>
        </label>
      </div>
      <button type="submit" :disabled="busy || !createForm.entitlement_id || !createForm.domain || !createForm.host">创建站点</button>
    </form>

    <template v-if="sites.length">
      <table>
        <thead><tr><th>站点</th><th>状态</th><th>版本</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="site in sites" :key="site.id" :class="{ selected: site.id === selectedId }">
            <td data-label="站点"><div><b>{{ site.label || site.domain || '未命名站点' }}</b><code>{{ site.id }}</code></div></td>
            <td data-label="状态"><span class="tag" :class="site.state">{{ stateName(site.state) }}</span></td>
            <td data-label="版本">v{{ site.revision }}</td>
            <td data-label="操作"><button class="quiet" type="button" :disabled="busy" @click="selectSite(site.id)">
              {{ site.id === selectedId ? '正在编辑' : '管理' }}
            </button></td>
          </tr>
        </tbody>
      </table>
    </template>

    <div v-if="detail" class="site-detail" aria-label="站点配置">
      <div class="row between">
        <div><h3>{{ detail.label || detail.domain || '未命名站点' }}</h3><code>{{ detail.id }}</code></div>
        <span class="tag" :class="detail.state">{{ stateName(detail.state) }}</span>
      </div>
      <p v-if="detailLoading" class="muted" role="status">正在刷新站点配置…</p>

      <div v-if="deployment" class="deployment-summary" role="status">
        <div class="row" style="gap: 10px; margin-bottom: 10px; flex-wrap: wrap" aria-label="建站进度">
          <span class="tag" :class="detail.domains?.some(d => d.verified) ? 'verified' : 'pending'">1. 域名验证</span>
          <span class="tag" :class="deployment.placement_revision ? 'verified' : 'pending'">2. 证书与节点放置</span>
          <span class="tag" :class="detail.origins?.length ? 'verified' : 'pending'">3. 源站配置</span>
          <span class="tag" :class="deployment.state === 'verified' ? 'verified' : 'pending'">4. 节点发布</span>
        </div>
        <div class="row between">
          <b>节点部署状态</b>
          <span class="tag" :class="deployment.state">{{ deploymentStateName(deployment.state) }}</span>
        </div>
        <p class="muted">站点版本 v{{ deployment.site_revision }}<template v-if="deployment.placement_revision"> · 放置版本 v{{ deployment.placement_revision }}</template><template v-if="deployment.release_revision"> · 最新发布 v{{ deployment.release_revision }}</template></p>
        <p v-if="deployment.expires_at" class="muted">发布有效期至 {{ localTime(deployment.expires_at) }}</p>
        <p v-if="deployment.state === 'not_placed'" class="muted">等待运营人员在控制台选择节点、登记证书指纹并发布。</p>
        <p v-if="deployment.error_code" class="error">失败原因：{{ deploymentError(deployment.error_code) }}（{{ deployment.error_code }}）</p>
      </div>

      <form class="inline-form" @submit.prevent="saveSite">
        <h4>基本设置</h4>
        <div class="form-grid">
          <label>显示名称<input v-model.trim="label" name="cdn_label" maxlength="256" placeholder="例如 主站" :disabled="busy"/></label>
          <label class="check"><span><input v-model="enabled" name="cdn_enabled" type="checkbox" :disabled="busy"/> 启用站点</span></label>
        </div>
        <button type="submit" :disabled="busy">保存设置</button>
      </form>

      <div class="subsection">
        <h4>域名</h4>
        <p v-if="!detail.domains?.length" class="muted">尚未添加域名。</p>
        <table v-else>
          <thead><tr><th>域名</th><th>验证状态</th><th>挑战有效期</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="domain in detail.domains" :key="domain.id">
              <td data-label="域名"><code>{{ domain.domain }}</code></td>
              <td data-label="验证状态"><span class="tag" :class="domainState(domain)">{{ domainStates[domainState(domain)] }}</span></td>
              <td data-label="挑战有效期">{{ domain.verified ? localTime(domain.verified_at ?? null) : localTime(domain.expires_at) }}</td>
              <td data-label="操作"><button v-if="!domain.verified" class="quiet" type="button" :disabled="busy" @click="verifyDomain(domain)">验证域名</button>
                <span v-else>—</span></td>
            </tr>
          </tbody>
        </table>
        <form class="inline-form" @submit.prevent="addDomain">
          <div class="form-grid">
            <label>添加域名<input v-model.trim="newDomain" name="cdn_add_domain" maxlength="253" placeholder="另一域名" required :disabled="busy"/></label>
            <button type="submit" :disabled="busy || !newDomain">添加并生成 TXT</button>
          </div>
        </form>
      </div>

      <div class="subsection">
        <h4>源站</h4>
        <div v-for="(origin, index) in originRows" :key="index" class="origin-row">
          <label>协议<select v-model="origin.scheme" :disabled="busy"><option value="http">HTTP</option><option value="https">HTTPS</option><option value="h3">HTTP/3 (QUIC)</option></select></label>
          <label>源站公网 IP<input v-model.trim="origin.host" required maxlength="253" placeholder="固定公网 IPv4 或 IPv6" :disabled="busy"/></label>
          <label>回源 Host<input v-model.trim="origin.host_header" maxlength="253" placeholder="origin.example.com" :disabled="busy"/></label>
          <label>端口<input v-model.number="origin.port" type="number" min="1" max="65535" required :disabled="busy"/></label>
          <label>权重<input v-model.number="origin.weight" type="number" min="0" required :disabled="busy"/></label>
          <label v-if="origin.scheme !== 'http'">证书主机名<input v-model.trim="origin.tls_name" required maxlength="253" placeholder="origin.example.com" :disabled="busy"/></label>
          <button class="quiet danger" type="button" :disabled="busy || originRows.length === 1" @click="removeOrigin(index)">移除</button>
        </div>
        <div class="row between">
          <button class="quiet" type="button" :disabled="busy || originRows.length >= 8" @click="addOrigin">添加源站</button>
          <button type="button" :disabled="busy" @click="saveOrigins">保存源站</button>
        </div>
      </div>

      <div class="subsection">
        <div class="row between"><h4>配置版本</h4><span class="muted">共 {{ versions.length }} 个版本</span></div>
        <p v-if="!versions.length" class="muted">暂无版本记录。</p>
        <table v-else>
          <thead><tr><th>版本</th><th>状态</th><th>配置摘要</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="version in versions.slice().reverse()" :key="version.revision" :class="{ current: version.revision === detail.revision }">
              <td data-label="版本">v{{ version.revision }}</td>
              <td data-label="状态"><span class="tag">{{ versionStates[version.state] ?? version.state }}</span></td>
              <td data-label="配置摘要"><code :title="version.digest">{{ short(version.digest) }}</code></td>
              <td data-label="操作">
                <button v-if="version.revision === detail.revision" type="button" :disabled="busy" @click="publishCurrent">
                  {{ busy ? '处理中…' : '发布当前版本' }}
                </button>
                <button v-else class="quiet" type="button" :disabled="busy" @click="rollbackTo(version)">回滚到此版本</button>
              </td>
            </tr>
          </tbody>
        </table>
        <p v-if="releaseJob" class="muted small" role="status">任务 <code>{{ releaseJob.id }}</code> · {{ jobStates[releaseJob.state] ?? releaseJob.state }}<template v-if="releaseJob.error_code"> · {{ releaseJob.error_code }}</template></p>
        <p class="muted">回滚会从历史不可变快照生成更高版本并重新下发，不覆盖已有版本；节点的当前回执显示在上方。</p>
      </div>

      <CDNOperations v-if="detail" :key="'ops-' + detail.id" :project="project" :site-id="detail.id"
        :site-revision="detail.revision" :deployment-state="deployment?.state ?? 'not_placed'"
        :domains="detail.domains ?? []" :csrf="csrf" @expired="emit('expired')" @refreshed="refresh(false)"/>
    </div>
  </section>
</template>

<style scoped>
.cdn-sites h3, .cdn-sites h4 { margin: 0; line-height: 1.35; }
.cdn-sites h3 { font-size: 17px; }
.cdn-sites h4 { font-size: 15px; }
.site-create, .inline-form, .subsection { margin-top: 20px; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr)); gap: 14px; margin: 14px 0; align-items: end; }
.form-grid button { justify-self: start; }
.check span { display: flex; align-items: center; gap: 8px; min-height: 44px; }
.check input { width: 18px; height: 18px; min-height: 0; accent-color: var(--accent); }
.challenge-panel { margin-top: 16px; overflow-wrap: anywhere; }
.challenge-grid { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 14px; margin: 12px 0; }
.challenge-grid span { color: var(--muted); }
.challenge-panel > button { margin-top: 6px; padding-inline: 15px; }
.selected { background: var(--wash); }
.current { background: var(--success-bg); }
.site-detail { border-top: 1px solid var(--rule); margin-top: 22px; padding-top: 22px; }
.site-detail > .row h3 { overflow-wrap: anywhere; }
.deployment-summary { border: 1px solid var(--rule); border-radius: 8px; padding: 14px; margin: 18px 0; background: var(--sidebar); overflow-wrap: anywhere; }
.deployment-summary p { margin: 8px 0 0; }
.tag.not_placed, .tag.pending { color: var(--warning); background: var(--warning-bg); }
.tag.verified { color: var(--success); background: var(--success-bg); }
.tag.failed, .tag.expired { color: var(--danger); background: var(--danger-bg); }
.subtitle { color: var(--muted); }
.small { font-size: 13px; }
.subsection { border-top: 1px solid var(--rule); padding-top: 20px; }
.origin-row { display: grid; grid-template-columns: 100px minmax(150px, 1.2fr) minmax(150px, 1fr) 105px 105px minmax(145px, 1fr) auto; gap: 10px; align-items: end; margin: 12px 0; }
.origin-row button { justify-self: start; }
.danger { color: var(--danger); }
.form-grid button, .origin-row button, .inline-form > button { flex-shrink: 0; }
.error, .notice, .challenge-panel, .origin-row label { min-width: 0; }
@media (max-width: 980px) {
  .origin-row { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@media (max-width: 620px) {
  .origin-row { grid-template-columns: 1fr 1fr; }
  .origin-row label:first-child, .origin-row button { grid-column: 1 / -1; }
  .origin-row button { width: 100%; }
  .form-grid button, .inline-form > button { justify-self: stretch; width: 100%; }
  .challenge-grid { grid-template-columns: 1fr; }
  .challenge-grid span { margin-top: 4px; }
  .challenge-grid span:first-child { margin-top: 0; }
}
</style>
