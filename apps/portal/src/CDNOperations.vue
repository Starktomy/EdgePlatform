<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import type { WAFBinding, WAFPolicy } from '../../../packages/ui/waf'
import WAFRuleList from '../../../packages/ui/WAFRuleList.vue'
import WAFEvents from '../../../packages/ui/WAFEvents.vue'

type Domain = { id: string; domain: string; verified: boolean; expires_at: string; verified_at?: string }
type Certificate = {
  id: string
  sha256: string
  label?: string
  not_before: string
  not_after: string
  expires_at: string
  material_available?: boolean
}
type DNSConnection = { id: string; zone: string; provider: string; state: string }
type Region = { fault_domain: string; state: string; revision: string; verified: boolean; auto_renew: boolean; expires_at?: string }
type GeoRule = { region: string; line?: string; latitude?: number; longitude?: number }
type SteeringRecord = { type: 'A' | 'AAAA'; values: string[]; geo_rule?: GeoRule }
type SteeringClaim = {
  claim_id: string; domain: string; connection_id?: string; ttl_seconds?: number; state: string
  error_code?: string; checked_at?: string; applied_at?: string; desired: SteeringRecord[]; geo_rules?: GeoRule[]
}
type SteeringView = { site_id: string; ready_regions: string[]; generated_at: string; claims: SteeringClaim[] }
type Usage = { metric: string; unit: string; raw: string; billed: string; sampled_at: string }
type AccessLog = {
  request_id: string; status: number; method: string; path: string; delivered_bytes: string
  cache: string; duration_ms: number; sampled_at: string
}
type Job = { id: string; state: string; error_code?: string }
type ACMEOrder = { id: string; claim_id: string; connection_id: string; state: string; retry_at?: string; certificate_id?: string }

const props = defineProps<{
  project: string
  siteId: string
  siteRevision: string
  deploymentState: string
  domains: Domain[]
  csrf: string
}>()
const emit = defineEmits<{ expired: []; refreshed: [] }>()

const projectBase = '/api/v1/projects/' + encodeURIComponent(props.project)
const siteBase = projectBase + '/cdn/sites/' + encodeURIComponent(props.siteId)
const controller = new AbortController()
const { signal } = controller
let disposed = false

const policies = ref<WAFPolicy[]>([])
const binding = ref<WAFBinding>()
const selectedPolicy = ref('')
const wafMode = ref<'enforce' | 'observe'>('observe')
const certificates = ref<Certificate[]>([])
const connections = ref<DNSConnection[]>([])
const selectedClaim = ref('')
const selectedConnection = ref('')
const certificateOrder = ref<ACMEOrder>()
const regions = ref<Region[]>([])
const steering = ref<SteeringView>()
const steeringClaim = ref('')
const steeringConnection = ref('')
const steeringTTL = ref(300)
const geoRules = ref<GeoRule[]>([])
const dnsProvider = ref<'dnspod' | 'bunny' | 'cloudflare'>('dnspod')
const dnsZone = ref('')
const dnsToken = ref('')
const dnsForm = ref<HTMLDetailsElement>()
const prefetchPaths = ref('')
const prefetchJob = ref<Job>()
const loading = ref(true)
const busy = ref('')
const error = ref('')
const notice = ref('')

const verifiedDomains = computed(() => props.domains.filter(domain => domain.verified))
const canIssueACME = computed(() => verifiedDomains.value.length === 1 && !!selectedClaim.value)
const selectedPolicyView = computed(() => policies.value.find(policy => policy.id === selectedPolicy.value))
const steeringCurrent = computed(() => steering.value?.claims.find(claim => claim.claim_id === steeringClaim.value))
const eligibleDNS = computed(() => {
  const host = steeringCurrent.value?.domain
  return connections.value.filter(c => c.state === 'valid' && host && (host === c.zone || host.endsWith('.' + c.zone)))
})
const steeringProvider = computed(() => eligibleDNS.value.find(c => c.id === steeringConnection.value)?.provider)
const placementRegions = computed(() => [...new Set(regions.value.map(item => item.fault_domain).filter(Boolean))].sort())
const metricNames: Record<string, string> = {
  cdn_delivery: '交付流量',
  cdn_request: '请求数',
  cdn_bandwidth_sample: '带宽采样'
}
const regionStates: Record<string, string> = {
  healthy: '已生效', pending: '等待回执', failed: '失败', expired: '已过期', not_released: '尚未发布'
}
const steeringStates: Record<string, string> = {
  unconfigured: '未启用', pending: '等待同步', active: '自动调度中', degraded: '部分或全部区域不可用', failed: '同步失败', disabling: '正在停用'
}
const jobStates: Record<string, string> = { running: '进行中', completed: '已完成', failed: '失败' }

const usage = collection<Usage>(() => siteBase + '/analytics', () => emit('expired'))
const accessLogs = collection<AccessLog>(() => siteBase + '/access-logs', () => emit('expired'))

onScopeDispose(() => {
  disposed = true
  controller.abort()
})

function handle(err: unknown) {
  if (signal.aborted || disposed) return ''
  if (err instanceof RequestError && err.status === 401) {
    emit('expired')
    return ''
  }
  return message(err)
}

function short(value: string, size = 16) {
  return value.length > size ? value.slice(0, size) + '…' : value
}

function quantity(value: string, unit: string) {
  const amount = BigInt(value)
  if (unit === 'requests') return amount.toLocaleString('zh-CN') + ' 次'
  if (unit !== 'bytes' && unit !== 'bytes_per_second') return amount.toLocaleString('zh-CN') + ' ' + unit
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let scaled = amount
  let index = 0
  while (scaled >= 1024n && index < units.length - 1) {
    scaled = (scaled + 512n) / 1024n
    index++
  }
  return scaled.toLocaleString('zh-CN') + ' ' + units[index] + (unit === 'bytes_per_second' ? '/s' : '')
}

function clearMessages() {
  error.value = notice.value = ''
}

async function loadWAF() {
  const [policyList, current] = await Promise.all([
    pages<WAFPolicy>(projectBase + '/cdn/waf-policies', signal),
    request<WAFBinding>(siteBase + '/waf', { signal }).catch(err => {
      if (err instanceof RequestError && err.status === 404) return undefined
      throw err
    })
  ])
  if (signal.aborted) return
  policies.value = policyList
  binding.value = current
  if (current) {
    selectedPolicy.value = current.policy_id
    wafMode.value = current.mode === 'observe' ? 'observe' : 'enforce'
  } else if (!policyList.some(policy => policy.id === selectedPolicy.value)) {
    selectedPolicy.value = policyList[0]?.id ?? ''
    wafMode.value = policyList[0]?.mode ?? 'observe'
  }
}

function choosePolicy(value: string) {
  selectedPolicy.value = value
  wafMode.value = binding.value?.policy_id === value ? binding.value.mode : selectedPolicyView.value?.mode ?? 'observe'
}

async function loadCertificates() {
  const [siteCertificates, dnsConnections] = await Promise.all([
    pages<Certificate>(siteBase + '/certificates', signal),
    pages<DNSConnection>(projectBase + '/cdn/dns/connections', signal)
  ])
  if (signal.aborted) return
  certificates.value = siteCertificates
  connections.value = dnsConnections
  if (!verifiedDomains.value.some(domain => domain.id === selectedClaim.value)) {
    selectedClaim.value = verifiedDomains.value[0]?.id ?? ''
  }
  if (!dnsConnections.some(connection => connection.id === selectedConnection.value)) {
    selectedConnection.value = dnsConnections[0]?.id ?? ''
  }
  if (!steeringConnection.value) steeringConnection.value = eligibleDNS.value[0]?.id ?? ''
}

async function loadRegions() {
  const items = await pages<Region>(siteBase + '/regions', signal)
  if (!signal.aborted) regions.value = items
}

async function loadSteering() {
  const view = await request<SteeringView>(siteBase + '/steering', { signal })
  if (signal.aborted) return
  steering.value = view
  const current = view.claims.find(claim => claim.claim_id === steeringClaim.value) ?? view.claims[0]
  steeringClaim.value = current?.claim_id ?? ''
  selectSteeringClaim()
}

async function refresh() {
  if (loading.value === false) clearMessages()
  const results = await Promise.allSettled([loadWAF(), loadCertificates(), loadRegions(), loadSteering()])
  if (signal.aborted || disposed) return
  const failed = results.find(result => result.status === 'rejected')
  if (failed?.status === 'rejected') error.value = handle(failed.reason)
  loading.value = false
}

async function saveWAF() {
  if (busy.value || !selectedPolicy.value) return
  busy.value = 'waf'
  clearMessages()
  try {
    const saved = await request<WAFBinding>(siteBase + '/waf', {
      method: 'PUT', csrf: props.csrf, key: crypto.randomUUID(), ifMatch: props.siteRevision, signal,
      body: { policy_id: selectedPolicy.value, mode: wafMode.value }
    })
    if (signal.aborted) return
    binding.value = saved
    selectedPolicy.value = saved.policy_id
    notice.value = 'WAF 配置已保存为版本 v' + saved.revision + '，发布后生效。'
    emit('refreshed')
  } catch (err) {
    if (err instanceof RequestError && err.status === 412) {
      error.value = '站点版本已变化，正在刷新 WAF 配置，请确认后重试。'
      await loadWAF().catch(() => undefined)
      emit('refreshed')
    } else {
      error.value = handle(err)
    }
  } finally {
    if (!signal.aborted) busy.value = ''
  }
}

async function issueCertificate() {
  if (busy.value || !canIssueACME.value) return
  busy.value = 'certificate'
  clearErrors()
  const body: { claim_id: string; method: 'acme'; connection_id?: string } = {
    claim_id: selectedClaim.value, method: 'acme'
  }
  if (selectedConnection.value) body.connection_id = selectedConnection.value
  try {
    const order = await request<ACMEOrder>(siteBase + '/certificates', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal, body
    })
    if (signal.aborted) return
    certificateOrder.value = order
    notice.value = '证书申请已提交（' + order.state + '），签发后会自动发布到站点节点。'
    await loadCertificates()
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) busy.value = ''
  }
}

function clearErrors() { error.value = notice.value = '' }

async function submitPrefetch() {
  if (busy.value) return
  const paths = prefetchPaths.value.split(/\r?\n/).map(path => path.trim()).filter(Boolean)
  if (!paths.length) {
    clearErrors()
    error.value = '请至少填写一个以 / 开头的预热路径。'
    return
  }
  if (props.deploymentState !== 'verified') {
    clearErrors()
    error.value = '请先发布当前站点版本并等待全部节点回执。'
    return
  }
  busy.value = 'prefetch'
  clearErrors()
  try {
    const job = await request<Job>(siteBase + '/prefetches', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal, body: { paths }
    })
    if (signal.aborted) return
    prefetchJob.value = job
    prefetchPaths.value = ''
    notice.value = '预热任务已提交，等待各区域节点回执。'
    await loadRegions()
    emit('refreshed')
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) busy.value = ''
  }
}

function selectSteeringClaim() {
  const current = steering.value?.claims.find(claim => claim.claim_id === steeringClaim.value)
  steeringConnection.value = current?.connection_id ?? eligibleDNS.value[0]?.id ?? ''
  steeringTTL.value = current?.ttl_seconds || 300
  geoRules.value = (current?.geo_rules ?? []).map(rule => ({ ...rule }))
}

async function createDNSConnection() {
  if (busy.value || !dnsZone.value || !dnsToken.value) return
  busy.value = 'dns'
  clearMessages()
  try {
    const connection = await request<DNSConnection>(projectBase + '/cdn/dns/connections', {
      method: 'POST', csrf: props.csrf, signal,
      body: { zone: dnsZone.value.trim(), provider: dnsProvider.value, credentials: { token: dnsToken.value.trim() } }
    })
    if (signal.aborted) return
    if (!connections.value.some(item => item.id === connection.id)) connections.value.push(connection)
    if (!steeringCurrent.value?.connection_id && eligibleDNS.value.some(item => item.id === connection.id)) {
      steeringConnection.value = connection.id
      geoRules.value = []
    }
    const host = verifiedDomains.value.find(item => item.id === selectedClaim.value)?.domain
    if (host === connection.zone || host?.endsWith('.' + connection.zone)) selectedConnection.value = connection.id
    dnsZone.value = ''
    if (dnsForm.value) dnsForm.value.open = false
    notice.value = 'DNS 连接已验证，可以用于域名调度和证书签发。'
  } catch (err) {
    if (!signal.aborted) error.value = handle(err)
  } finally {
    dnsToken.value = ''
    if (!signal.aborted) busy.value = ''
  }
}

function addGeoRule() {
  const region = placementRegions.value.find(name => !geoRules.value.some(rule => rule.region === name))
  geoRules.value.push({ region: region ?? placementRegions.value[0] ?? '' })
}

function geoLabel(rule?: GeoRule) {
  if (!rule) return '默认'
  return rule.region + ' · ' + (rule.line ?? (rule.latitude + '°, ' + rule.longitude + '°'))
}

async function configureSteering() {
  const claim = steeringClaim.value
  if (busy.value || !claim || !steeringProvider.value) return
  const rules = geoRules.value.map(rule => steeringProvider.value === 'dnspod'
    ? { region: rule.region, line: rule.line?.trim() }
    : { region: rule.region, latitude: Number(rule.latitude), longitude: Number(rule.longitude) })
  const selectors = rules.map(rule => 'line' in rule ? rule.line?.toLowerCase() : [rule.latitude, rule.longitude].join(','))
  if (new Set(selectors).size !== selectors.length) {
    error.value = '线路名称或地理坐标重复，请为每条规则设置不同的值。'
    return
  }
  busy.value = 'steering'
  clearErrors()
  try {
    await request(siteBase + '/steering/' + claim, {
      method: 'PUT', csrf: props.csrf, ifMatch: '*', signal,
      body: { connection_id: steeringConnection.value, ttl_seconds: Number(steeringTTL.value), geo_rules: rules }
    })
    if (signal.aborted) return
    notice.value = '自动调度已保存，后台会按健康节点更新 A 与 AAAA 记录。'
    await loadSteering()
  } catch (err) { if (!signal.aborted) error.value = handle(err) }
  finally { if (!signal.aborted) busy.value = '' }
}

async function reconcileSteering() {
  const claim = steeringClaim.value
  if (busy.value || !claim) return
  busy.value = 'steering'
  clearErrors()
  try {
    await request(siteBase + '/steering/' + claim + '/reconcile', {
      method: 'POST', csrf: props.csrf, signal, body: {}
    })
    if (signal.aborted) return
    notice.value = 'DNS 调度已按当前健康节点核对。'
    await loadSteering()
  } catch (err) { if (!signal.aborted) error.value = handle(err) }
  finally { if (!signal.aborted) busy.value = '' }
}

async function disableSteering() {
  const claim = steeringClaim.value
  if (busy.value || !claim || !confirm('停用后会删除此域名由 Edge 管理的 A 与 AAAA 记录。')) return
  busy.value = 'steering'
  clearErrors()
  try {
    await request(siteBase + '/steering/' + claim, { method: 'DELETE', csrf: props.csrf, signal })
    if (signal.aborted) return
    notice.value = '自动调度已停用，托管地址记录已清理。'
    await loadSteering()
  } catch (err) { if (!signal.aborted) error.value = handle(err) }
  finally { if (!signal.aborted) busy.value = '' }
}

async function refreshAll() {
  clearMessages()
  loading.value = true
  await Promise.all([refresh(), usage.refresh(), accessLogs.refresh()])
}

watch(() => props.siteRevision, () => {
  if (!loading.value) void loadWAF().catch(err => { error.value = handle(err) })
})
watch(verifiedDomains, domains => {
  if (!domains.some(domain => domain.id === selectedClaim.value)) selectedClaim.value = domains[0]?.id ?? ''
})
watch(() => props.deploymentState, state => {
  if (!prefetchJob.value || prefetchJob.value.state !== 'running') return
  if (state === 'verified') prefetchJob.value = { ...prefetchJob.value, state: 'completed' }
  else if (state === 'failed' || state === 'expired') prefetchJob.value = { ...prefetchJob.value, state: 'failed' }
})

onMounted(() => { void refresh() })
</script>

<template>
  <section class="cdn-operations" aria-label="CDN 运行管理">
    <div class="row between">
      <h4>运行与策略</h4>
      <button class="quiet" type="button" :disabled="loading || !!busy" @click="refreshAll">刷新运行数据</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <p v-if="loading" class="muted" role="status">正在读取 WAF、证书与区域状态…</p>

    <div v-else class="operations-grid">
      <section class="operation-section">
        <div class="row between">
          <h4>WAF 防护</h4>
          <span class="muted">{{ binding ? '已绑定 · 站点版本 v' + binding.revision : '未绑定策略' }}</span>
        </div>
        <p v-if="!policies.length" class="muted">暂无可用 WAF 模板，请先由运营人员创建策略。</p>
        <form v-else class="form-grid" @submit.prevent="saveWAF">
          <label>策略模板
            <select :value="selectedPolicy" @change="choosePolicy(($event.target as HTMLSelectElement).value)" name="cdn_waf_policy" required :disabled="!!busy">
              <option value="" disabled>选择 WAF 模板</option>
              <option v-for="policy in policies" :key="policy.id" :value="policy.id">
                {{ policy.name }} · v{{ policy.revision }}
              </option>
            </select>
          </label>
          <label>执行模式
            <select v-model="wafMode" name="cdn_waf_mode" :disabled="!!busy">
              <option value="enforce">执行规则动作</option>
              <option value="observe">仅记录</option>
            </select>
          </label>
          <button type="submit" :disabled="!!busy || !selectedPolicy">保存 WAF</button>
        </form>
        <p v-if="selectedPolicyView" class="muted small">模板 {{ selectedPolicyView.name }} 包含 {{ selectedPolicyView.rules.length }} 条规则。保存后产生新站点版本，发布后生效。</p>
        <WAFRuleList v-if="selectedPolicyView" :rules="selectedPolicyView.rules" :mode="wafMode" />
        <WAFEvents :site-base="siteBase" :policies="policies" @expired="emit('expired')" />
      </section>

      <section class="operation-section">
        <div class="row between">
          <h4>证书</h4>
          <span class="muted">{{ certificates.length }} 张可用证书</span>
        </div>
        <p v-if="!certificates.length" class="muted">尚未关联证书。</p>
        <table v-else>
          <thead><tr><th>证书</th><th>有效期</th><th>来源</th></tr></thead>
          <tbody>
            <tr v-for="cert in certificates" :key="cert.id">
              <td data-label="证书"><code :title="cert.sha256">{{ short(cert.sha256, 16) }}</code><span v-if="cert.label" class="subline">{{ cert.label }}</span></td>
              <td data-label="有效期">{{ localTime(cert.not_before) }} 至 {{ localTime(cert.not_after) }}</td>
              <td data-label="来源">{{ cert.material_available ? '平台托管' : '节点预置' }}</td>
            </tr>
          </tbody>
        </table>
        <form class="form-grid" @submit.prevent="issueCertificate">
          <label>已验证域名
            <select v-model="selectedClaim" name="cdn_certificate_claim" :disabled="!!busy || verifiedDomains.length !== 1">
              <option value="" disabled>{{ verifiedDomains.length === 1 ? '选择域名' : '仅有一个已验证域名时可自动签发' }}</option>
              <option v-for="domain in verifiedDomains" :key="domain.id" :value="domain.id">{{ domain.domain }}</option>
            </select>
          </label>
          <label>DNS 连接
            <select v-model="selectedConnection" name="cdn_certificate_connection" :disabled="!!busy || !connections.length">
              <option value="">自动匹配区域</option>
              <option v-for="connection in connections" :key="connection.id" :value="connection.id">
                {{ connection.zone }} · {{ connection.provider }}
              </option>
            </select>
          </label>
          <button type="submit" :disabled="!!busy || !canIssueACME">申请 ACME 证书</button>
        </form>
        <p v-if="certificateOrder" class="muted small" role="status">申请 {{ short(certificateOrder.id) }} · {{ certificateOrder.state }}</p>
      </section>

      <section class="operation-section">
        <h4>缓存预热</h4>
        <p class="muted">提交后生成独立任务并等待各区域节点回执；当前离线区域会保持待确认。</p>
        <form @submit.prevent="submitPrefetch">
          <label>预热路径（每行一个）
            <textarea v-model="prefetchPaths" name="cdn_prefetch_paths" rows="3" maxlength="16384" placeholder="/assets/app.js" :disabled="!!busy"></textarea>
          </label>
          <div class="row between">
            <span class="muted small">{{ deploymentState === 'verified' ? '当前版本已由全部节点确认' : '等待当前版本完成节点回执' }}</span>
            <button type="submit" :disabled="!!busy || deploymentState !== 'verified'">{{ busy === 'prefetch' ? '提交中…' : '提交预热' }}</button>
          </div>
        </form>
        <p v-if="prefetchJob" class="muted small" role="status">任务 <code>{{ prefetchJob.id }}</code> · {{ jobStates[prefetchJob.state] ?? prefetchJob.state }}<template v-if="prefetchJob.error_code"> · {{ prefetchJob.error_code }}</template></p>
      </section>

      <section class="operation-section">
        <div class="row between">
          <h4>区域部署</h4>
          <span class="muted">{{ regions.length }} 个区域副本</span>
        </div>
        <p v-if="!regions.length" class="muted">站点尚未放置到区域节点。</p>
        <table v-else>
          <thead><tr><th>故障域</th><th>状态</th><th>发布版本</th><th>有效期</th></tr></thead>
          <tbody>
            <tr v-for="(region, index) in regions" :key="region.fault_domain + '-' + index">
              <td data-label="故障域"><code>{{ region.fault_domain }}</code></td>
              <td data-label="状态"><span class="tag" :class="region.state">{{ regionStates[region.state] ?? region.state }}</span></td>
              <td data-label="发布版本">v{{ region.revision }}</td>
              <td data-label="有效期">{{ region.expires_at ? localTime(region.expires_at) : '—' }}</td>
            </tr>
          </tbody>
        </table>
      </section>

      <section class="operation-section">
        <div class="row between">
          <h4>多区域 DNS 调度</h4>
          <span class="muted">{{ steering?.ready_regions.length ?? 0 }} 个健康区域</span>
        </div>
        <p class="muted small">启用后，Edge 会接管所选域名默认线路和指定区域的 A、AAAA 记录，只发布已确认上线的健康节点。</p>
        <details ref="dnsForm" class="dns-form" @toggle="!dnsForm?.open && (dnsToken = '')">
          <summary>新增 DNS 连接</summary>
          <form class="form-grid" autocomplete="off" @submit.prevent="createDNSConnection">
            <label>服务商
              <select v-model="dnsProvider" name="dns_provider" :disabled="!!busy" @change="dnsToken = ''">
                <option value="dnspod">DNSPod 国际版</option>
                <option value="bunny">Bunny DNS</option>
                <option value="cloudflare">Cloudflare</option>
              </select>
            </label>
            <label>托管区域
              <input v-model.trim="dnsZone" name="dns_zone" placeholder="example.com" maxlength="253" required :disabled="!!busy" />
            </label>
            <label>{{ dnsProvider === 'dnspod' ? '登录令牌（ID,Token）' : dnsProvider === 'bunny' ? 'AccessKey' : 'API Token' }}
              <input v-model="dnsToken" name="dns_credential" type="password" autocomplete="new-password"
                :pattern="dnsProvider === 'dnspod' ? '[0-9]+,[^,]+' : undefined" maxlength="459" required :disabled="!!busy" />
            </label>
            <button type="submit" :disabled="!!busy">{{ busy === 'dns' ? '验证中…' : '验证并保存' }}</button>
          </form>
          <p class="muted small">请使用仅授权此区域的凭据。保存时验证区域读取权限，发布和 ACME 验证还需要记录写入权限。</p>
        </details>
        <p v-if="!steering?.claims.length" class="muted">请先验证至少一个域名。</p>
        <template v-else>
          <form class="form-grid" @submit.prevent="configureSteering">
            <label>域名
              <select v-model="steeringClaim" name="steering_claim" :disabled="!!busy" @change="selectSteeringClaim">
                <option v-for="claim in steering.claims" :key="claim.claim_id" :value="claim.claim_id">{{ claim.domain }}</option>
              </select>
            </label>
            <label>DNS 连接
              <select v-model="steeringConnection" name="steering_connection" :disabled="!!busy || !eligibleDNS.length || !!steeringCurrent?.connection_id" @change="geoRules = []">
                <option value="" disabled>{{ eligibleDNS.length ? '选择 DNS 连接' : '请添加匹配此域名的连接' }}</option>
                <option v-for="connection in eligibleDNS" :key="connection.id" :value="connection.id">{{ connection.zone }} · {{ connection.provider }}</option>
              </select>
            </label>
            <label>记录 TTL（秒）
              <input v-model.number="steeringTTL" type="number" min="30" max="86400" required :disabled="!!busy"/>
            </label>
            <div v-if="steeringProvider === 'dnspod' || steeringProvider === 'bunny'" class="geo-rules">
              <div class="row between">
                <b>GeoDNS 区域规则</b>
                <button type="button" class="quiet" :disabled="!!busy || geoRules.length >= 16 || !placementRegions.length" @click="addGeoRule">添加区域规则</button>
              </div>
              <p v-if="!placementRegions.length" class="muted small">部署站点副本后可选择对应区域。</p>
              <p v-else-if="steeringProvider === 'dnspod'" class="muted small">填写 DNSPod 支持的非默认线路名。区域离线时撤回该线路，保留默认线路。</p>
              <p v-else class="muted small">填写机房经纬度，Bunny 按距离选择健康节点。某个地址族没有可用位置时，将使用该地址族的健康地址。</p>
              <div v-for="(rule, index) in geoRules" :key="index" class="form-grid geo-rule">
                <label>站点区域
                  <select v-model="rule.region" name="geo_region" required :disabled="!!busy">
                    <option v-for="region in placementRegions" :key="region" :value="region">{{ region }}</option>
                    <option v-if="rule.region && !placementRegions.includes(rule.region)" :value="rule.region" disabled>{{ rule.region }}（已移除）</option>
                  </select>
                </label>
                <label v-if="steeringProvider === 'dnspod'">DNSPod 线路
                  <input v-model.trim="rule.line" name="geo_line" maxlength="96" required :disabled="!!busy" />
                </label>
                <template v-else>
                  <label>纬度
                    <input v-model.number="rule.latitude" name="geo_latitude" type="number" step="0.000001" min="-90" max="90" required :disabled="!!busy" />
                  </label>
                  <label>经度
                    <input v-model.number="rule.longitude" name="geo_longitude" type="number" step="0.000001" min="-180" max="180" required :disabled="!!busy" />
                  </label>
                </template>
                <button type="button" class="quiet danger" :disabled="!!busy" @click="geoRules.splice(index, 1)">移除规则</button>
              </div>
            </div>
            <button type="submit" :disabled="!!busy || !steeringProvider || steeringCurrent?.state === 'disabling'">{{ steeringCurrent?.connection_id ? '更新调度' : '启用调度' }}</button>
          </form>
          <div v-if="steeringCurrent" class="steering-state">
            <span>状态：<b>{{ steeringStates[steeringCurrent.state] ?? steeringCurrent.state }}</b></span>
            <span v-if="steeringCurrent.error_code">错误：<code>{{ steeringCurrent.error_code }}</code></span>
            <span v-for="record in steeringCurrent.desired" :key="geoLabel(record.geo_rule) + record.type">{{ geoLabel(record.geo_rule) }} <code>{{ record.type }}</code> {{ record.values.join(', ') }}</span>
          </div>
          <div v-if="steeringCurrent?.connection_id" class="row">
            <button class="quiet" type="button" :disabled="!!busy" @click="reconcileSteering">立即核对健康节点</button>
            <button class="quiet danger" type="button" :disabled="!!busy" @click="disableSteering">停用并清理记录</button>
          </div>
          <p class="muted small">健康区域：{{ steering.ready_regions.length ? steering.ready_regions.join('、') : '当前没有满足发布和在线会话条件的节点' }}</p>
        </template>
      </section>

      <section class="operation-section">
        <div class="row between">
          <h4>用量统计</h4>
          <button class="quiet" type="button" :disabled="usage.loading" @click="usage.refresh">刷新统计</button>
        </div>
        <p v-if="usage.error" class="error" role="alert">{{ usage.error }}</p>
        <p v-else-if="usage.loading" class="muted">正在读取用量记录…</p>
        <p v-else-if="!usage.items.length" class="muted">暂无站点计量记录。</p>
        <table v-else>
          <thead><tr><th>指标</th><th>原始量</th><th>计费量</th><th>采样时间</th></tr></thead>
          <tbody>
            <tr v-for="item in usage.items" :key="item.metric + item.sampled_at">
              <td data-label="指标">{{ metricNames[item.metric] ?? item.metric }}</td>
              <td data-label="原始量">{{ quantity(item.raw, item.unit) }}</td>
              <td data-label="计费量">{{ quantity(item.billed, item.unit) }}</td>
              <td data-label="采样时间">{{ localTime(item.sampled_at) }}</td>
            </tr>
          </tbody>
        </table>
        <div class="pager row" v-if="usage.hasPrevious || usage.hasNext">
          <button class="quiet" :disabled="usage.loading || !usage.hasPrevious" @click="usage.previous">上一页</button>
          <span>第 {{ usage.page }} 页</span>
          <button class="quiet" :disabled="usage.loading || !usage.hasNext" @click="usage.next">下一页</button>
        </div>
      </section>

      <section class="operation-section">
        <div class="row between">
          <h4>访问记录</h4>
          <button class="quiet" type="button" :disabled="accessLogs.loading" @click="accessLogs.refresh">刷新记录</button>
        </div>
        <p v-if="accessLogs.error" class="error" role="alert">{{ accessLogs.error }}</p>
        <p v-else-if="accessLogs.loading" class="muted">正在读取访问记录…</p>
        <p v-else-if="!accessLogs.items.length" class="muted">暂无访问记录。</p>
        <table v-else>
          <thead><tr><th>时间</th><th>请求</th><th>结果</th><th>缓存</th><th>交付</th><th>耗时</th></tr></thead>
          <tbody>
            <tr v-for="item in accessLogs.items" :key="item.request_id + item.sampled_at">
              <td data-label="时间">{{ localTime(item.sampled_at) }}</td>
              <td data-label="请求"><code>{{ item.method }} {{ item.path }}</code><small class="muted" :title="item.request_id">{{ short(item.request_id, 14) }}</small></td>
              <td data-label="结果"><span class="tag">{{ item.status }}</span></td>
              <td data-label="缓存">{{ item.cache }}</td>
              <td data-label="交付">{{ quantity(item.delivered_bytes, 'bytes') }}</td>
              <td data-label="耗时">{{ item.duration_ms }} ms</td>
            </tr>
          </tbody>
        </table>
        <div class="pager row" v-if="accessLogs.hasPrevious || accessLogs.hasNext">
          <button class="quiet" :disabled="accessLogs.loading || !accessLogs.hasPrevious" @click="accessLogs.previous">上一页</button>
          <span>第 {{ accessLogs.page }} 页</span>
          <button class="quiet" :disabled="accessLogs.loading || !accessLogs.hasNext" @click="accessLogs.next">下一页</button>
        </div>
      </section>
    </div>
  </section>
</template>

<style scoped>
.cdn-operations { border-top: 1px solid var(--rule); margin-top: 22px; padding-top: 20px; }
.cdn-operations h4 { margin: 0; font-size: 15px; line-height: 1.35; }
.cdn-operations > .error, .cdn-operations > .notice { margin-top: 12px; }
.operations-grid { display: grid; gap: 0; margin-top: 12px; }
.operation-section { border-top: 1px solid var(--rule); padding: 18px 0; min-width: 0; }
.operation-section:first-child { border-top: 0; padding-top: 4px; }
.operation-section:last-child { padding-bottom: 0; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr)); gap: 12px; align-items: end; margin: 12px 0; }
.form-grid button { justify-self: start; }
.subline { display: block; color: var(--muted); margin-top: 2px; }
.small { font-size: 13px; }
textarea { min-height: 78px; resize: vertical; }
.pager { justify-content: center; margin-top: 12px; }
.dns-form { padding: 10px 0; }
.dns-form summary { cursor: pointer; font-weight: 600; }
.geo-rules { grid-column: 1 / -1; padding-top: 12px; border-top: 1px solid var(--rule); }
.geo-rule { grid-template-columns: repeat(auto-fit, minmax(min(145px, 100%), 1fr)); }
.steering-state { overflow-wrap: anywhere; display: flex; flex-wrap: wrap; gap: 10px 18px; margin: 12px 0; padding: 10px 12px; background: var(--wash); }
.danger { color: var(--danger); }
.tag.healthy { color: var(--success); background: var(--success-bg); }
.tag.pending, .tag.not_released { color: var(--warning); background: var(--warning-bg); }
.tag.failed, .tag.expired { color: var(--danger); background: var(--danger-bg); }
td, td code { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
@media (max-width: 560px) {
  .form-grid button { justify-self: stretch; width: 100%; }
}
</style>
