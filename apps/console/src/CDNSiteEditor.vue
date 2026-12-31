<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { pages, request, RequestError } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import type { WAFBinding, WAFPolicy } from '../../../packages/ui/waf'
import WAFRuleList from '../../../packages/ui/WAFRuleList.vue'
import CDNChallenge from './CDNChallenge.vue'
import CDNCacheJobs from './CDNCacheJobs.vue'
import CDNDistribution from './CDNDistribution.vue'
import CDNDeployment from './CDNDeployment.vue'
import CDNInsights from './CDNInsights.vue'
import CDNVersions from './CDNVersions.vue'
import { cdnBase, siteActions, type Challenge, type Origin, type Site } from './cdn'

const props = defineProps<{ site: Site; csrf: string; notice: string }>()
const emit = defineEmits<{ expired: []; changed: [notice: string]; close: [] }>()
const { base, signal, busy, error, write, failure } = siteActions(props.site, props.csrf, () => emit('expired'))
const tabs = { settings: '基本配置', origins: '回源设置', waf: '站点防护', cache: '缓存任务', versions: '版本管理', distribution: '集群部署', deployment: '节点部署', insights: '统计与日志' }
const tab = ref<keyof typeof tabs>('settings')
const title = computed(() => props.site.label || props.site.domain || props.site.id)
const label = ref('')
const enabled = ref(false)
const origins = ref<Origin[]>([])
const policies = ref<WAFPolicy[]>([])
const binding = ref<WAFBinding>()
const domainName = ref('')
const challenge = ref<Challenge>()
const domainNote = ref('')
async function addDomain() {
  if (!domainName.value) return
  const result = await write<Challenge>('/domains', 'POST', { domain: domainName.value })
  if (!result) return
  challenge.value = result
  domainName.value = domainNote.value = ''
  emit('changed', '')
}
async function verify(id: string) {
  const result = await write<{ verified: boolean; state: string }>('/verifications', 'POST', { claim_id: id })
  if (!result) return
  if (result.state === 'pending') {
    domainNote.value = '尚未查到匹配的 TXT 记录，请检查 DNS 或稍后重试。'
    return
  }
  if (id === challenge.value?.claim_id) challenge.value = undefined
  domainNote.value = result.verified ? '验证通过，请核对站点配置并发布。' : '验证已过期，请重新添加域名。'
  emit('changed', '')
}
const policyID = ref('')
const policy = computed(() => policies.value.find(p => p.id === policyID.value))
const mode = ref<'observe' | 'enforce'>('observe')
const loading = ref(false)
const modal = ref<HTMLDialogElement>()
const confirming = ref(false)
const success = '配置已保存。请在“版本管理”核对并发布，节点收到配置后才会生效。'

const original = shallowRef(props.site)
const dirty = computed(() => {
  if (tab.value === 'settings') return label.value !== (original.value.label ?? '') || enabled.value !== original.value.enabled
  if (tab.value === 'origins') return JSON.stringify(origins.value) !== JSON.stringify(original.value.origins ?? [])
  if (tab.value === 'waf') return policyID.value !== (binding.value?.policy_id ?? '') || mode.value !== (binding.value?.mode ?? 'observe')
  return false
})
const stale = computed(() => original.value.revision !== props.site.revision)
let savedRevision = ''
function resetDraft() {
  original.value = props.site
  label.value = props.site.label ?? ''
  enabled.value = props.site.enabled
  origins.value = (props.site.origins ?? []).map(item => ({ ...item }))
  policyID.value = binding.value?.policy_id ?? ''
  mode.value = binding.value?.mode ?? 'observe'
}
resetDraft()
watch(() => props.site.revision, revision => {
  if (dirty.value && savedRevision !== revision) return
  resetDraft()
  if (tab.value === 'waf') void loadWAF()
})
function discard() {
  if (busy.value || (dirty.value && !window.confirm('此页有未保存的修改，确定放弃吗？'))) return false
  resetDraft()
  return true
}
function review() {
  if (stale.value) return
  confirming.value = true
  error.value = ''
  modal.value?.showModal()
}
async function loadWAF() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const [list, current] = await Promise.all([
      pages<WAFPolicy>(cdnBase + '/waf-templates', signal),
      request<WAFBinding>(base + '/waf', { signal }).catch(err => {
        if (err instanceof RequestError && err.status === 404) return undefined
        throw err
      })
    ])
    if (signal.aborted) return
    policies.value = list.filter(p => !p.project_id || p.project_id === props.site.project_id)
    binding.value = current
    policyID.value = current?.policy_id ?? ''
    mode.value = current?.mode ?? 'observe'
  } catch (err) { failure(err) }
  finally { loading.value = false }
}
function switchTab(next: typeof tab.value) {
  if (tab.value === next || !discard()) return
  tab.value = next
  error.value = ''
  if (next === 'waf') void loadWAF()
}
async function save() {
  if (busy.value || stale.value) return
  const revision = props.site.revision
  let result: { revision: string } | undefined
  if (tab.value === 'settings') {
    result = await write('', 'PATCH', { label: label.value, enabled: enabled.value }, revision)
  } else if (tab.value === 'origins') {
    result = await write('/origins', 'PUT', { origins: origins.value.map(origin => ({
      ...origin, tls_name: origin.scheme === 'http' ? undefined : origin.tls_name
    })) }, revision)
  } else if (tab.value === 'waf' && policy.value) {
    result = await write('/waf', 'PUT', { policy_id: policyID.value, mode: mode.value }, revision)
  }
  if (result) {
    savedRevision = result.revision
    if (savedRevision === revision) resetDraft()
    modal.value?.close()
    emit('changed', success)
  }
}
</script>

<template>
  <section class="site-editor" aria-label="站点详情">
    <div class="row between site-heading">
      <h1>{{ title }} <span class="tag">v{{ site.revision }}</span></h1>
      <div class="row">
        <button class="quiet" :disabled="busy || loading" @click="emit('changed', '')">刷新配置</button>
        <button class="quiet" :disabled="busy" @click="discard() && emit('close')">关闭详情</button>
      </div>
    </div>
    <p class="muted">{{ site.domain }} · {{ !site.enabled ? '已停用' : site.state === 'pending_domain' ? '待验证域名' : '已启用' }}</p>
    <details class="identity"><summary>站点与归属信息</summary>
      <p>站点 <code>{{ site.id }}</code></p>
      <p>项目 <code>{{ site.project_id }}</code></p>
      <p>权益 <code>{{ site.entitlement_id }}</code></p>
    </details>
    <p v-if="notice" role="status" class="notice">{{ notice }}</p>
    <div class="ops-tabs">
      <button v-for="(value, key) in tabs" :key :aria-pressed="tab === key" :disabled="busy || loading" @click="switchTab(key)">{{ value }}</button>
    </div>
    <p v-if="error && !confirming" class="error" role="alert">{{ error }}</p>
    <p v-if="stale" role="alert" class="error">站点版本已变更。当前草稿基于 v{{ original.revision }}，请核对后重新编辑。</p>
    <div v-if="dirty" class="row between">
      <span class="muted">此页有未保存的修改</span>
      <button class="quiet" :disabled="busy" @click="discard() && tab === 'waf' && loadWAF()">放弃修改</button>
    </div>
    <section v-if="tab === 'settings'" class="panel records">
      <h2>基本配置</h2>
      <form class="ops-fields" @submit.prevent="enabled === site.enabled ? save() : review()">
        <label>站点名称<input v-model.trim="label" :disabled="busy" maxlength="256" :placeholder="site.domain"/></label>
        <label>启用状态<select v-model="enabled" :disabled="busy"><option :value="true">启用</option><option :value="false">停用</option></select></label>
        <button :disabled="busy || stale || !dirty">保存站点</button>
      </form>
      <h3>域名验证</h3>
      <form class="ops-filter" @submit.prevent="addDomain">
        <label>新增或重新验证域名<input v-model.trim="domainName" maxlength="253" :disabled="busy" required placeholder="static.example.com"/></label>
        <button :disabled="busy || !domainName">生成 TXT 记录</button>
      </form>
      <p class="muted">对同一待验证域名再次生成会替换原记录值。必须通过 DNS 验证才能上线。</p>
      <CDNChallenge v-if="challenge" :challenge/>
      <p v-if="domainNote" role="status">{{ domainNote }}</p>
      <p v-if="!site.domains?.length" class="muted">尚未配置域名。</p>
      <table v-else class="ops-table">
        <thead><tr><th>域名</th><th>验证状态</th><th>验证时间 / 截止时间</th><th>操作</th></tr></thead>
        <tbody><tr v-for="domain in site.domains" :key="domain.id">
          <td data-label="域名">{{ domain.domain }}</td>
          <td data-label="状态"><span :class="['tag', domain.verified ? 'active' : 'pending']">{{ domain.verified ? '已验证' : '待验证' }}</span></td>
          <td data-label="时间">{{ localTime(domain.verified ? domain.verified_at ?? null : domain.expires_at) }}</td>
          <td data-label="操作"><button v-if="!domain.verified" class="quiet" :disabled="busy" @click="verify(domain.id)">验证域名</button><span v-else>—</span></td>
        </tr></tbody>
      </table>
    </section>
    <form v-else-if="tab === 'origins'" class="panel records" @submit.prevent="review">
      <div class="row between"><h2>源站列表 · {{ origins.length }} / 8</h2>
        <button type="button" class="quiet" :disabled="busy || origins.length >= 8"
          @click="origins.push({ scheme: 'https', host: '', port: 443, weight: 1, tls_name: site.domain })">添加源站</button></div>
      <p class="muted">填写公网 IP。HTTPS 和 HTTP/3 需要用于证书校验的 TLS 域名。每次保存将替换完整的回源配置。</p>
      <div class="ops-fields origin" v-for="(origin, index) in origins" :key="index">
        <label>协议<select v-model="origin.scheme" :disabled="busy">
          <option value="http">HTTP</option><option value="https">HTTPS</option><option value="h3">HTTP/3</option>
        </select></label>
        <label>源站 IP<input v-model.trim="origin.host" required :disabled="busy" maxlength="45"/></label>
        <label>端口<input v-model.number="origin.port" type="number" min="1" max="65535" required :disabled="busy"/></label>
        <label>权重<input v-model.number="origin.weight" type="number" min="1" max="1000" required :disabled="busy"/></label>
        <label>回源 Host<input v-model.trim="origin.host_header" :disabled="busy" maxlength="253" placeholder="可选"/></label>
        <label v-if="origin.scheme !== 'http'">TLS 域名<input v-model.trim="origin.tls_name" maxlength="253" required :disabled="busy"/></label>
        <button type="button" class="quiet" :disabled="busy || origins.length < 2" @click="origins.splice(index, 1)">移除此源站</button>
      </div>
      <button class="submit" :disabled="busy || stale || !dirty || !origins.length">保存源站</button>
    </form>
    <section v-else-if="tab === 'waf'" class="panel records">
      <div class="row between"><h2>绑定 WAF 模板</h2>
        <button class="quiet" :disabled="busy || loading" @click="discard() && loadWAF()">刷新策略</button></div>
      <p v-if="loading" class="empty">正在获取防护策略…</p>
      <template v-else>
        <p class="muted">{{ binding ? '已绑定 · ' + (binding.mode === 'observe' ? '仅记录' : '执行规则动作') : '暂无已绑定策略' }}。更新后需发布站点配置。</p>
        <form class="ops-fields" @submit.prevent="review">
          <label>模板版本<select v-model="policyID" required :disabled="busy" @change="mode = policy?.mode ?? 'observe'">
            <option disabled value="">选择模板</option>
            <option v-for="p in policies" :key="p.id" :value="p.id">{{ p.name }} v{{ p.revision }}</option>
          </select></label>
          <label>防护模式<select v-model="mode" :disabled="busy"><option value="observe">仅记录</option><option value="enforce">执行规则动作</option></select></label>
          <button :disabled="busy || stale || !policy || !dirty">保存防护策略</button>
        </form>
        <WAFRuleList v-if="policy" :rules="policy.rules" :mode/>
      </template>
    </section>
    <CDNCacheJobs v-else-if="tab === 'cache'" :site :csrf @expired="emit('expired')"/>
    <CDNVersions v-else-if="tab === 'versions'" :key="site.revision" :site :csrf @expired="emit('expired')" @changed="emit('changed', $event)"/>
    <CDNDistribution v-else-if="tab === 'distribution'" :site :csrf @expired="emit('expired')"/>
    <CDNDeployment v-else-if="tab === 'deployment'" :site-id="site.id" :site-label="title" :csrf @expired="emit('expired')" @refreshed="emit('changed', '')"/>
    <CDNInsights v-else-if="tab === 'insights'" :site-id="site.id" :site-label="title" @expired="emit('expired')"/>
    <dialog ref="modal" class="ops-dialog" aria-labelledby="site-confirm" @cancel.prevent="!busy && modal?.close()" @close="confirming = false">
      <h2 id="site-confirm">确认更新{{ tabs[tab] }}</h2>
      <p>{{ title }} · {{ site.domain }} · v{{ site.revision }}</p>
      <p v-if="tab === 'settings'">{{ enabled ? '启用站点' : '停用站点' }}。保存后请核对站点版本及实际部署状态。</p>
      <template v-if="tab === 'origins'"><p v-for="(origin, i) in origins" :key="i">{{ origin.scheme }} · {{ origin.host }} · 端口 {{ origin.port }} · 权重 {{ origin.weight }}</p></template>
      <p v-if="tab === 'waf'">{{ policy?.name }} v{{ policy?.revision }} · {{ mode === 'observe' ? '仅记录' : '执行规则动作' }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between"><button class="quiet" :disabled="busy" @click="modal?.close()">取消</button>
        <button :disabled="busy" @click="save">确认保存</button></div>
    </dialog>
  </section>
</template>

<style scoped>
.site-heading { flex-wrap: wrap; }
.identity { margin: 8px 0 16px; color: var(--muted); }
.identity summary { color: var(--accent); }
.origin { border-top: 1px solid var(--rule); padding-top: 14px; }
h3, .submit { margin-top: 20px; }
</style>
