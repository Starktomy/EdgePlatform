<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'
import { pages, request } from '../../../packages/ui/http'
import { cdnBase, siteActions, type Site, type Cluster, type Certificate,
  type Distribution, type DistributionInput, type DistributionPlan } from './cdn'

const props = defineProps<{ site: Site; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const { base, signal, busy, error, failure, write } = siteActions(props.site, props.csrf, () => emit('expired'))
const clusters = ref<Cluster[]>([])
const certs = ref<Certificate[]>([])
const current = ref<Distribution>()
const draft = ref<DistributionInput>()
const paths = ref('')
const plan = ref<DistributionPlan>()
const loading = ref(false)
const note = ref('')
const published = ref(false)
const phases: Record<string, string> = {
  unconfigured: '尚未配置集群', queued: '等待下发', publishing: '发布中', draining: '待确认排空',
  confirmed: '等待摘流完成', withdrawing: '下线中', active: '已生效', failed: '发布失败', blocked: '等待就绪'
}
const actions: Record<string, string> = { keep: '保留', add: '新增', retry: '重试', remove: '待排空', skip: '跳过', drain: '排空中' }
const rows = computed(() => plan.value?.targets ?? current.value?.targets ?? [])
const poolName = (id: string) => clusters.value.find(c => c.id === id)?.name ?? id
const manual = computed(() => current.value?.targets.filter(t => t.manual) ?? [])
const selected = computed(() => clusters.value.filter(c => draft.value?.pools.includes(c.id)))
let timeout: ReturnType<typeof setTimeout> | undefined
let version = 0
function poll() {
  clearTimeout(timeout)
  if (!current.value || !['queued', 'publishing', 'confirmed', 'withdrawing', 'blocked'].includes(current.value.phase)) return
  timeout = setTimeout(() => {
    if (!signal.aborted && !busy.value && !loading.value && !plan.value) void load(false)
    else if (!signal.aborted) poll()
  }, 5000)
}
async function load(reset: boolean) {
  if (busy.value || loading.value || signal.aborted) return
  const id = ++version
  if (reset) {
    loading.value = true
    plan.value = undefined
    error.value = note.value = ''
  }
  try {
    if (reset) {
      const [pools, certificates] = await Promise.all([
        pages<Cluster>(cdnBase + '/clusters', signal), pages<Certificate>(cdnBase + '/certificates', signal)
      ])
      if (signal.aborted || id !== version) return
      clusters.value = pools.filter(c => c.revision !== '0')
      certs.value = certificates
    }
    const status = await request<Distribution>(base + '/clusters', { signal })
    if (signal.aborted || id !== version) return
    current.value = status
    if (reset) {
      draft.value = { ...status.input, pools: [...(status.input.pools ?? [])], adopt: [] }
      paths.value = status.input.denied_paths?.join('\n') ?? ''
      published.value = false
    }
  } catch (err) { if (id === version) failure(err) }
  finally {
    if (id === version) {
      loading.value = false
      poll()
    }
  }
}
function input() {
  return { ...draft.value!, denied_paths: paths.value.split('\n').map(s => s.trim()).filter(Boolean) }
}
watch([draft, paths, () => props.site.revision], () => { plan.value = undefined }, { deep: true })
async function preview() {
  if (!draft.value || loading.value) return
  version++
  plan.value = undefined
  note.value = ''
  const value = await write<DistributionPlan>('/clusters/preview', 'POST', input())
  if (value) plan.value = value
}
async function apply() {
  if (!plan.value || !draft.value || plan.value.blockers.length || busy.value) return
  const result = await write<Distribution>('/clusters/apply', 'POST', { digest: plan.value.digest, input: input() })
  if (!result) return
  current.value = result
  plan.value = undefined
  draft.value.adopt = []
  note.value = '已确认本次部署。每台机器通过发布回执和健康检查后才继续。'
  poll()
}
async function confirmDrain() {
  if (!published.value || !current.value || busy.value) return
  version++
  const result = await write<Distribution>('/clusters/drain', 'POST', { revision: current.value.revision })
  if (!result) return
  current.value = result
  published.value = false
  plan.value = undefined
  note.value = '已确认外部排空，系统将检查托管 DNS 与最低覆盖。'
  poll()
}
onMounted(() => load(true))
onScopeDispose(() => clearTimeout(timeout))
</script>

<template>
  <section aria-label="站点集群部署" class="distribution">
    <div class="panel records">
      <div class="row between"><h2>集群部署</h2>
        <button class="quiet" :disabled="busy || loading" @click="load(true)">刷新部署</button>
      </div>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <p v-if="note" class="notice" role="status">{{ note }}</p>
      <p v-if="loading" class="muted">正在读取部署来源…</p>
      <template v-else-if="current && draft">
        <p role="status"><span :class="['tag', current.phase]">{{ phases[current.phase] ?? current.phase }}</span>
          计划 v{{ current.revision }} · {{ current.targets.length }} 台机器
          <span v-if="current.await_machine"> · {{ current.targets.find(t => t.machine_id === current?.await_machine)?.name || current.await_machine }} v{{ current.await_revision }}</span>
        </p>
        <p v-if="current.detail" class="muted">{{ current.detail }}</p>
        <div v-if="current.phase === 'draining'" class="row">
          <label class="check"><input type="checkbox" v-model="published" :disabled="busy"/>已确认外部调度和存量连接全部排空</label>
          <button :disabled="busy || !published" @click="confirmDrain">确认排空并下线</button>
        </div>
        <form @submit.prevent="preview">
          <fieldset :disabled="busy">
            <legend>站点投放范围</legend>
            <p class="muted">选择多个平级集群，同一台机器只保留一份站点。调度区域用于 GeoDNS，独立故障域用于最低覆盖检查。</p>
            <p v-if="!clusters.length" class="muted">尚无可用集群，请先在“集群管理”创建集群并添加成员。</p>
            <div class="choice-grid">
              <label v-for="cluster in clusters" :key="cluster.id" class="choice">
                <input type="checkbox" v-model="draft.pools" :value="cluster.id"/>
                <span>{{ cluster.name }}<small>{{ cluster.region }} · {{ cluster.members.length }} 台 · v{{ cluster.revision }}</small></span>
              </label>
            </div>
            <div class="ops-fields">
              <label>最低就绪副本<input type="number" min="1" max="16" v-model.number="draft.min_ready" required/></label>
              <label>最少独立故障域<input type="number" min="1" :max="draft.min_ready" v-model.number="draft.min_domains" required/></label>
              <label>补位策略<select v-model="draft.auto_fill">
                <option :value="false">变更前手工确认</option>
                <option :value="true">允许已确认的成员自动补位</option>
              </select></label>
            </div>
            <p v-if="draft.auto_fill" class="muted">自动补位只新增已确认范围内的部署。站点、成员或监听变化需要重新预览。</p>
            <template v-if="selected.length">
              <h3>新增和重试副本</h3>
              <p class="muted">新机器默认自动续期，初始租期一小时。共用机器沿用原发布的有效期和续期策略。已有副本保持原证书、缓存及限制。</p>
              <div class="ops-fields">
                <label>站点证书<select v-model="draft.certificate_sha256" required>
                  <option disabled value="">选择已登记的证书</option>
                  <option v-for="cert in certs" :key="cert.sha256" :value="cert.sha256">{{ cert.label || cert.hosts?.join(', ') || '预置证书' }} · {{ cert.sha256.slice(0,12) }}</option>
                </select></label>
                <label>公共缓存 TTL（秒）<input type="number" min="0" max="3600" required v-model.number="draft.public_cache_ttl_seconds"/></label>
              </div>
              <label class="paths">禁止访问的路径，每行一条<textarea rows="2" v-model="paths" placeholder="/private"/></label>
            </template>
            <details v-if="manual.length">
              <summary>手工部署 · {{ manual.length }} 台</summary>
              <p class="muted">已手工指定的机器默认继续保留。选择接管会移除手工来源，只保留所选集群授权。</p>
              <label v-for="target in manual" :key="target.machine_id" class="check">
                <input type="checkbox" v-model="draft.adopt" :value="target.machine_id"/>接管 {{ target.name }}
              </label>
            </details>
            <button :disabled="busy || (!!current.await_machine && current.phase !== 'failed')">预览部署差异</button>
          </fieldset>
        </form>
      </template>
    </div>
    <div v-if="current && !loading" class="panel records">
      <h2>{{ plan ? '部署差异' : '当前部署来源' }}</h2>
      <template v-if="plan">
        <p>待确认站点 v{{ plan.site_revision }} · {{ plan.hosts.join('、') }}</p>
        <p>{{ plan.replicas }} 份目标副本 · {{ plan.fault_domains }} 个可就绪故障域</p>
        <p v-for="blocker in plan.blockers" :key="blocker" class="error" role="alert">{{ blocker }}</p>
      </template>
      <p v-if="!rows.length" class="muted">暂无部署。</p>
      <table v-else class="ops-table">
        <thead><tr><th>机器与故障域</th><th>来源与区域</th><th>监听</th><th>状态</th></tr></thead>
        <tbody><tr v-for="row in rows" :key="row.machine_id">
          <td data-label="机器"><div><b>{{ row.name }}</b><small>{{ row.fault_domain }}</small></div></td>
          <td data-label="来源"><div>{{ [row.manual ? '手工指定' : '', ...row.sources.map(poolName)].filter(Boolean).join('、') || '无' }}</div></td>
          <td data-label="监听"><div>{{ row.listeners?.join('、') || '未设置' }}</div></td>
          <td data-label="状态"><div>{{ actions[row.action] ?? row.action }} · {{ row.ready ? '已就绪' : '未就绪' }}<small>{{ row.detail }}</small></div></td>
        </tr></tbody>
      </table>
      <div v-if="plan" class="row actions">
        <button :disabled="busy || !!plan.blockers.length" @click="apply">确认并滚动发布</button>
        <button class="quiet" :disabled="busy" @click="plan = undefined">取消预览</button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.distribution { overflow-wrap: anywhere; }
.row { flex-wrap: wrap; }
p, .panel, .actions, .paths, details { margin-top: 14px; }
fieldset { border: 0; margin: 18px 0 0; padding: 0; min-width: 0; }
legend, h3 { margin-top: 16px; padding: 0; font-weight: 600; font-size: 15px; }
fieldset > button { margin-top: 16px; }
.choice-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(200px, 100%),1fr)); gap: 10px; margin-top: 12px; }
.choice, .check { display: flex; align-items: center; gap: 8px; cursor: pointer; }
.choice { border: 1px solid var(--rule); padding: 10px 12px; border-radius: var(--radius); }
.choice:has(input:checked) { border-color: var(--accent); background: var(--wash); }
.choice small { color: var(--muted); display: block; }
summary { cursor: pointer; color: var(--accent); }
</style>
