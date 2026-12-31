<script setup lang="ts">
import { computed, nextTick, onMounted, onScopeDispose, ref, shallowRef } from 'vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import WAFRuleEditor from './WAFRuleEditor.vue'
import WAFRuleList from '../../../packages/ui/WAFRuleList.vue'
import type { WAFRule, WAFPolicy } from '../../../packages/ui/waf'
import DirectoryPage from './DirectoryPage.vue'
import CDNNewSite from './CDNNewSite.vue'
import CDNSiteEditor from './CDNSiteEditor.vue'
import { siteURL, type Site } from './cdn'

type Pool = { id: string; name: string; region: string }
type CDNMachine = {
  id: string; name: string; lifecycle: string; fault_domain: string; inventory?: { hostname: string; agent_version: string }
  cdn_cache?: {
    memory_bytes: number; memory_limit: number; disk_bytes: number; disk_limit: number
    memory_hits: number; disk_hits: number; misses: number; bypasses: number; disk_write_errors: number
  }
}
const sections = {
  cdn: { title: 'CDN 站点', description: '查看域名与源站配置，管理证书、区域部署及访问日志。' },
  cdnNodes: { title: 'CDN 节点', description: '按故障域查看节点最近一次上报的缓存利用率和命中情况。计数从工作进程启动时累计，命中率排除旁路请求。' },
  pools: { title: 'CDN 资源池', description: '按区域组织可用于部署站点的候选节点。' },
  waf: { title: 'WAF 模板', description: '设置匹配条件和规则动作。发布后可在站点中绑定指定版本。' }
}
const props = defineProps<{ page: keyof typeof sections; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/cdn'
const search = ref('')
const term = ref('')
const state = ref('')
const sites = collection<Site>(() => {
  if (props.page !== 'cdn') return ''
  const params = new URLSearchParams()
  if (term.value) params.set('search', term.value)
  if (state.value) params.set('state', state.value)
  return base + '/sites' + (params.size ? '?' + params : '')
}, () => emit('expired'))
const pools = collection<Pool>(() => props.page === 'pools' ? base + '/pools' : '', () => emit('expired'))
const selectedSite = shallowRef<Site>()
const detail = ref<HTMLElement>()
const notice = ref('')
const siteError = ref('')
let readID = 0
let returnFocus: HTMLElement | null
async function selectSite(site: Site) {
  returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
  selectedSite.value = site
  notice.value = siteError.value = ''
  await nextTick()
  detail.value?.focus()
  window.scrollTo(0, 0)
}
async function closeSite() {
  readID++
  selectedSite.value = undefined
  notice.value = siteError.value = ''
  await nextTick()
  returnFocus?.focus()
  returnFocus = null
  await sites.poll()
}
async function changed(result: string) {
  const site = selectedSite.value
  if (!site) return
  const current = ++readID
  notice.value = result
  siteError.value = ''
  try {
    const value = await request<Site>(siteURL(site), { signal: controller.signal })
    if (current === readID && !controller.signal.aborted) selectedSite.value = value
  } catch (err) {
    if (current === readID && !controller.signal.aborted) siteError.value = handle(err)
  }
}
const poolName = ref('')
const poolRegion = ref('')
const policies = ref<WAFPolicy[]>([])
const wafName = ref('')
const wafMode = ref<'enforce' | 'observe'>('observe')
const wafRules = ref<WAFRule[]>([blankWAFRule()])
const wafBusy = ref(false)
const busy = ref(false)
const error = ref('')
const controller = new AbortController()
const states: Record<string, string> = { pending_domain: '待验证域名', configured: '配置已保存', disabled: '已停用', draft: '草稿' }
const cdnMachines = ref<CDNMachine[]>([])
const fleetCache = computed(() => {
  let mem = 0, memCap = 0, disk = 0, diskCap = 0, hits = 0, misses = 0, bypasses = 0, nodes = 0
  for (const m of cdnMachines.value) {
    if (!m.cdn_cache) continue
    nodes++
    mem += m.cdn_cache.memory_bytes
    memCap += m.cdn_cache.memory_limit
    disk += m.cdn_cache.disk_bytes
    diskCap += m.cdn_cache.disk_limit
    hits += m.cdn_cache.memory_hits + m.cdn_cache.disk_hits
    misses += m.cdn_cache.misses
    bypasses += m.cdn_cache.bypasses
  }
  return {
    nodes, mem, memCap, disk, diskCap, hits, misses, bypasses,
    hitRate: hits + misses > 0 ? ((hits * 100) / (hits + misses)).toFixed(1) + '%' : '—'
  }
})
function fmtBytes(v: number) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let s = v, i = 0
  while (s >= 1024 && i < units.length - 1) { s /= 1024; i++ }
  return (s >= 10 || i === 0 ? s.toFixed(0) : s.toFixed(1)) + ' ' + units[i]
}
onScopeDispose(() => controller.abort())
function blankWAFRule(): WAFRule {
  return { priority: 10, kind: 'path_prefix', expression: '', action: 'block' }
}
async function loadPolicies() {
  try {
    const items = await pages<WAFPolicy>(base + '/waf-templates', controller.signal)
    if (!controller.signal.aborted) policies.value = items
  } catch (err) {
    if (!controller.signal.aborted) error.value = handle(err)
  }
}
async function createWAFPolicy() {
  if (wafBusy.value || !wafName.value.trim() || !wafRules.value.length) return
  const name = wafName.value.trim()
  const rules = wafRules.value
  if (new Set(rules.map(rule => rule.priority)).size !== rules.length) {
    error.value = '每条规则的优先级必须唯一。'
    return
  }
  if (rules.some(rule => (rule.conditions ?? [rule]).some(c =>
    !c.expression || new TextEncoder().encode(c.expression).length > 512))) {
    error.value = '匹配值不能为空，最多 512 个 UTF-8 字节。'
    return
  }
  wafBusy.value = true
  error.value = notice.value = ''
  try {
    const created = await request<WAFPolicy>(base + '/waf-templates', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: crypto.randomUUID(),
      body: { name, mode: wafMode.value, rules }
    })
    notice.value = `已发布 WAF 模板 ${created.name} v${created.revision}。`
    wafName.value = ''
    wafMode.value = 'observe'
    wafRules.value = [blankWAFRule()]
    await loadPolicies()
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!controller.signal.aborted) wafBusy.value = false
  }
}
const nodeStates: Record<string, string> = { online: '在线', unknown: '离线', draining: '排空中', created: '待注册', enrolled: '已注册' }
const filteredNodes = computed(() => cdnMachines.value.filter(m => (!state.value || m.lifecycle === state.value) &&
  [m.id, m.name, m.fault_domain, m.inventory?.hostname].join(' ').toLowerCase().includes(search.value.toLowerCase())))
function nodeRate(m: CDNMachine) {
  const c = m.cdn_cache
  if (!c) return '—'
  const hits = c.memory_hits + c.disk_hits
  return hits + c.misses ? (100 * hits / (hits + c.misses)).toFixed(1) + '%' : '—'
}
async function loadNodes() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    cdnMachines.value = await pages<CDNMachine>(base + '/machines', controller.signal)
  } catch (err) {
    if (!controller.signal.aborted) error.value = handle(err)
  } finally { busy.value = false }
}
onMounted(() => {
  if (props.page === 'waf') void loadPolicies()
  if (props.page === 'cdn' || props.page === 'cdnNodes') void loadNodes()
})
function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) {
    emit('expired')
    return ''
  }
  if (err instanceof RequestError && err.status === 403) return '当前账户没有 CDN 管理权限。'
  return message(err)
}
function stateName(value: string) { return states[value] ?? value }
function verifiedCount(site: Site) { return site.domains?.filter(domain => domain.verified).length ?? 0 }
async function createPool() {
  if (busy.value || !poolName.value.trim() || !poolRegion.value.trim()) return
  busy.value = true
  error.value = notice.value = ''
  try {
    const pool = await request<Pool>(base + '/pools', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: crypto.randomUUID(),
      body: { name: poolName.value.trim(), region: poolRegion.value.trim() }
    })
    notice.value = '已创建资源池 ' + pool.name + '。'
    poolName.value = ''
    poolRegion.value = ''
    await pools.refresh()
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="cdn-admin">
    <div v-show="!selectedSite">
      <div class="row between">
        <h1>{{ sections[page].title }}</h1>
        <CDNNewSite v-if="page === 'cdn'" :csrf @expired="emit('expired')" @created="selectSite"/>
      </div>
      <p class="muted">{{ sections[page].description }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    </div>

    <section v-if="!selectedSite && fleetCache.nodes" class="panel records" aria-label="全网 CDN 缓存汇总">
      <div class="row between" style="flex-wrap: wrap; gap: 12px">
        <span><b>全网 CDN 缓存</b>（{{ fleetCache.nodes }} 台节点）</span>
        <span>总命中率 <b>{{ fleetCache.hitRate }}</b>（命中 {{ fleetCache.hits }} / 未命中 {{ fleetCache.misses }} / 旁路 {{ fleetCache.bypasses }}）</span>
        <span>内存 {{ fmtBytes(fleetCache.mem) }} / {{ fmtBytes(fleetCache.memCap) }} · 磁盘 {{ fmtBytes(fleetCache.disk) }} / {{ fmtBytes(fleetCache.diskCap) }}</span>
      </div>
    </section>

    <section v-if="page === 'cdnNodes'" class="panel records">
      <div class="row between"><h2>节点缓存</h2><button class="quiet" :disabled="busy" @click="loadNodes">刷新节点</button></div>
      <div class="ops-filter">
        <label>查找节点<input type="search" v-model.trim="search" placeholder="名称、主机名、故障域或编号"/></label>
        <label>连接状态<select v-model="state">
          <option value="">全部状态</option>
          <option v-for="(name, key) in nodeStates" :key :value="key">{{ name }}</option>
        </select></label>
      </div>
      <p v-if="busy" class="empty">正在读取节点…</p>
      <DirectoryPage v-else-if="!error" :items="filteredNodes" :reset="state + '/' + search" v-slot="{ rows }">
        <table class="ops-table">
          <thead><tr><th>节点与故障域</th><th>连接</th><th>内存缓存</th><th>磁盘缓存</th><th>命中率</th><th>写入失败</th></tr></thead>
          <tbody><tr v-for="m in rows" :key="m.id">
            <td data-label="节点"><div><b>{{ m.name }}</b><small>{{ m.fault_domain }} · {{ m.inventory?.hostname || m.id }}</small></div></td>
            <td data-label="连接"><span :class="['tag', m.lifecycle === 'online' ? 'active' : 'pending']">{{ nodeStates[m.lifecycle] ?? m.lifecycle }}</span></td>
            <td data-label="内存缓存">{{ m.cdn_cache ? fmtBytes(m.cdn_cache.memory_bytes) + ' / ' + fmtBytes(m.cdn_cache.memory_limit) : '—' }}</td>
            <td data-label="磁盘缓存">{{ m.cdn_cache ? fmtBytes(m.cdn_cache.disk_bytes) + ' / ' + fmtBytes(m.cdn_cache.disk_limit) : '—' }}</td>
            <td data-label="命中率">{{ nodeRate(m) }}</td><td data-label="写入失败">{{ m.cdn_cache?.disk_write_errors ?? '—' }}</td>
          </tr></tbody>
        </table>
      </DirectoryPage>
    </section>

    <RecordsPanel v-if="page === 'cdn'" v-show="!selectedSite" :list="sites" title="CDN 站点列表" name="站点">
      <template #notice>
        <form class="ops-filter" @submit.prevent="term = search">
          <label>查找站点<input v-model.trim="search" type="search" maxlength="128" placeholder="域名、站点名称、站点或项目编号" @search="term = search"/></label>
          <label>配置状态<select v-model="state">
            <option value="">全部状态</option><option value="configured">配置已保存</option>
            <option value="pending_domain">待验证域名</option><option value="disabled">已停用</option>
          </select></label>
          <button>查询</button><button class="quiet" type="button" @click="term = search = state = ''">重置</button>
        </form>
      </template>
      <table>
        <thead><tr><th>站点</th><th>项目</th><th>状态与版本</th><th>域名与源站</th><th>查看</th></tr></thead>
        <tbody>
          <tr v-for="site in sites.items" :key="site.id">
            <td data-label="站点"><div><b>{{ site.label || site.domain || '未命名站点' }}</b>
              <span v-if="site.label && site.domain" class="site-domain">{{ site.domain }}</span>
              <code>{{ site.id }}</code></div></td>
            <td data-label="项目"><code>{{ site.project_id || '—' }}</code></td>
            <td data-label="状态与版本"><span class="tag" :class="site.state">{{ stateName(site.state) }}</span><span class="version">v{{ site.revision }}</span></td>
            <td data-label="域名与源站">{{ verifiedCount(site) }} 个已验证域名 · {{ site.origins?.length ?? 0 }} 个源站</td>
            <td data-label="查看"><button class="quiet" type="button" @click="selectSite(site)">查看配置</button></td>
          </tr>
        </tbody>
      </table>
    </RecordsPanel>
    <div v-if="selectedSite" ref="detail" tabindex="-1" class="detail">
      <p v-if="siteError" role="alert" class="error">{{ siteError }}</p>
      <CDNSiteEditor :key="selectedSite.id" :site="selectedSite" :csrf :notice @expired="emit('expired')" @changed="changed" @close="closeSite"/>
    </div>

    <section v-if="page === 'waf'" class="records panel waf-manage" aria-label="WAF 模板管理">
      <div class="row between">
        <h2>发布防护规则</h2>
        <button class="quiet" type="button" :disabled="wafBusy" @click="loadPolicies">刷新模板</button>
      </div>
      <form class="waf-form" @submit.prevent="createWAFPolicy">
        <div class="form-grid">
          <label>模板名称<input v-model.trim="wafName" name="waf_name" required maxlength="96" placeholder="例如 电商防护基线" :disabled="wafBusy"/></label>
          <label>默认模式
            <select v-model="wafMode" name="waf_mode" :disabled="wafBusy">
              <option value="enforce">执行规则动作</option>
              <option value="observe">仅记录</option>
            </select>
          </label>
        </div>
        <WAFRuleEditor v-model="wafRules" :busy="wafBusy" />
        <div class="row between">
          <span class="muted">同名模板会发布新版本，现有绑定保持不变。</span>
          <button type="submit" :disabled="wafBusy || !wafName.trim()">{{ wafBusy ? '发布中…' : '发布 WAF 模板' }}</button>
        </div>
      </form>
      <p v-if="!policies.length" class="muted">尚未发布 WAF 模板。</p>
      <table v-else>
        <thead><tr><th>名称</th><th>版本</th><th>模式</th><th>规则数</th><th>模板编号</th></tr></thead>
        <tbody>
          <tr v-for="policy in policies" :key="policy.id">
            <td data-label="名称">
              <details><summary>{{ policy.name }}</summary>
                <WAFRuleList :rules="policy.rules" :mode="policy.mode" />
              </details>
            </td>
            <td data-label="版本">v{{ policy.revision }}</td>
            <td data-label="模式">{{ policy.mode === 'observe' ? '仅记录' : '执行规则动作' }}</td>
            <td data-label="规则数">{{ policy.rules.length }}</td>
            <td data-label="模板编号"><code>{{ policy.id }}</code></td>
          </tr>
        </tbody>
      </table>
    </section>

    <section v-if="page === 'pools'" class="records panel pool-create" aria-label="创建 CDN 资源池">
      <div class="row between">
        <h2>创建资源池</h2>
        <span class="muted">候选节点区域</span>
      </div>
      <form class="form-grid" @submit.prevent="createPool">
        <label>池名称<input v-model.trim="poolName" name="pool_name" required maxlength="96" placeholder="edge-cn" :disabled="busy"/></label>
        <label>区域<input v-model.trim="poolRegion" name="pool_region" required maxlength="96" placeholder="cn-east" :disabled="busy"/></label>
        <button type="submit" :disabled="busy || !poolName.trim() || !poolRegion.trim()">创建资源池</button>
      </form>
    </section>
    <RecordsPanel v-if="page === 'pools'" :list="pools" title="CDN 资源池列表" name="资源池">
      <table>
        <thead><tr><th>名称</th><th>区域</th><th>编号</th></tr></thead>
        <tbody><tr v-for="pool in pools.items" :key="pool.id">
          <td data-label="名称"><b>{{ pool.name }}</b></td><td data-label="区域">{{ pool.region }}</td><td data-label="编号"><code>{{ pool.id }}</code></td>
        </tr></tbody>
      </table>
    </RecordsPanel>
  </div>
</template>

<style scoped>
.cdn-admin .error, .cdn-admin .notice { margin-top: 18px; }
.version { margin-left: 8px; color: var(--muted); white-space: nowrap; }
.site-domain { display: block; color: var(--muted); overflow-wrap: anywhere; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr)); gap: 14px; align-items: end; margin-top: 16px; }
.form-grid button { justify-self: start; }
.detail { scroll-margin-top: 16px; }
.detail:focus { outline: 0; }
.verified { color: var(--success); background: var(--success-bg); }
.waf-form { margin-top: 16px; }
td, td div { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
td code { display: block; }
summary { cursor: pointer; color: var(--accent); font-weight: 600; }
@media (max-width: 560px) {
  .form-grid button { justify-self: stretch; width: 100%; }
}
</style>
