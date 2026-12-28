<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { localTime } from '../../../packages/ui/format'
import { message, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import CDNDeployment from './CDNDeployment.vue'

type Domain = { id: string; domain: string; verified: boolean; expires_at: string; verified_at?: string }
type Origin = { scheme: 'http' | 'https'; host: string; port: number; weight: number; tls_name?: string; host_header?: string }
type Site = {
  id: string; domain: string; label?: string; state: string; revision: string
  entitlement_id?: string; project_id?: string; enabled: boolean; domains?: Domain[]; origins?: Origin[]
}
type Pool = { id: string; name: string; region: string }

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/cdn'
const sites = collection<Site>(() => base + '/sites', () => emit('expired'))
const pools = collection<Pool>(() => base + '/pools', () => emit('expired'))
const selected = ref('')
const selectedSite = computed(() => sites.items.find(site => site.id === selected.value))
const selectedSiteLabel = computed(() => selectedSite.value?.label || selectedSite.value?.domain || selected.value)
const poolName = ref('')
const poolRegion = ref('')
const busy = ref(false)
const error = ref('')
const notice = ref('')
const controller = new AbortController()
const states: Record<string, string> = { pending_domain: '待验证域名', configured: '配置已保存', disabled: '已停用', draft: '草稿' }
const scheme: Record<string, string> = { http: 'HTTP', https: 'HTTPS' }

onScopeDispose(() => controller.abort())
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
function originLabel(origin: Origin) {
  return scheme[origin.scheme] + ' ' + origin.host + ':' + origin.port
}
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
    <div class="eyebrow">CDN 管理</div>
    <h1>站点与节点池</h1>
    <p class="muted">查看客户站点版本、域名验证状态和候选区域。可登记节点预置证书的指纹、显式放置站点并发布完整快照；自动证书签发、清理和删除尚未接入。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <RecordsPanel :list="sites" title="CDN 站点列表" name="站点">
      <table>
        <thead><tr><th>站点</th><th>项目</th><th>状态与版本</th><th>域名与源站</th><th>查看</th></tr></thead>
        <tbody>
          <tr v-for="site in sites.items" :key="site.id" :class="{ selected: selected === site.id }">
            <td data-label="站点"><div><b>{{ site.label || site.domain || '未命名站点' }}</b>
              <span v-if="site.label && site.domain" class="site-domain">{{ site.domain }}</span>
              <code>{{ site.id }}</code></div></td>
            <td data-label="项目"><code>{{ site.project_id || '—' }}</code></td>
            <td data-label="状态与版本"><span class="tag" :class="site.state">{{ stateName(site.state) }}</span><span class="version">v{{ site.revision }}</span></td>
            <td data-label="域名与源站">{{ verifiedCount(site) }} 个已验证域名 · {{ site.origins?.length ?? 0 }} 个源站</td>
            <td data-label="查看"><button class="quiet" type="button" @click="selected = selected === site.id ? '' : site.id">
              {{ selected === site.id ? '收起' : '查看配置' }}
            </button></td>
          </tr>
        </tbody>
      </table>
      <template v-for="site in sites.items" :key="'detail-' + site.id">
        <div v-if="selected === site.id" class="site-inspect">
          <h3>{{ site.label || site.domain || site.id }}</h3>
          <p class="muted">权益 <code>{{ site.entitlement_id || '—' }}</code> · 启用 {{ site.enabled ? '是' : '否' }}</p>
          <p><b>域名</b></p>
          <p v-if="!site.domains?.length" class="muted">尚未配置域名。</p>
          <div v-for="domain in site.domains" :key="domain.id" class="domain-line">
            <code>{{ domain.domain }}</code>
            <span class="tag" :class="domain.verified ? 'verified' : 'pending'">{{ domain.verified ? '已验证' : '待验证' }}</span>
            <span class="muted">{{ domain.verified ? localTime(domain.verified_at ?? null) : '挑战至 ' + localTime(domain.expires_at) }}</span>
          </div>
          <p><b>源站</b></p>
          <p v-if="!site.origins?.length" class="muted">尚未配置源站。</p>
          <div v-for="(origin, index) in site.origins" :key="index" class="origin-line">
            <code>{{ originLabel(origin) }}</code>
            <span class="muted">权重 {{ origin.weight }}<template v-if="origin.host_header"> · Host {{ origin.host_header }}</template><template v-if="origin.tls_name"> · TLS {{ origin.tls_name }}</template></span>
          </div>
        </div>
      </template>
    </RecordsPanel>

    <CDNDeployment v-if="selected" :key="selected" :site-id="selected" :site-label="selectedSiteLabel"
      :csrf="csrf" @expired="emit('expired')"/>

    <section class="records panel pool-create" aria-label="创建 CDN 资源池">
      <div class="row between">
        <h2>CDN 资源池</h2>
        <span class="muted">候选节点区域</span>
      </div>
      <form class="form-grid" @submit.prevent="createPool">
        <label>池名称<input v-model.trim="poolName" name="pool_name" required maxlength="96" placeholder="edge-cn" :disabled="busy"/></label>
        <label>区域<input v-model.trim="poolRegion" name="pool_region" required maxlength="96" placeholder="cn-east" :disabled="busy"/></label>
        <button type="submit" :disabled="busy || !poolName.trim() || !poolRegion.trim()">创建资源池</button>
      </form>
    </section>
    <RecordsPanel :list="pools" title="CDN 资源池列表" name="资源池">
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
.cdn-admin > .records { margin-top: 28px; }
.cdn-admin .error, .cdn-admin .notice { margin-top: 18px; }
.version { margin-left: 8px; color: var(--muted); white-space: nowrap; }
.site-domain { display: block; color: var(--muted); overflow-wrap: anywhere; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr)); gap: 14px; align-items: end; margin-top: 16px; }
.form-grid button { justify-self: start; }
.site-inspect { border-top: 1px solid var(--rule); margin-top: 18px; padding-top: 16px; }
.site-inspect h3 { margin: 0; overflow-wrap: anywhere; }
.domain-line, .origin-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 8px; min-width: 0; }
.domain-line code, .origin-line code { overflow-wrap: anywhere; }
.selected { background: var(--wash); }
.verified { color: #016152; background: #e5f7f1; }
td, td div { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
td code { display: block; }
@media (max-width: 560px) {
  .form-grid button { justify-self: stretch; width: 100%; }
}
</style>
