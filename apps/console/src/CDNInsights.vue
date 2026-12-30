<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import type { WAFBinding, WAFPolicy } from '../../../packages/ui/waf'
import WAFRuleList from '../../../packages/ui/WAFRuleList.vue'
import WAFEvents from '../../../packages/ui/WAFEvents.vue'

type Usage = { metric: string; unit: string; raw: string; billed: string; sampled_at: string }
type AccessLog = {
  request_id: string; status: number; method: string; path: string; delivered_bytes: string
  cache: string; duration_ms: number; sampled_at: string
}
type CacheSummary = {
  total_requests: string; hit_requests: string; miss_requests: string; bypass_requests: string
  total_bytes: string; hit_bytes: string; miss_bytes: string; bypass_bytes: string
}

const props = defineProps<{ siteId: string; siteLabel: string }>()
const emit = defineEmits<{ expired: [] }>()
const controller = new AbortController()
const { signal } = controller
const base = '/api/v1/admin/cdn/sites/' + encodeURIComponent(props.siteId)

const policies = ref<WAFPolicy[]>([])
const wafEvents = ref<InstanceType<typeof WAFEvents>>()
const binding = ref<WAFBinding>()
const loading = ref(true)
const error = ref('')
const metricNames: Record<string, string> = {
  cdn_delivery: '交付流量',
  cdn_request: '请求数',
  cdn_bandwidth_sample: '带宽采样'
}
const usage = collection<Usage>(() => base + '/analytics', () => emit('expired'))
const logs = collection<AccessLog>(() => base + '/access-logs', () => emit('expired'))
const matchedPolicy = computed(() => policies.value.find(policy => policy.id === binding.value?.policy_id))
const cacheSummary = ref<CacheSummary>()
const simMethod = ref('GET')
const simPath = ref('/assets/app.js')
const simCookie = ref(false)
const simAuth = ref(false)
const simNoStore = ref(false)
const simResult = computed(() => {
  const steps: string[] = []
  const path = simPath.value.trim() || '/'
  if (!path.startsWith('/') || path.includes('/../') || path.includes('//') || path.includes('\\')) {
    steps.push('1. 路径规范化：拒绝或旁路（invalid-path）')
    return { decision: 'BYPASS (invalid-path)', steps }
  }
  steps.push('1. 路径规范化：通过')
  if (matchedPolicy.value) {
    const sorted = [...matchedPolicy.value.rules].sort((a, b) => a.priority - b.priority)
    const hit = sorted.find(r => r.kind === 'path_prefix' && !!r.expression && path.startsWith(r.expression))
    if (hit) {
      steps.push(`2. WAF 规则命中：优先级 ${hit.priority} (${hit.kind}: ${hit.expression}) -> ${binding.value?.mode === 'observe' ? '仅记录' : hit.action}`)
      if (binding.value?.mode !== 'observe' && hit.action === 'block') {
        return { decision: 'WAF BLOCK (403)', steps }
      }
    } else {
      steps.push(`2. WAF 规则检查：未命中（已评估 ${sorted.length} 条规则）`)
    }
  } else {
    steps.push('2. WAF 规则检查：未绑定策略')
  }
  if (simMethod.value !== 'GET') {
    steps.push('3. 缓存准入：旁路（method，仅缓存 GET）')
    return { decision: 'BYPASS (method)', steps }
  }
  if (simCookie.value || simAuth.value) {
    steps.push('3. 缓存准入：旁路（credentials，含 Cookie 或 Authorization）')
    return { decision: 'BYPASS (credentials)', steps }
  }
  if (simNoStore.value) {
    steps.push('3. 缓存准入：旁路（request-directive，Cache-Control: no-store/no-cache）')
    return { decision: 'BYPASS (request-directive)', steps }
  }
  steps.push('3. 缓存准入：可缓存（按站点主机名 + 规范化路径 + Accept-Encoding 建键，共享给所有浏览器）')
  return { decision: 'ELIGIBLE (HIT / MISS)', steps }
})
function pct(part: string, total: string) {
  const p = Number(part), t = Number(total)
  return t > 0 ? ((p * 100) / t).toFixed(1) + '%' : '—'
}

onScopeDispose(() => controller.abort())

function handle(err: unknown) {
  if (signal.aborted) return ''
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

async function loadWAF() {
  error.value = ''
  try {
    const [policyList, current, summary] = await Promise.all([
      pages<WAFPolicy>('/api/v1/admin/cdn/waf-templates', signal),
      request<WAFBinding>(base + '/waf', { signal }).catch(err => {
        if (err instanceof RequestError && err.status === 404) return undefined
        throw err
      }),
      request<CacheSummary>(base + '/cache-summary', { signal }).catch(() => undefined)
    ])
    if (signal.aborted) return
    policies.value = policyList
    binding.value = current
    cacheSummary.value = summary
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

async function refresh() {
  await Promise.all([loadWAF(), usage.refresh(), logs.refresh(), wafEvents.value?.refresh()])
}

onMounted(() => { void loadWAF() })
</script>

<template>
  <section class="cdn-insights" aria-label="CDN 站点观测">
    <div class="row between">
      <div><div class="eyebrow">运行观测</div><h3>{{ siteLabel }}</h3></div>
      <button class="quiet" type="button" :disabled="loading || usage.loading || logs.loading" @click="refresh">刷新观测数据</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>

    <section class="insight-section" v-if="cacheSummary">
      <div class="row between">
        <h4>24 小时缓存效率</h4>
        <span class="muted">总请求 {{ Number(cacheSummary.total_requests).toLocaleString('zh-CN') }}</span>
      </div>
      <div class="row" style="gap: 18px; margin-top: 8px; flex-wrap: wrap">
        <span>请求命中率 <b>{{ pct(cacheSummary.hit_requests, cacheSummary.total_requests) }}</b></span>
        <span>字节命中率 <b>{{ pct(cacheSummary.hit_bytes, cacheSummary.total_bytes) }}</b></span>
        <span>命中流量 <b>{{ quantity(cacheSummary.hit_bytes, 'bytes') }}</b></span>
        <span>未命中回源 <b>{{ quantity(cacheSummary.miss_bytes, 'bytes') }}</b></span>
        <span>旁路流量 <b>{{ quantity(cacheSummary.bypass_bytes, 'bytes') }}</b></span>
      </div>
    </section>

    <section class="insight-section">
      <h4>请求规则与缓存决策预览</h4>
      <div class="row" style="gap: 10px; margin-top: 8px; flex-wrap: wrap; align-items: center">
        <select v-model="simMethod" aria-label="模拟方法">
          <option value="GET">GET</option><option value="POST">POST</option><option value="HEAD">HEAD</option>
        </select>
        <input v-model="simPath" placeholder="/assets/app.js" style="min-width: 220px" aria-label="模拟路径" />
        <label class="inline-check"><input type="checkbox" v-model="simCookie"/> 带 Cookie</label>
        <label class="inline-check"><input type="checkbox" v-model="simAuth"/> 带 Authorization</label>
        <label class="inline-check"><input type="checkbox" v-model="simNoStore"/> Cache-Control: no-store</label>
      </div>
      <p style="margin-top: 8px"><b>预期决策：</b><code>{{ simResult.decision }}</code></p>
      <ul class="muted" style="margin: 4px 0 0 18px; padding: 0">
        <li v-for="step in simResult.steps" :key="step">{{ step }}</li>
      </ul>
    </section>

    <section class="insight-section">
      <div class="row between">
        <h4>WAF 绑定</h4>
        <span class="muted">{{ binding ? '已绑定 · 站点版本 v' + binding.revision : '未绑定' }}</span>
      </div>
      <p v-if="!binding" class="muted">该站点当前版本没有绑定 WAF 模板。客户可在门户选择运营发布的模板。</p>
      <template v-else>
        <p>策略模式 <b>{{ binding.mode === 'observe' ? '仅记录' : '执行规则动作' }}</b><template v-if="matchedPolicy"> · {{ matchedPolicy.name }} v{{ matchedPolicy.revision }} · {{ matchedPolicy.rules.length }} 条规则</template></p>
        <p class="muted">策略标识 <code>{{ binding.policy_id }}</code></p>
        <WAFRuleList v-if="matchedPolicy" :rules="matchedPolicy.rules" :mode="binding.mode" />
      </template>
      <WAFEvents ref="wafEvents" :site-base="base" :policies="policies" @expired="emit('expired')" />
    </section>

    <section class="insight-section">
      <div class="row between">
        <h4>站点统计</h4>
        <button class="quiet" type="button" :disabled="usage.loading" @click="usage.refresh">刷新统计</button>
      </div>
      <p v-if="usage.error" class="error" role="alert">{{ usage.error }}</p>
      <p v-else-if="usage.loading" class="muted" role="status">正在读取计量记录…</p>
      <p v-else-if="!usage.items.length" class="muted">暂无计量批次。</p>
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

    <section class="insight-section">
      <div class="row between">
        <h4>访问记录</h4>
        <button class="quiet" type="button" :disabled="logs.loading" @click="logs.refresh">刷新记录</button>
      </div>
      <p v-if="logs.error" class="error" role="alert">{{ logs.error }}</p>
      <p v-else-if="logs.loading" class="muted" role="status">正在读取记录…</p>
      <p v-else-if="!logs.items.length" class="muted">暂无记录。</p>
      <table v-else>
        <thead><tr><th>时间</th><th>请求</th><th>结果</th><th>缓存</th><th>交付</th><th>耗时</th></tr></thead>
        <tbody>
          <tr v-for="item in logs.items" :key="item.request_id + item.sampled_at">
            <td data-label="时间">{{ localTime(item.sampled_at) }}</td>
            <td data-label="请求"><code>{{ item.method }} {{ item.path }}</code><small class="muted" :title="item.request_id">{{ short(item.request_id, 16) }}</small></td>
            <td data-label="结果"><span class="tag">{{ item.status }}</span></td>
            <td data-label="缓存">{{ item.cache }}</td>
            <td data-label="交付">{{ quantity(item.delivered_bytes, 'bytes') }}</td>
            <td data-label="耗时">{{ item.duration_ms }} ms</td>
          </tr>
        </tbody>
      </table>
      <div class="pager row" v-if="logs.hasPrevious || logs.hasNext">
        <button class="quiet" :disabled="logs.loading || !logs.hasPrevious" @click="logs.previous">上一页</button>
        <span>第 {{ logs.page }} 页</span>
        <button class="quiet" :disabled="logs.loading || !logs.hasNext" @click="logs.next">下一页</button>
      </div>
    </section>
  </section>
</template>

<style scoped>
.cdn-insights { border-top: 1px solid var(--rule); margin-top: 28px; padding-top: 24px; }
.cdn-insights h3, .cdn-insights h4 { margin: 0; line-height: 1.35; }
.cdn-insights h3 { font-size: 18px; }
.cdn-insights h4 { font-size: 15px; }
.cdn-insights > .error { margin-top: 12px; }
.insight-section { border-top: 1px solid var(--rule); padding: 18px 0; }
.insight-section:first-of-type { margin-top: 14px; }
.insight-section:last-child { padding-bottom: 0; }
.pager { justify-content: center; margin-top: 12px; }
td, td code { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
</style>
