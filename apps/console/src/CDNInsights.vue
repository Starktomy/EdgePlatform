<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'

type WAFPolicy = {
  id: string
  name: string
  revision: string
  mode: string
  rules: { priority: number; kind: string; expression: string; action: string }[]
}
type WAFBinding = { policy_id: string; mode: string; revision: string }
type Usage = { metric: string; unit: string; raw: string; billed: string; sampled_at: string }
type AccessLog = {
  request_id: string; status: number; method: string; path: string; delivered_bytes: string
  cache: string; duration_ms: number; sampled_at: string
}

const props = defineProps<{ siteId: string; siteLabel: string }>()
const emit = defineEmits<{ expired: [] }>()
const controller = new AbortController()
const { signal } = controller
const base = '/api/v1/admin/cdn/sites/' + encodeURIComponent(props.siteId)

const policies = ref<WAFPolicy[]>([])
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
    const [policyList, current] = await Promise.all([
      pages<WAFPolicy>('/api/v1/admin/cdn/waf-templates', signal),
      request<WAFBinding>(base + '/waf', { signal }).catch(err => {
        if (err instanceof RequestError && err.status === 404) return undefined
        throw err
      })
    ])
    if (signal.aborted) return
    policies.value = policyList
    binding.value = current
  } catch (err) {
    error.value = handle(err)
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

async function refresh() {
  await Promise.all([loadWAF(), usage.refresh(), logs.refresh()])
}

onMounted(() => { void refresh() })
</script>

<template>
  <section class="cdn-insights" aria-label="CDN 站点观测">
    <div class="row between">
      <div><div class="eyebrow">运行观测</div><h3>{{ siteLabel }}</h3></div>
      <button class="quiet" type="button" :disabled="loading || usage.loading || logs.loading" @click="refresh">刷新观测数据</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>

    <section class="insight-section">
      <div class="row between">
        <h4>WAF 绑定</h4>
        <span class="muted">{{ binding ? '已绑定 · 站点版本 v' + binding.revision : '未绑定' }}</span>
      </div>
      <p v-if="!binding" class="muted">该站点当前版本没有绑定 WAF 模板。客户可在门户选择运营发布的模板。</p>
      <template v-else>
        <p>策略模式 <b>{{ binding.mode === 'observe' ? '仅记录' : '拦截' }}</b><template v-if="matchedPolicy"> · {{ matchedPolicy.name }} v{{ matchedPolicy.revision }} · {{ matchedPolicy.rules.length }} 条规则</template></p>
        <p class="muted">策略标识 <code>{{ binding.policy_id }}</code></p>
        <table v-if="matchedPolicy?.rules.length">
          <thead><tr><th>优先级</th><th>类型</th><th>条件</th><th>动作</th></tr></thead>
          <tbody>
            <tr v-for="rule in matchedPolicy.rules" :key="rule.priority">
              <td data-label="优先级">{{ rule.priority }}</td>
              <td data-label="类型"><code>{{ rule.kind }}</code></td>
              <td data-label="条件"><code>{{ rule.expression }}</code></td>
              <td data-label="动作">{{ rule.action === 'block' ? '拦截' : '记录' }}</td>
            </tr>
          </tbody>
        </table>
      </template>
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
