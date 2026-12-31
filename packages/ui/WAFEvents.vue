<script setup lang="ts">
import { computed } from 'vue'
import { collection } from './pager'
import RecordsPanel from './RecordsPanel.vue'
import { localTime } from './format'
import { describeRule, type WAFPolicy } from './waf'

type Entry = { policy_id: string; priority: number; decision: string }
type Event = Entry & { request_id: string; status: number; method: string; path: string; sampled_at: string }
type Stat = Entry & { hits: string }
const props = defineProps<{ siteBase: string; policies: WAFPolicy[] }>()
const emit = defineEmits<{ expired: [] }>()
const events = collection<Event>(() => props.siteBase + '/waf-events?limit=10', () => emit('expired'))
const stats = collection<Stat>(() => props.siteBase + '/waf-stats?limit=10', () => emit('expired'))
const labels: Record<string, string> = {
  observe: '记录', uninspected: '未检查放行', block: '拦截', rate_limit: '超限拦截',
  challenge: '要求验证', cleared: '验证已通过', reject_body: '拒绝正文'
}
const versions = computed(() => new Map(props.policies.map(policy => [policy.id, policy])))
function title(entry: Entry) {
  const policy = versions.value.get(entry.policy_id)
  return (policy ? policy.name + ' v' + policy.revision : entry.policy_id) + ' · #' + entry.priority
}
function condition(entry: Entry) {
  const rule = versions.value.get(entry.policy_id)?.rules.find(r => r.priority === entry.priority)
  return rule ? describeRule(rule) : ''
}
defineExpose({ refresh: () => Promise.all([stats.refresh(), events.refresh()]) })
</script>

<template>
  <div class="waf-events">
    <RecordsPanel :list="stats" title="近 24 小时规则统计" name="规则统计">
      <template #notice><p class="muted">按模板版本、规则和处理结果分别计数。同一请求可能触发多条规则。</p></template>
      <table>
        <thead><tr><th>规则</th><th>处理结果</th><th>次数</th></tr></thead>
        <tbody><tr v-for="row in stats.items" :key="row.policy_id + ':' + row.priority + row.decision">
          <td data-label="规则"><div :title="row.policy_id">{{ title(row) }}<small>{{ condition(row) }}</small></div></td>
          <td data-label="处理结果"><span class="tag" :class="row.decision">{{ labels[row.decision] ?? row.decision }}</span></td>
          <td data-label="次数"><b>{{ BigInt(row.hits).toLocaleString('zh-CN') }}</b></td>
        </tr></tbody>
      </table>
    </RecordsPanel>
    <RecordsPanel :list="events" title="WAF 安全事件" name="安全事件">
      <table>
        <thead><tr><th>时间</th><th>请求与编号</th><th>规则</th><th>处理结果</th><th>状态码</th></tr></thead>
        <tbody><tr v-for="row in events.items" :key="row.request_id + ':' + row.priority">
          <td data-label="时间">{{ localTime(row.sampled_at) }}</td>
          <td data-label="请求与编号"><div><code>{{ row.method }} {{ row.path }}</code><small>{{ row.request_id }}</small></div></td>
          <td data-label="规则"><span :title="row.policy_id">{{ title(row) }}</span></td>
          <td data-label="处理结果"><span class="tag" :class="row.decision">{{ labels[row.decision] ?? row.decision }}</span></td>
          <td data-label="状态码">{{ row.status }}</td>
        </tr></tbody>
      </table>
    </RecordsPanel>
  </div>
</template>

<style scoped>
.waf-events { display: grid; gap: 18px; margin: 18px 0; grid-template-columns: minmax(0, 1fr); }
.waf-events :deep(.panel) { margin: 0; padding: 16px; min-width: 0; box-shadow: none; border: 1px solid var(--rule); }
.waf-events :deep(h2) { font-size: 16px; }
.waf-events :deep(.empty) { padding: 20px 0 6px; }
td, td div, td span { white-space: normal; overflow-wrap: anywhere; min-width: 0; }
small { display: block; color: var(--muted); }
.tag.block, .tag.reject_body { color: var(--danger); background: var(--danger-bg); }
.tag.rate_limit, .tag.challenge, .tag.uninspected { color: var(--warning); background: var(--warning-bg); }
.tag.cleared { color: var(--success); background: var(--success-bg); }
</style>
