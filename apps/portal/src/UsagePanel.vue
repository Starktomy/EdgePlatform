<script setup lang="ts">
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { localTime } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'

type Usage = { metric: string; unit: string; raw: string; billed: string; sampled_at: string }

const props = defineProps<{ project: string }>()
const emit = defineEmits<{ expired: [] }>()
const metrics: Record<string, string> = {
  proxy_transfer: '代理流量',
  cdn_delivery: 'CDN 下载流量',
  cdn_request: 'CDN 请求',
  cdn_bandwidth_sample: 'CDN 带宽采样',
}
const usage = collection<Usage>(() =>
  '/api/v1/projects/' + encodeURIComponent(props.project) + '/usage', () => emit('expired'))

defineExpose({ refresh: usage.refresh })

function quantity(value: string, unit: string) {
  const n = BigInt(value)
  if (unit === 'requests') return n.toLocaleString('zh-CN') + ' 次'
  if (unit !== 'bytes' && unit !== 'bytes_per_second') return n.toLocaleString('zh-CN') + ' ' + unit
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let scaled = n
  let index = 0
  while (scaled >= 1024n && index < units.length - 1) {
    scaled = (scaled + 512n) / 1024n
    index++
  }
  return scaled.toLocaleString('zh-CN') + ' ' + units[index] + (unit === 'bytes_per_second' ? '/s' : '')
}
</script>

<template>
  <RecordsPanel :list="usage" title="项目用量" name="用量记录">
    <template #notice>
      <p class="muted">用量来自节点持久回执和不可变计量批次，按实际交付累计；重试不会重复计入。</p>
    </template>
    <table>
      <thead>
        <tr><th>计量项</th><th>原始量</th><th>计费量</th><th>采样时间</th></tr>
      </thead>
      <tbody>
        <tr v-for="item in usage.items" :key="item.metric + item.sampled_at">
          <td data-label="计量项">{{ metrics[item.metric] ?? item.metric }}</td>
          <td data-label="原始量">{{ quantity(item.raw, item.unit) }}</td>
          <td data-label="计费量">{{ quantity(item.billed, item.unit) }}</td>
          <td data-label="采样时间">{{ localTime(item.sampled_at) }}</td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
</template>
