<script setup lang="ts">
import { localTime, money, stateName } from './format'
import { type Collection } from './pager'
import RecordsPanel from './RecordsPanel.vue'

export type Settlement = {
  id: string
  order_id: string
  currency: string
  amount_minor: string
  posted_at: string
  state: string
  refunded_minor: string
  net_minor: string
}

defineProps<{ list: Collection<Settlement>; staff?: boolean }>()
</script>

<template>
  <RecordsPanel :list :title="staff ? '入账记录' : '交易流水'" :name="staff ? '入账记录' : '流水'">
    <table>
      <thead>
        <tr>
          <th>关联订单</th><th>入账时间</th><th>收款金额</th><th>退款金额</th><th>净收款</th><th>入账状态</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="entry in list.items" :key="entry.id">
          <td data-label="关联订单"><code>{{ entry.order_id }}</code></td>
          <td data-label="入账时间">{{ localTime(entry.posted_at) }}</td>
          <td data-label="收款金额"><b>{{ money(entry.amount_minor, entry.currency) }}</b></td>
          <td data-label="退款金额">{{ money(entry.refunded_minor, entry.currency) }}</td>
          <td data-label="净收款">{{ money(entry.net_minor, entry.currency) }}</td>
          <td data-label="入账状态"><span class="tag">{{ stateName(entry.state) }}</span></td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
</template>
