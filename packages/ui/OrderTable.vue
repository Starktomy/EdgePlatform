<script setup lang="ts">
import { type Order, money, stateName } from './format'
import { type Collection } from './pager'
import RecordsPanel from './RecordsPanel.vue'

defineProps<{ list: Collection<Order>; projectNames?: Record<string, string> }>()
</script>

<template>
  <RecordsPanel :list title="订单记录" name="订单">
    <template #notice><slot name="notice"/></template>
    <table>
      <thead>
        <tr>
          <th>订单编号</th><th>所属项目</th><th>金额</th><th>状态</th>
          <th v-if="$slots.action">操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="order in list.items" :key="order.id">
          <td data-label="订单编号"><code>{{ order.id }}</code></td>
          <td data-label="所属项目">
            <span v-if="projectNames?.[order.project_id]">{{ projectNames[order.project_id] }}</span>
            <code v-else>{{ order.project_id }}</code>
          </td>
          <td data-label="金额"><b>{{ money(order.amount_minor, order.currency) }}</b></td>
          <td data-label="状态"><span class="tag" :class="order.state">{{ order.payment_pending ? '等待支付确认' : stateName(order.state) }}</span></td>
          <td v-if="$slots.action" data-label="操作"><slot name="action" :order/></td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
</template>
