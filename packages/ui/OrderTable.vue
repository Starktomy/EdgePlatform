<script setup lang="ts">
import { type Order, money, stateName } from './format'

defineProps<{
  items: Order[]
  projectNames?: Record<string, string>
  loading: boolean
  hasPrevious: boolean
  hasNext: boolean
  page: number
  error: string
}>()
defineEmits<{ next: []; previous: []; refresh: [] }>()
</script>

<template>
  <section class="orders panel" aria-label="订单列表" :aria-busy="loading">
    <div class="row between">
      <h2>订单记录</h2>
      <button class="quiet" type="button" @click="$emit('refresh')" :disabled="loading">刷新订单</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else-if="loading" class="empty" role="status">正在读取订单…</p>
    <p v-else-if="!items.length" class="empty">暂无订单</p>
    <table v-else>
      <thead>
        <tr><th>订单编号</th><th>所属项目</th><th>金额</th><th>状态</th></tr>
      </thead>
      <tbody>
        <tr v-for="order in items" :key="order.id">
          <td data-label="订单编号"><code>{{ order.id }}</code></td>
          <td data-label="所属项目">
            <span v-if="projectNames?.[order.project_id]">{{ projectNames[order.project_id] }}</span>
            <code v-else>{{ order.project_id }}</code>
          </td>
          <td data-label="金额"><b>{{ money(order.amount_minor, order.currency) }}</b></td>
          <td data-label="状态"><span class="tag" :class="order.state">{{ stateName(order.state) }}</span></td>
        </tr>
      </tbody>
    </table>
    <div class="pager row" v-if="hasPrevious || hasNext">
      <button class="quiet" :disabled="loading || !hasPrevious" @click="$emit('previous')">上一页</button>
      <span>第 {{ page }} 页</span>
      <button class="quiet" :disabled="loading || !hasNext" @click="$emit('next')">下一页</button>
    </div>
  </section>
</template>
