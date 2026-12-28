<script setup lang="ts">
import { type Collection } from './pager'

defineProps<{
  list: Collection<unknown>
  title: string
  name: string
}>()
</script>

<template>
  <section class="records panel" :aria-label="title" :aria-busy="list.loading">
    <div class="row between">
      <h2>{{ title }}</h2>
      <button class="quiet" type="button" @click="list.refresh" :disabled="list.loading">刷新{{ name }}</button>
    </div>
    <slot name="notice"/>
    <p v-if="list.error" class="error" role="alert">{{ list.error }}</p>
    <p v-else-if="list.loading" class="empty" role="status">正在读取{{ name }}…</p>
    <p v-else-if="!list.items.length" class="empty">暂无{{ name }}</p>
    <slot v-else/>
    <div class="pager row" v-if="list.hasPrevious || list.hasNext">
      <button class="quiet" :disabled="list.loading || !list.hasPrevious" @click="list.previous">上一页</button>
      <span>第 {{ list.page }} 页</span>
      <button class="quiet" :disabled="list.loading || !list.hasNext" @click="list.next">下一页</button>
    </div>
  </section>
</template>
