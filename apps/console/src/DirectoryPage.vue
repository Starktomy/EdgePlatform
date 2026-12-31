<script setup lang="ts" generic="T">
import { computed, ref, watch } from 'vue'

const props = defineProps<{ items: readonly T[]; reset: string }>()
const current = ref(1)
const size = 20
const count = computed(() => Math.ceil(props.items.length / size))
const rows = computed(() => props.items.slice((current.value - 1) * size, current.value * size))
watch(() => props.reset, () => { current.value = 1 })
watch(count, pages => { current.value = Math.max(1, Math.min(pages, current.value)) })
</script>

<template>
  <p v-if="!items.length" class="empty">没有符合条件的记录</p>
  <template v-else>
    <slot :rows/>
    <div class="row pager">
      <span>共 {{ items.length }} 条</span>
      <template v-if="count > 1">
        <button class="quiet" :disabled="current === 1" @click="current--">上一页</button>
        <span>{{ current }} / {{ count }}</span>
        <button class="quiet" :disabled="current === count" @click="current++">下一页</button>
      </template>
    </div>
  </template>
</template>
