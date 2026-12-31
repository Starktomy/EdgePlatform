<script lang="ts">
import { ref, watch } from 'vue'
import Icon from './Icon.vue'

const preference = 'edge.appearance'
const dark = ref(window.matchMedia('(prefers-color-scheme: dark)').matches)
try {
  const stored = localStorage.getItem(preference)
  if (stored) dark.value = stored === 'dark'
} catch { /* Storage may be disabled. The switch still works for this tab. */ }
watch(dark, value => {
  document.documentElement.dataset.theme = value ? 'dark' : 'light'
}, { immediate: true })
function toggle() {
  dark.value = !dark.value
  try { localStorage.setItem(preference, dark.value ? 'dark' : 'light') } catch { /* Session only. */ }
}
</script>

<script setup lang="ts">
const title = () => dark.value ? '切换到浅色模式' : '切换到深色模式'
</script>

<template>
  <button type="button" class="icon-button" :aria-label="title()" :title="title()" @click="toggle">
    <Icon :name="dark ? 'sun' : 'moon'" />
  </button>
</template>
