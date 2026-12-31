<script setup lang="ts">
import { localTime } from '../../../packages/ui/format'
import type { Challenge } from './cdn'
defineProps<{ challenge: Challenge }>()
</script>

<template>
  <section class="challenge" aria-label="DNS 验证记录" data-sensitive>
    <h3>添加 TXT 记录</h3>
    <p>主机名 <code>{{ challenge.record_name }}</code></p>
    <p v-if="challenge.value">记录值 <code>{{ challenge.value }}</code></p>
    <p class="muted">{{ challenge.value ? '记录值只显示一次，请及时保存。' : '原验证值不会重复显示，可在站点详情重新签发。' }}
      有效期至 {{ localTime(challenge.expires_at) }}</p>
  </section>
</template>
<style scoped>
.challenge { margin-top: 16px; padding: 14px; border-radius: var(--radius); background: var(--wash); }
h3 { margin: 0; }
code { user-select: all; }
</style>
