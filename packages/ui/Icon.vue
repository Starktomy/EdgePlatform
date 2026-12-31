<script setup lang="ts">
import { icons, type IconName } from './icons'
defineProps<{ name: IconName; size?: number }>()
</script>

<template>
  <svg aria-hidden="true" class="icon" :width="size ?? 18" :height="size ?? 18" viewBox="0 0 24 24"
    fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round">
    <path :d="icons[name]"/>
  </svg>
</template>
