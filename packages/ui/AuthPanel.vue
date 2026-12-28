<script setup lang="ts">
import Brand from './Brand.vue'
defineProps<{ brand: string; title: string; hint: string }>()
</script>
<template>
  <main class="auth">
    <div class="auth-card">
      <aside class="auth-brand">
        <Brand>{{ brand }}</Brand>
        <svg class="network" viewBox="0 0 420 460" aria-hidden="true">
          <defs>
            <pattern id="grid" width="18" height="18" patternUnits="userSpaceOnUse">
              <circle cx="1.5" cy="1.5" r="1" opacity=".3" fill="currentColor"/>
            </pattern>
            <linearGradient id="light" x1="0" y1="1" x2="1" y2="0">
              <stop stop-color="currentColor" stop-opacity=".03"/>
              <stop offset=".48" stop-color="currentColor"/>
              <stop offset="1" stop-color="currentColor" stop-opacity=".09"/>
            </linearGradient>
          </defs>
          <rect width="420" height="460" fill="url(#grid)" />
          <g stroke="url(#light)" fill="none">
            <path v-for="n in 23" :key="n" :transform="`translate(0 ${n * 6})`"
              d="M-18 296C78 210 86 322 167 242S224 103 306 96S392 160 463 -20" />
            <path stroke-width="2" d="M-5 200 100 271 209 206 306 106 430 181"/>
          </g>
          <g v-for="p in ['100,271', '209,206', '306,106']" :key="p" :transform="`translate(${p})`">
            <circle r="16" fill="currentColor" opacity=".18"/>
            <circle r="6" stroke="currentColor" stroke-width="2" fill="#122737"/>
            <circle r="2.7" fill="white"/>
          </g>
        </svg>
        <small>EDGE PLATFORM</small>
      </aside>
      <section class="auth-content">
        <h1>{{ title }}</h1>
        <p class="muted">{{ hint }}</p>
        <slot/>
      </section>
    </div>
  </main>
</template>
