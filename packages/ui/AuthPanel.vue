<script setup lang="ts">
import Brand from './Brand.vue'
import ThemeSwitch from './ThemeSwitch.vue'
import NetworkGlobe from './NetworkGlobe.vue'

defineProps<{ brand: string; title: string; hint: string }>()
</script>

<template>
  <main class="auth">
    <header class="row between"><Brand>{{ brand }}</Brand><ThemeSwitch/></header>
    <div class="auth-body">
      <NetworkGlobe/>
      <section class="auth-content">
        <h1>{{ title }}</h1>
        <p class="muted">{{ hint }}</p>
        <slot/>
      </section>
    </div>
  </main>
</template>

<style scoped>
.auth { display: grid; grid-template-rows: auto 1fr; min-height: 100dvh; background: var(--sidebar); }
header { background: var(--surface); padding: 13px clamp(18px, 4vw, 80px); border-bottom: 1px solid var(--rule); }
.auth-body { width: min(1040px, 90%); align-self: center; margin: 40px auto 9vh; display: grid; grid-template-columns: 1fr minmax(380px, 432px); gap: 9%; align-items: center; }
.auth-content { border-radius: var(--radius); background: var(--surface); padding: 38px; border: 1px solid var(--rule); box-shadow: 0 8px 30px #10172709; min-width: 0; }
.auth-content :deep(form) { display: grid; gap: 18px; margin-top: 28px; }
.auth-content :deep(input), .auth-content :deep(button:not(.link)) { min-height: 42px; }
.auth-content :deep(label[for]) { margin-bottom: 6px; }
.auth-content :deep(form p) { margin: 0; }
.auth-content :deep(button[type=submit]) { margin-top: 4px; }
.auth-content :deep(.link) { padding: 3px 0; min-height: 28px; font-size: 13px; }
@media (max-width: 820px) {
  .auth-body { display: block; width: min(430px, calc(100% - 32px)); }
  .globe { display: none; }
  .auth-content { padding: 30px 24px; }
}
</style>
