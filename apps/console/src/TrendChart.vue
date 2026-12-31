<script setup lang="ts">
import { computed, ref } from 'vue'
import type { hourlyTrend } from './securityTrend'

const props = defineProps<{ hours: ReturnType<typeof hourlyTrend> }>()
const peak = computed(() => Math.max(...props.hours.map(v => v.total)))
const selected = ref<number>()
const hover = ref<number>()
const focus = computed(() => props.hours[hover.value ?? selected.value ?? 23])
const time = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false })
const date = new Intl.DateTimeFormat('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })
function move(event: KeyboardEvent, delta: number) {
  const button = event.currentTarget as HTMLButtonElement
  const target = delta < 0 ? button.previousElementSibling : button.nextElementSibling
  if (target instanceof HTMLButtonElement) target.focus()
}
</script>

<template>
  <div class="legend row">
    <time>{{ date.format(focus.h * 3600000) }}</time>
    <span>WAF 请求 <b>{{ focus.waf }}</b></span><span>SSH 失败 <b>{{ focus.ssh }}</b></span><span>端口探测 <b>{{ focus.ports }}</b></span>
  </div>
  <div class="plot" role="group" aria-label="逐小时安全事件，使用左右方向键切换" @mouseleave="hover = undefined">
    <template v-if="peak">
      <button v-for="(v,i) in hours" :key="v.h" type="button" :tabindex="i === (selected ?? 23) ? 0 : -1"
        :aria-label="date.format(v.h * 3600000) + '，共 ' + v.total + ' 次事件，WAF 请求 ' + v.waf + '，SSH 失败 ' + v.ssh + '，端口探测 ' + v.ports"
        :class="{ highlighted: i === (hover ?? selected) }"
        @focus="selected = i; hover = undefined" @mouseenter="hover = i" @click="selected = i"
        @keydown.left.prevent="move($event, -1)" @keydown.right.prevent="move($event, 1)">
        <i :style="{ height: 100 * v.waf / peak + '%' }"></i>
        <i :style="{ height: 100 * v.ssh / peak + '%' }"></i>
        <i :style="{ height: 100 * v.ports / peak + '%' }"></i>
      </button>
    </template>
    <span v-else>过去 24 小时暂无安全事件</span>
  </div>
  <div class="row between axis"><small v-for="i in [0,6,12,18,23]" :key="i">{{ time.format(hours[i].h * 3600000) }}</small></div>
</template>

<style scoped>
.legend { margin: 14px 0; gap: 7px 18px; flex-wrap: wrap; font-size: 12px; color: var(--muted); }
.legend b { color: var(--ink); }
.legend span::before { content: ''; display: inline-block; width: 8px; height: 8px; border-radius: 2px; margin-right: 6px; }
.plot { display: flex; height: 114px; gap: 1%; position: relative; background: linear-gradient(to bottom, var(--rule) 1px, transparent 1px) 0 0/100% 33.333%; border-bottom: 1px solid var(--rule); }
.plot span { position: absolute; top: 50%; left: 50%; transform: translate(-50%,-50%); white-space: nowrap; color: var(--muted); background: var(--surface); padding: 6px 12px; pointer-events: none; font-size: 13px; }
.plot button { background: none; flex: 1; height: 100%; padding: 0; flex-direction: column-reverse; justify-content: flex-start; gap: 0; border: 0; border-radius: 3px 3px 0 0; overflow: hidden; }
.plot .highlighted { background: var(--wash); }
.plot i { width: 100%; }
.plot i:first-child, .legend span:first-of-type::before { background: var(--action); }
.plot i:nth-child(2), .legend span:nth-of-type(2)::before { background: var(--route); }
.plot i:last-child, .legend span:last-of-type::before { background: var(--success); }
.axis { color: var(--muted); margin-top: 6px; }
@media (max-width: 740px) {
  .legend { gap: 6px 12px; }
  .legend time { width: 100%; }
}
</style>
