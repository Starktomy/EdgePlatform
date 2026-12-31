<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Machine } from './networkPreview'

type Edge = { left: string; right: string; cost: number }
type Session = Edge & { reflector?: string }
const props = defineProps<{
  routers: Machine[]
  plan: { links: Edge[]; sessions: Session[]; bridges: Edge[]; cut_routers: string[] }
}>()
const focus = ref('')
const nodes = computed(() => {
  const n = props.routers.length
  const rr = new Set(props.plan.sessions.map(s => s.reflector))
  return props.routers.map((m,i) => {
    const angle = 2 * Math.PI * i / n - Math.PI / 2 - (n % 2 ? 0 : Math.PI / n)
    return {
      id:m.id, name:m.name, key:String.fromCharCode(65+i), x:180 + 142*Math.cos(angle), y:108 + 84*Math.sin(angle),
      reflector:rr.has(m.id), cut:props.plan.cut_routers.includes(m.id)
    }
  })
})
const diagrams = computed(() => {
  const members = new Map(nodes.value.map(n => [n.id,n]))
  const bridges = new Set(props.plan.bridges.map(e => e.left + e.right))
  return [
    { title:'WireGuard 直连链路', physical:true, edges:props.plan.links },
    { title:'iBGP 逻辑会话', physical:false, edges:props.plan.sessions }
  ].map(item => ({
    ...item,
    lines:item.edges.flatMap(e => {
      const a = members.get(e.left), b = members.get(e.right)
      if (!a || !b || (focus.value && focus.value !== a.id && focus.value !== b.id)) return []
      return [{ a, b, cost:e.cost, bridge:item.physical && bridges.has(e.left + e.right) }]
    })
  }))
})
</script>

<template>
  <div class="diagram" role="group" aria-label="传输与路由对照">
    <div class="filters">
      <button type="button" :aria-pressed="!focus" @click="focus=''">全部路由器</button>
      <button v-for="n in nodes" :key="n.id" type="button" :aria-pressed="focus === n.id" @click="focus=focus === n.id ? '' : n.id">{{ n.key }} · {{ n.name }}</button>
    </div>
    <div class="views">
      <figure v-for="item in diagrams" :key="item.title">
        <figcaption>{{ item.title }} <span>{{ item.lines.length }} / {{ item.edges.length }}</span></figcaption>
        <svg viewBox="0 0 360 216" role="img" :aria-label="item.title">
          <line v-for="e in item.lines" :key="e.a.id + e.b.id" :x1="e.a.x" :y1="e.a.y" :x2="e.b.x" :y2="e.b.y" :class="{ bridge:e.bridge }">
            <title>{{ e.a.name }} ↔ {{ e.b.name }} · 成本 {{ e.cost }}</title>
          </line>
          <g v-for="n in nodes" :key="n.id" :transform="'translate(' + n.x + ',' + n.y + ')'">
            <title>{{ n.name }}</title>
            <circle v-if="focus === n.id" r="20" class="focus" />
            <circle r="15" :class="{ cut:item.physical && n.cut, rr:!item.physical && n.reflector }" />
            <text y="5" text-anchor="middle">{{ n.key }}</text>
          </g>
        </svg>
        <small v-if="item.physical">橙色虚线或节点失效会导致网络分区</small>
        <small v-else>绿色节点为 RR。会话可以跨越多条链路</small>
      </figure>
    </div>
  </div>
</template>

<style scoped>
.diagram { margin:14px 0 }
.filters { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px }
.filters button { min-height:36px; white-space:normal; padding:5px 12px; font-size:14px; max-width:100%; overflow-wrap:anywhere }
.filters button[aria-pressed=false] { background:var(--surface); color:var(--ink); border-color:var(--rule) }
.views { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px }
figure { margin:0; background:var(--sidebar); padding:14px; border-radius:var(--radius); border:1px solid var(--rule) }
figcaption { display:flex; flex-wrap:wrap; justify-content:space-between; font-size:15px; font-weight:650 }
figcaption span { color:var(--accent) }
svg { display:block; width:100%; max-height:225px; margin:10px auto }
line { stroke:var(--accent); stroke-width:2.5 }
.bridge { stroke:var(--route); stroke-dasharray:6 4 }
circle { fill:var(--action) }
.rr { fill:#00745a }
.cut { fill:#ae450d }
.focus { fill:none; stroke:var(--ink); stroke-width:2 }
text { fill:white; font-weight:700; font-size:15px }
small { color:var(--muted) }
@media(max-width:730px){ .views { grid-template-columns:minmax(0,1fr) } }
</style>
