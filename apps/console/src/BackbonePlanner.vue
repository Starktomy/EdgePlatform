<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import BackboneDiagram from './BackboneDiagram.vue'
import { useNetworkPreview, type Machine, type PreviewProps } from './networkPreview'

type Edge = { left: string; right: string; cost: number }
type Access = { machine_id: string; gateways: string[] }
type Session = Edge & { reflector?: string; left_next_hop: string; right_next_hop: string }
type Preview = {
  asn: number; links: Edge[]; sessions: Session[]; attachments: Access[]; bridges: Edge[]; cut_routers: string[]
  warnings: { code: string; machine_id?: string }[]
}
const props = defineProps<PreviewProps>()
const emit = defineEmits<{ expired: [] }>()
const roles = reactive<Record<string, string>>({})
const gateways = reactive<Record<string, string[]>>({})
const { candidates, pending, failure, result, clearPreview, simulate } =
  useNetworkPreview<Preview>('topology', props, () => emit('expired'))
const routers = computed(() => candidates.value.filter(m => ['core','rr'].includes(roles[m.id])))
const leaves = computed(() => candidates.value.filter(m => roles[m.id] === 'leaf'))
const links = ref<Edge[]>([])
const hub = ref('')
const secondHub = ref('')
const canBuild = computed(() => routers.value.length >= 2 && routers.value.length <= 64)
const canConnect = computed(() => canBuild.value && routers.value.some(m => m.id === hub.value) &&
  (!secondHub.value || (hub.value !== secondHub.value && routers.value.some(m => m.id === secondHub.value))))
const asn = ref<number>()
const transport = ref('full')
const ibgp = ref('full')
const warnings: Record<string,string> = {
  single_rr: '只有一台 RR', rr_failure_domain: 'RR 缺少独立故障域', single_gateway: '仅接入一个网关',
  gateway_failure_domain: '网关缺少独立故障域', machine_not_online: '机器尚未在线', routing_not_assigned: '尚未分配路由模块'
}
function name(id: string) { return props.machines.find(m => m.id === id)?.name ?? id.slice(0, 8) }
function adjacent(edge: Edge) { return name(edge.left) + ' ↔ ' + name(edge.right) }
function selectRole(m: Machine, role: string) {
  roles[m.id] = role
  if (role === 'leaf') gateways[m.id] = []
  if (role !== 'core' && role !== 'rr') {
    if (hub.value === m.id) hub.value = ''
    if (secondHub.value === m.id) secondHub.value = ''
    links.value = links.value.filter(e => e.left !== m.id && e.right !== m.id)
    for (const key of Object.keys(gateways)) gateways[key] = gateways[key].filter(g => g !== m.id)
  }
}
function addEdge() { links.value.push({left:'',right:'',cost:100}) }
function generate(shape: 'chain' | 'ring' | 'hubs') {
  if (!canBuild.value || links.value.length) return
  const ids = routers.value.map(m => m.id)
  const join = (left: string, right: string) => links.value.push({ left, right, cost:100 })
  if (shape === 'hubs') {
    if (!canConnect.value) return
    for (const id of ids) {
      if (id !== hub.value) join(hub.value,id)
      if (secondHub.value && id !== hub.value && id !== secondHub.value) join(secondHub.value,id)
    }
    return
  }
  for (let i = 1; i < ids.length; i++) join(ids[i-1], ids[i])
  if (shape === 'ring' && ids.length >= 3) join(ids[ids.length-1],ids[0])
}
function resetLinks() {
  if (window.confirm('清空本次模拟的全部候选链路？所选机器、角色和业务网关会保留。')) links.value = []
}
watch(ibgp, mode => {
  if (mode === 'full') for (const m of routers.value) if (roles[m.id] === 'rr') roles[m.id] = 'core'
})
const draft = computed(() => ({
  asn: asn.value, transport: transport.value, ibgp: ibgp.value, routers: routers.value.map(m => m.id),
  reflectors: routers.value.filter(m => roles[m.id] === 'rr').map(m => m.id),
  links: transport.value === 'partial' ? links.value : [],
  attachments: leaves.value.map(m => ({machine_id:m.id,gateways:gateways[m.id]}))
}))
watch(draft, clearPreview, {deep:true})
async function preview() {
  clearPreview()
  const p = draft.value
  if (!p.routers.length || p.routers.length > 64) { failure.value = '请选择 1 至 64 台路由器。'; return }
  if (p.ibgp === 'rr' && (!p.reflectors.length || p.reflectors.length === p.routers.length)) {
    failure.value = '请至少选择一台 RR 和一台普通路由器。'; return
  }
  const pairs = p.links.map(e => [e.left,e.right].sort().join('/'))
  if (p.links.some(e => e.left === e.right) || new Set(pairs).size !== pairs.length) {
    failure.value = '请检查重复链路和相同的两端。'; return
  }
  if (p.attachments.some(a => a.gateways.length < 1 || a.gateways.length > 8)) {
    failure.value = '每台业务节点需要选择 1 至 8 个接入网关。'; return
  }
  await simulate(p)
}
</script>

<template>
  <section class="panel planner" aria-label="骨干网络规划">
    <div class="row between wrap"><h2>骨干网络规划</h2><span class="tag">只预览 · 不下发</span></div>
    <p class="muted">先选择同一 AS 内的路由器，再为纯 CDN 或代理节点指定网关。路由反射只影响 iBGP 邻接。</p>
    <form @submit.prevent="preview">
      <div class="fields">
        <label>本地 ASN<input v-model.number="asn" required type="number" min="1" max="4294967294" placeholder="例如 64512"></label>
        <label>WireGuard 拓扑<select v-model="transport"><option value="full">全互联</option><option value="partial">部分互联</option></select></label>
        <label>iBGP 模式<select v-model="ibgp"><option value="full">全互联</option><option value="rr">路由反射 RR</option></select></label>
      </div>
      <div v-if="candidates.length" class="fields members">
        <label v-for="m in candidates" :key="m.id">
          {{ m.name }} · {{ m.fault_domain || '未分区' }} <small>{{ m.id.slice(0, 8) }}</small>
          <select :value="roles[m.id] || ''" :aria-label="m.name + ' 的角色'" @change="selectRole(m,($event.target as HTMLSelectElement).value)">
            <option value="">不参与</option><option value="core">路由器</option>
            <option v-if="ibgp === 'rr'" value="rr">路由反射器</option>
            <option v-if="!m.routing_enabled" value="leaf">业务节点 · 无 BGP</option>
          </select>
        </label>
      </div>
      <p v-else class="muted">暂无可用机器，请先登记机器。</p>
      <div v-if="transport === 'partial'" class="block">
        <div class="row between wrap"><strong>路由器之间的链路</strong>
          <div class="row wrap">
            <button v-if="links.length" type="button" class="link" @click="resetLinks">清空候选链路</button>
            <template v-else>
              <button type="button" class="quiet" :disabled="!canBuild" @click="generate('chain')">按顺序串联</button>
              <button type="button" class="quiet" :disabled="!canBuild || routers.length < 3" @click="generate('ring')">按顺序成环</button>
            </template>
            <button type="button" class="quiet" :disabled="!canBuild || links.length >= 512" @click="addEdge">添加链路</button>
          </div>
        </div>
        <template v-if="!links.length && canBuild">
          <p class="muted">也可指定一到两个传输中心。每台其他路由器分别直连所选中心，双中心之间互联。中心的选择不改变 RR 角色。</p>
          <div class="fields">
            <label>第一中心<select v-model="hub"><option value="">请选择</option><option v-for="m in routers" :key="m.id" :disabled="m.id === secondHub" :value="m.id">{{ m.name }}</option></select></label>
            <label>第二中心<select v-model="secondHub"><option value="">不启用</option><option v-for="m in routers" :key="m.id" :disabled="m.id === hub" :value="m.id">{{ m.name }}</option></select></label>
            <button type="button" class="quiet" :disabled="!canConnect" @click="generate('hubs')">生成中心链路</button>
          </div>
        </template>
        <div v-for="(e,i) in links" :key="i" class="fields edge">
          <label>左端<select v-model="e.left" required><option disabled value="">请选择</option><option v-for="m in routers" :key="m.id" :value="m.id">{{ m.name }}</option></select></label>
          <label>右端<select v-model="e.right" required><option disabled value="">请选择</option><option v-for="m in routers" :key="m.id" :value="m.id">{{ m.name }}</option></select></label>
          <label>成本<input v-model.number="e.cost" required type="number" min="1" max="1000000"></label>
          <button type="button" class="quiet" @click="links.splice(i,1)">移除</button>
        </div>
      </div>
      <div v-for="leaf in leaves" :key="leaf.id" class="block">
        <strong>{{ leaf.name }} 的网关</strong><p class="muted">按勾选顺序确定主备，建议分布在两个故障域。</p>
        <div class="row wrap">
          <label v-for="m in routers" :key="m.id" class="gateway">
            <input v-model="gateways[leaf.id]" type="checkbox" :value="m.id">
            {{ m.name }}<span v-if="gateways[leaf.id].includes(m.id)" class="tag">{{ gateways[leaf.id].indexOf(m.id) + 1 }}</span>
          </label>
        </div>
      </div>
      <div class="row between wrap block"><span class="muted">{{ routers.length }} 台路由器 · {{ leaves.length }} 台业务节点</span>
        <button type="submit" :disabled="pending || !routers.length">{{ pending ? '计算中…' : '预览拓扑' }}</button>
      </div>
    </form>
    <p v-if="failure" role="alert" class="risk">{{ failure }}</p>
    <div v-if="result" aria-live="polite" class="block">
      <strong>AS{{ result.asn }} · {{ result.links.length }} 条骨干链路 · {{ result.sessions.length }} 组 iBGP 会话 · {{ result.attachments.reduce((n,a) => n + a.gateways.length,0) }} 条接入隧道</strong>
      <BackboneDiagram v-if="routers.length >= 2 && routers.length <= 12" :routers="routers" :plan="result" />
      <p v-if="result.bridges.length" class="risk">断开任一条都会分区　{{ result.bridges.map(adjacent).join('、') }}</p>
      <p v-if="result.cut_routers.length" class="risk">失效会导致分区的路由器　{{ result.cut_routers.map(name).join('、') }}</p>
      <p v-for="w in result.warnings" :key="w.code + w.machine_id" class="risk">{{ w.machine_id ? name(w.machine_id) : '' }} {{ warnings[w.code] ?? w.code }}</p>
      <p v-for="a in result.attachments" :key="a.machine_id">{{ name(a.machine_id) }} 的网关顺序　{{ a.gateways.map(name).join(' → ') }}</p>
      <details><summary>查看 WireGuard 链路</summary><p v-for="e in result.links" :key="e.left + e.right">{{ adjacent(e) }} · 成本 {{ e.cost }}</p></details>
      <details open><summary>查看 iBGP 会话与双向下一跳</summary>
        <p v-for="e in result.sessions" :key="e.left + e.right">
          <b>{{ adjacent(e) }}</b>　{{ e.reflector ? 'RR 为 ' + name(e.reflector) : '普通对等' }} · 成本 {{ e.cost }}
          <small>左端经 {{ name(e.left_next_hop) }}，右端经 {{ name(e.right_next_hop) }}</small>
        </p>
      </details>
      <p class="muted">仅模拟候选拓扑。实际部署仍需验证前缀授权、双向可达性和节点能力。</p>
    </div>
  </section>
</template>

<style scoped>
.planner { padding:20px; overflow-wrap:anywhere; min-width:0 }
h2 { margin:0 }
.fields { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(200px,100%),1fr)); gap:12px; align-items:end }
.fields label { min-width:0; display:grid; gap:6px }
.fields input,.fields select { min-width:0; width:100% }
.planner .row.wrap { width:100%; flex-wrap:wrap }
.members { margin:18px 0; max-height:450px; overflow-y:auto; padding:3px }
.block { border-top:1px solid var(--rule); padding-top:14px; margin-top:14px }
.edge { grid-template-columns:2fr 2fr 1fr auto; margin-top:10px }
.planner p { margin:8px 0 12px }
small { display:block; color:var(--muted) }
.gateway { max-width:100%; flex:0 0 auto; display:inline-flex; align-items:center; gap:6px }
.gateway input { width:17px; height:17px; min-height:0 }
.risk { color:var(--warning) }
summary { cursor:pointer; font-weight:600; padding:9px 0 }
details { max-height:320px; overflow:auto; margin:12px 0; padding:0 12px; border-radius:var(--radius); border:1px solid var(--rule) }
@media(max-width:680px){.edge { grid-template-columns:minmax(0,1fr) minmax(0,1fr) }}
</style>
