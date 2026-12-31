<script setup lang="ts">
import { computed, onScopeDispose, onMounted, reactive, ref, watch } from 'vue'
import RoutingDelivery, { type Delivery } from './RoutingDelivery.vue'
import AnycastPlanner from './AnycastPlanner.vue'
import BackbonePlanner from './BackbonePlanner.vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { localTime } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'
import { request, RequestError } from '../../../packages/ui/http'

type SummaryPeer = {
  id?: string; peer_asn: number; local_ip: string; peer_ip: string; multihop: number; max_prefixes: number
  password_set?: boolean; import_full_table?: boolean; import_prefixes?: string[]; export_prefixes?: string[]; bfd?: boolean
}
type PlanSummary = {
  host_network?: boolean; host_addresses?: Delivery[]
  enabled: boolean; bgp_enabled: boolean; local_asn: number; router_id: string; fib_mode: string
  ecmp?: boolean; ecmp_max_paths?: number; rpki_enabled?: boolean; rpki_servers?: string[]
  origin_prefixes?: string[]; peers?: SummaryPeer[]
}
type Change = {
  id: string; plan_id: string; machine_id: string; revision: string; base_revision: string; digest: string
  state: string; author_id: string; approval_count: number; expires_at: string; config: PlanSummary
}
type HealthPeer = {
  peer_id: string; peer_ip: string; state: string; accepted_count: number; exported_count: number
  fib_count: number; kernel_fib_count: number; multipath_route_count: number
}
type Health = {
  machine_id: string; lifecycle: string; release_state: string; verified: boolean; worker_reachable: boolean
  worker_ready: boolean; reason_code: string; fib_count: number; kernel_fib_count: number
  multipath_route_count: number; fib_mismatch: boolean; observed_at?: string; peers: HealthPeer[]
}
type Peer = {
  id: string; machine_id: string; peer_asn: number; family: number; local_ip: string; peer_ip: string
  multihop: number; max_prefixes: number; password_set: boolean; enabled: boolean; bfd: boolean; plan_state: string
}
type Authorization = {
  id: string; prefix: string; max_len: number; origin_asn: number; purpose: string; expires_at: string
}
type LinkLeg = {
  plan_id: string; machine_id: string; change_id: string; change_state: string; digest: string; revision: string
  endpoint_ip: string; endpoint_port: number; tunnel_address: string; allowed_prefixes: string[]
}
type Link = { service?: boolean; id: string; generation: string; mtu: number; left: LinkLeg; right: LinkLeg }
type LinkResponse = { links: Link[] }
type Announcement = { machine_id: string; plan_id: string; change_id: string; state: string; origin_asn: number; prefixes: string[] }
type RouteResponse = { authorizations: Authorization[]; announcements: Announcement[] }
type RouterMachine = { id: string; name: string; lifecycle: string; fault_domain: string; routing_enabled: boolean; host_only: boolean }
type PeerDraft = {
  peer_asn: number; local_ip: string; peer_ip: string; multihop: number; max_prefixes: number; password: string
  bfd: boolean; import_full_table: boolean; import_prefixes: string; export_prefixes: string
}
type RollbackState = {
  primary: Change; peer?: LinkLeg; primaryRevision: string; peerRevision: string; reason: string
}

type ApprovalPolicy = { required: boolean; revision: string; can_manage: boolean; can_publish_directly: boolean }
const sections = {
  network: { title: '网络概览', description: '查看网络变更审批规则、路由节点状态和 BGP 邻居。' },
  bgp: { title: 'BGP 路由计划', description: '发布时校验计划摘要与前缀授权。WireGuard 关联的计划一起发布。' },
  planner: { title: '拓扑规划', description: '用现有节点模拟骨干网络、区域 Anycast 和 GeoDNS，预览结果不会写入路由或 DNS。' },
  wireguard: { title: 'WireGuard 链路', description: '绑定两端的路由计划，核对端点、隧道地址与允许前缀。' },
  prefixes: { title: '宣告前缀', description: '管理前缀授权，核对已批准的宣告和来源 ASN。' }
}
const props = defineProps<{ page: keyof typeof sections; csrf: string; actor: string; machineId?: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/bgp'
const controller = new AbortController()
const policy = ref<ApprovalPolicy>()
const pendingReview = ref(true)
const direct = computed(() => policy.value?.can_publish_directly === true)
const nextStep = computed(() => direct.value ? '核对摘要后可直接发布。' : '请由提交人以外的两名员工审批。')

function expired() { emit('expired') }
const showHealth = computed(() => props.page === 'network')
const showPlans = computed(() => props.page === 'bgp' || props.page === 'wireguard')
const health = collection<Health>(() => showHealth.value ? base + '/health' : '', expired)
const peers = collection<Peer>(() => showHealth.value ? base + '/peers' : '', expired)
const changes = collection<Change>(() => showPlans.value ? base + '/changes' + (props.machineId && props.page === 'bgp' ? '?machine=' + props.machineId : '') : '', expired)
const authorizations = collection<Authorization>(() => props.page === 'prefixes' ? base + '/authorizations' : '', expired)
const machines = collection<RouterMachine>(() => base + '/machines', expired)

const grants = ref<Authorization[]>([])
const topology = ref<Link[]>([])
const visibleLinks = computed(() => topology.value.filter(t => !props.machineId || [t.left.machine_id, t.right.machine_id].includes(props.machineId)))
const announcements = ref<Announcement[]>([])
const busy = ref(false)
const error = ref('')
const notice = ref('')
const approvalReason = ref('运营网络复核通过')
const rollback = ref<RollbackState>()

function emptyPeer(): PeerDraft {
  return { peer_asn: 64513, local_ip: '', peer_ip: '', multihop: 1, max_prefixes: 1000000, password: '',
    bfd: true, import_full_table: false, import_prefixes: '', export_prefixes: '' }
}
const plan = reactive({
  machine_id: props.machineId || '', host_network: false, host_addresses: [] as Delivery[], enabled: true, bgp_enabled: true, local_asn: 64512, router_id: '', fib_mode: 'filtered',
  ecmp: false, ecmp_max_paths: 8, rpki_enabled: false, rpki_servers: '', origin_prefixes: '',
  peers: [emptyPeer()]
})
const link = reactive({
  service: false, left_plan: '', right_plan: '', left_endpoint_ip: '', right_endpoint_ip: '', left_port: 51820, right_port: 51821,
  left_tunnel: '', right_tunnel: '', left_allowed: '', right_allowed: '', mtu: 1400
})
const hostOnly = computed(() => machines.items.find(m => m.id === plan.machine_id)?.host_only === true)
const kernelOnly = computed(() => plan.host_network && (!plan.enabled || !plan.bgp_enabled))
watch(hostOnly, (restricted, previous) => {
  if (restricted) {
    plan.host_network = true
    plan.bgp_enabled = plan.ecmp = plan.rpki_enabled = false
    link.service = true
  } else if (previous) {
    plan.bgp_enabled = true
  }
}, { immediate: true })
const authorization = reactive({ prefix: '', origin_asn: 64512, max_len: 48, purpose: 'production', expires_days: 30 })

const readyNodes = computed(() => health.items.filter(item => item.worker_ready).length)
const mismatchedNodes = computed(() => health.items.filter(item => item.fib_mismatch).length)
const multipathRoutes = computed(() => health.items.reduce((total, item) => total + item.multipath_route_count, 0))
const linkableChanges = computed(() => changes.items.filter(item => item.state === 'planned' &&
  !item.approval_count && (item.author_id === props.actor || policy.value?.can_manage) && item.config.enabled && (link.service ? item.config.host_network : item.config.bgp_enabled)))
const leftCandidates = computed(() => linkableChanges.value.filter(c => !props.machineId || c.machine_id === props.machineId))

function canPublish(change: Change) {
  if (!policy.value) return false
  if (direct.value) return ['planned', 'approved'].includes(change.state)
  return change.state === 'approved' && change.author_id !== props.actor
}

async function savePolicy() {
  const current = policy.value
  if (!current?.can_manage || pendingReview.value === current.required) return
  await perform(async () => {
    const updated = await request<ApprovalPolicy>(base + '/approval-policy', {
      method: 'PUT', csrf: props.csrf, ifMatch: '"' + current.revision + '"', signal: controller.signal,
      body: { required: pendingReview.value }
    })
    policy.value = updated
    return updated.required ? '双人审批已开启，未发布的计划也需审批。' : '双人审批已关闭，网络管理员可直接发布。'
  })
}

onScopeDispose(() => controller.abort())
onMounted(async () => { await loadAuxiliary() })

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) { expired(); return '' }
  if (err instanceof RequestError && err.status === 403) return '当前账户没有运营网络管理权限。'
  if (err instanceof Error && err.message) return err.message
  return '操作失败，请稍后重试。'
}

function lines(value: string) {
  return value.split(/[\n,]+/).map(item => item.trim()).filter(Boolean)
}

function stateName(value: string) {
  if (value === 'planned' && direct.value) return '待发布'
  return ({ planned: '待审批', approved: '已批准', released: '待执行', committed: '已生效', failed: '失败', expired: '已过期', rejected: '已拒绝' } as Record<string, string>)[value] ?? value
}

function peerStateName(value: string) {
  return ({ established: '已建立', active: '握手中', connect: '连接中', idle: '空闲', close: '关闭', unknown: '未知' } as Record<string, string>)[value] ?? value
}

function machineName(id: string) {
  const found = machines.items.find(item => item.id === id)
  return found ? `${found.name} · ${id.slice(0, 8)}` : id
}

function linksForPlan(planID: string) { return topology.value.filter(link => link.left.plan_id === planID || link.right.plan_id === planID) }
function peerLegs(change: Change) {
  const seen = new Set([change.plan_id])
  const result: LinkLeg[] = []
  for (const plan of seen) {
    for (const item of linksForPlan(plan)) {
      const other = item.left.plan_id === plan ? item.right : item.left
      if (!seen.has(other.plan_id)) { seen.add(other.plan_id); result.push(other) }
    }
  }
  return result
}

async function loadAuxiliary() {
  error.value = ''
  try {
    const [linkData, routeData, current] = await Promise.all([
      request<LinkResponse>(base + '/topology', { signal: controller.signal }),
      request<RouteResponse>(base + '/routes', { signal: controller.signal }),
      request<ApprovalPolicy>(base + '/approval-policy', { signal: controller.signal })
    ])
    topology.value = linkData.links ?? []
    announcements.value = routeData.announcements ?? []
    grants.value = routeData.authorizations ?? []
    policy.value = current
    pendingReview.value = current.required
    return true
  } catch (err) {
    policy.value = undefined
    if (!controller.signal.aborted) error.value = handle(err)
    return false
  }
}

async function refreshAll() {
  await Promise.all([
    machines.refresh(), loadAuxiliary(),
    showHealth.value && health.refresh(), showHealth.value && peers.refresh(),
    showPlans.value && changes.refresh(), props.page === 'prefixes' && authorizations.refresh()
  ])
}

async function perform(action: () => Promise<string>) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  try {
    notice.value = await action()
    await refreshAll()
  } catch (err) {
    error.value = handle(err)
  } finally {
    busy.value = false
  }
}

function buildPlan() {
  const bgp = plan.enabled && plan.bgp_enabled
  const peerItems = bgp ? plan.peers.filter(item => item.local_ip.trim() || item.peer_ip.trim()).map(item => ({
    peer_asn: Number(item.peer_asn), local_ip: item.local_ip.trim(), peer_ip: item.peer_ip.trim(),
    multihop: Number(item.multihop), max_prefixes: Number(item.max_prefixes), password: item.password,
    bfd: item.bfd, import_full_table: item.import_full_table,
    import_prefixes: item.import_full_table ? [] : lines(item.import_prefixes),
    export_prefixes: lines(item.export_prefixes)
  })) : []
  return {
    enabled: plan.enabled, bgp_enabled: bgp, local_asn: Number(plan.local_asn), router_id: kernelOnly.value ? '192.0.2.1' : plan.router_id.trim(),
    host_network: plan.host_network, host_addresses: plan.host_network && plan.enabled ? plan.host_addresses : [],
    fib_mode: plan.host_network && !bgp ? 'none' : plan.fib_mode, ecmp: bgp && plan.ecmp, ecmp_max_paths: bgp && plan.ecmp ? Number(plan.ecmp_max_paths) : 0,
    rpki_enabled: bgp && plan.rpki_enabled, rpki_servers: bgp && plan.rpki_enabled ? lines(plan.rpki_servers) : [],
    origin_prefixes: plan.host_network && !bgp ? [] : lines(plan.origin_prefixes), peers: peerItems
  }
}

async function createPlan() {
  await perform(async () => {
    if (!plan.machine_id) throw new Error('请选择目标机器。')
    const created = await request<Change>(base + '/changes', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal,
      body: { machine_id: plan.machine_id, config: buildPlan(), expires_in_seconds: 86400 }
    })
    plan.origin_prefixes = ''
    plan.host_addresses = []
    plan.peers = [emptyPeer()]
    return `已创建计划 ${created.id.slice(0, 12)}，${nextStep.value}`
  })
}

async function preview(change: Change) {
  await perform(async () => {
    const result = await request<{ digest: string; warnings: string[]; changes: string[] }>(`${base}/changes/${change.id}/plans`, {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal,
      body: { base_revision: change.base_revision }
    })
    return `计划摘要 ${result.digest.slice(0, 16)} 已确认，建议核对：${result.changes.join('；')}${result.warnings.length ? '。警告：' + result.warnings.join('；') : ''}。`
  })
}

async function decide(change: Change, decision: 'approve' | 'reject') {
  await perform(async () => {
    const reason = approvalReason.value.trim() || (decision === 'approve' ? '运营网络复核通过' : '运营网络复核拒绝')
    const updated = await request<Change>(`${base}/changes/${change.id}/approvals`, {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal,
      body: { digest: change.digest, decision, reason }
    })
    if (decision === 'reject') return '计划已拒绝。'
    return updated.state === 'approved' ? '两名审核人均已批准，可以发布。' : '审批已记录，还需要一名独立审核人批准。'
  })
}

async function publish(change: Change) {
  await perform(async () => {
    const revision = policy.value?.revision
    if (!await loadAuxiliary()) throw new Error(error.value)
    if (revision !== policy.value?.revision || !canPublish(change)) throw new Error('发布权限或审批设置已变更，请重新核对。')
    const linked = peerLegs(change)
    const peerDigests: Record<string, string> = {}
    for (const leg of linked) {
      if (leg.change_state !== 'approved' && !(direct.value && leg.change_state === 'planned')) {
        throw new Error(`对端计划 ${leg.change_id.slice(0, 12)} 当前为“${stateName(leg.change_state)}”，暂时无法协同发布。`)
      }
      peerDigests[leg.change_id] = leg.digest
    }
    const body: Record<string, unknown> = { digest: change.digest, expires_in_seconds: 300 }
    if (linked.length) body.peer_digests = peerDigests
    await request(`${base}/changes/${change.id}/releases`, {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal, body
    })
    return linked.length ? `已提交 ${linked.length + 1} 个节点的协同发布，等待真实执行回执。` : '已提交发布，等待节点执行回执。'
  })
}

async function openRollback(change: Change) {
  if (busy.value) return
  if (!await loadAuxiliary()) return
  const peers = peerLegs(change)
  if (peers.length > 1) {
    error.value = '此拓扑涉及多个对端。双端回滚会遗漏其他链路，请为全部节点创建新计划。'
    return
  }
  const peer = peers[0]
  rollback.value = {
    primary: change, peer,
    primaryRevision: String(Math.max(1, Number(change.revision) - 1)),
    peerRevision: peer ? String(Math.max(1, Number(peer.revision) - 1)) : '', reason: '恢复正常配置'
  }
}

async function submitRollback() {
  const selected = rollback.value
  if (!selected) return
  await perform(async () => {
    const body: Record<string, unknown> = {
      target_revision: selected.primaryRevision, reason: selected.reason.trim(), expires_in_seconds: 86400
    }
    if (selected.peer) {
      body.peer_change_id = selected.peer.change_id
      body.peer_target_revision = selected.peerRevision
    }
    await request(`${base}/changes/${selected.primary.id}/rollbacks`, {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal, body
    })
    rollback.value = undefined
    return (selected.peer ? '已创建双端回滚草案并重新绑定 WireGuard 链路。' : '已创建回滚草案。') + nextStep.value
  })
}

async function createLink() {
  await perform(async () => {
    if (!link.left_plan || !link.right_plan || link.left_plan === link.right_plan) throw new Error('请选择两个不同的计划。')
    const created = await request<Link>(base + '/links', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal,
      body: { service: link.service, left_plan: link.left_plan, right_plan: link.right_plan,
        left_endpoint_ip: link.left_endpoint_ip.trim(), right_endpoint_ip: link.right_endpoint_ip.trim(),
        left_port: Number(link.left_port), right_port: Number(link.right_port),
        left_tunnel: link.left_tunnel.trim(), right_tunnel: link.right_tunnel.trim(),
        left_allowed_prefixes: link.service ? [link.right_tunnel] : lines(link.left_allowed), right_allowed_prefixes: link.service ? [link.left_tunnel] : lines(link.right_allowed), mtu: Number(link.mtu) }
    })
    Object.assign(link, { left_plan: '', right_plan: '', left_endpoint_ip: '', right_endpoint_ip: '', left_tunnel: '', right_tunnel: '', left_allowed: '', right_allowed: '' })
    return `已创建 WireGuard 链路 ${created.id.slice(0, 12)}，两端摘要已刷新。${nextStep.value}`
  })
}

async function authorizePrefix() {
  await perform(async () => {
    await request(base + '/authorizations', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), signal: controller.signal,
      body: { prefix: authorization.prefix.trim(), origin_asn: Number(authorization.origin_asn), max_len: Number(authorization.max_len),
        purpose: authorization.purpose.trim(), expires_at: new Date(Date.now() + Number(authorization.expires_days) * 86400000).toISOString() }
    })
    authorization.prefix = ''
    return '前缀授权已保存。'
  })
}
</script>

<template>
  <div class="routing-admin">
    <h1>{{ sections[page].title }}</h1>
    <p class="muted">{{ sections[page].description }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <section v-if="showHealth" class="panel form-panel approval-policy" aria-label="网络审批设置">
      <div class="row between">
        <h2>网络变更审批</h2>
        <button type="button" class="quiet" :disabled="busy" @click="refreshAll">刷新设置</button>
      </div>
      <template v-if="policy">
        <div class="switch-row">
          <span class="tag" :class="policy.required ? 'ready' : 'approved'">{{ policy.required ? '双人审批已开启' : '双人审批已关闭' }}</span>
          <span v-if="policy.can_manage" class="muted">超级管理员可以直接发布，无需关闭审批。</span>
        </div>
        <p class="muted">{{ policy.required ? '网络管理员提交计划后，由其他两名员工分别审批，再由提交人以外的网络管理员发布。' : '网络管理员可直接发布自己或他人提交的计划。' }}</p>
        <form v-if="policy.can_manage" class="switch-row" @submit.prevent="savePolicy">
          <label class="check"><input v-model="pendingReview" role="switch" type="checkbox" :disabled="busy"/>要求双人审批</label>
          <template v-if="pendingReview !== policy.required">
            <span :class="pendingReview ? 'muted' : 'danger'">{{ pendingReview ? '现有草案也将按双人审批规则发布。' : '全平台网络管理员将能直接发布，包含当前未发布的草案。' }}</span>
            <button type="submit" :disabled="busy">{{ pendingReview ? '确认开启' : '确认关闭' }}</button>
            <button class="quiet" type="button" :disabled="busy" @click="pendingReview = policy.required">取消</button>
          </template>
        </form>
      </template>
      <p v-else class="muted">审批设置尚未加载，发布暂不可用。</p>
    </section>

    <section v-if="showHealth" class="summary-grid" aria-label="网络概览">
      <div class="panel metric"><b>{{ peers.items.length }}</b><span>BGP 邻居配置</span></div>
      <div class="panel metric"><b>{{ readyNodes }}</b><span>已就绪路由节点</span></div>
      <div class="panel metric"><b>{{ multipathRoutes }}</b><span>内核多路径路由</span></div>
      <div class="panel metric" :class="{ alert: mismatchedNodes }"><b>{{ mismatchedNodes }}</b><span>FIB 计数不一致</span></div>
      <div class="panel metric"><b>{{ topology.length }}</b><span>WireGuard 链路</span></div>
    </section>

    <RecordsPanel v-if="showHealth" :list="health" title="节点与内核 FIB 对账" name="健康状态">
      <table>
        <thead><tr><th>机器</th><th>工作进程</th><th>BIRD / Linux FIB</th><th>ECMP 路由</th><th>邻居状态</th></tr></thead>
        <tbody><tr v-for="item in health.items" :key="item.machine_id">
          <td data-label="机器"><b>{{ machineName(item.machine_id) }}</b><small>{{ item.lifecycle }} · 采样 {{ item.observed_at ? localTime(item.observed_at) : '等待上报' }}</small></td>
          <td data-label="工作进程"><span class="tag" :class="item.worker_ready ? 'ready' : 'failed'">{{ item.worker_ready ? '已就绪' : item.reason_code || '不可用' }}</span></td>
          <td data-label="BIRD / Linux FIB"><b>{{ item.fib_count }} / {{ item.kernel_fib_count }}</b><span v-if="item.fib_mismatch" class="tag failed">计数不一致</span></td>
          <td data-label="ECMP 路由">{{ item.multipath_route_count }}</td>
          <td data-label="邻居状态"><span v-for="peer in item.peers" :key="peer.peer_id" class="peer-chip">{{ peer.peer_ip }} · {{ peerStateName(peer.state) }} · {{ peer.accepted_count }} 条</span><span v-if="!item.peers.length" class="muted">暂无</span></td>
        </tr></tbody>
      </table>
    </RecordsPanel>

    <section v-if="page === 'bgp'" class="panel form-panel" aria-label="创建 BGP 计划">
      <div class="row between"><div><h2>{{ hostOnly ? '创建主机网络计划' : '创建 BGP 路由计划' }}</h2><p class="muted">提交后生成完整候选配置。{{ nextStep }}</p></div><span class="tag">{{ plan.ecmp ? 'ECMP 已启用' : '单路径' }}</span></div>
      <form class="plan-form" @submit.prevent="createPlan">
        <div class="form-grid four">
          <label>目标机器<select v-model="plan.machine_id" required :disabled="busy || !machines.items.length || !!machineId">
            <option value="" disabled>选择机器</option><option v-for="item in machines.items" :key="item.id" :value="item.id">{{ item.name }} · {{ item.lifecycle }}{{ item.host_only ? ' · 仅接入' : '' }}</option>
          </select></label>
          <label>本机 ASN<input v-model.number="plan.local_asn" type="number" min="1" max="4294967295" required :disabled="busy"/></label>
          <label v-if="!kernelOnly">Router ID<input v-model.trim="plan.router_id" required placeholder="192.0.2.1" autocomplete="off" :disabled="busy"/></label>
          <label v-if="!kernelOnly">内核 FIB<select v-model="plan.fib_mode" :disabled="busy"><option value="full">全表</option><option value="filtered">仅本地静态起源</option><option value="default">默认路由与本地起源</option><option value="none">不安装内核路由</option></select></label>
        </div>
        <div class="switch-row">
          <label class="check"><input v-model="plan.enabled" type="checkbox" :disabled="busy"/>启用路由工作进程</label>
          <label v-if="!hostOnly" class="check"><input v-model="plan.bgp_enabled" type="checkbox" :disabled="busy || !plan.enabled"/>启用 BGP</label>
          <label v-if="!hostOnly" class="check"><input v-model="plan.host_network" type="checkbox" :disabled="busy"/>托管业务 IP 与独立 WG</label>
          <label v-if="!hostOnly" class="check"><input v-model="plan.ecmp" type="checkbox" :disabled="busy || !plan.bgp_enabled"/>等价多路径 ECMP</label>
          <label v-if="!hostOnly" class="check"><input v-model="plan.rpki_enabled" type="checkbox" :disabled="busy || !plan.bgp_enabled"/>校验 RPKI ROA</label>
        </div>
        <p v-if="plan.host_network && !plan.bgp_enabled" class="muted">仅执行主机网络配置，不启用 BGP 或 BIRD 内核路由。独立 WG 接入需要两端均开启托管，并在 WireGuard 链路页绑定两份计划。</p>
        <RoutingDelivery v-if="plan.enabled && plan.host_network" v-model="plan.host_addresses" :machines="machines.items" :grants="grants" :selected="plan.machine_id" :asn="plan.local_asn" :busy="busy"/>
        <div v-if="plan.bgp_enabled && (plan.ecmp || plan.rpki_enabled)" class="form-grid two">
          <label v-if="plan.ecmp">每条路由最大下一跳数<input v-model.number="plan.ecmp_max_paths" type="number" min="2" max="16" required :disabled="busy"/></label>
          <label v-if="plan.rpki_enabled">RTR 缓存服务器<textarea v-model="plan.rpki_servers" rows="2" placeholder="192.0.2.10:3323，每行一个 IP:端口" spellcheck="false" required :disabled="busy"/></label>
        </div>
        <label v-if="!plan.host_network || plan.bgp_enabled">宣告前缀<textarea v-model="plan.origin_prefixes" rows="3" placeholder="仅为已授权前缀，每行一个，例如 2a0f:6284:8010::/48" spellcheck="false" :disabled="busy"/></label>

        <div v-if="plan.bgp_enabled" class="peer-editor">
          <div class="row between"><h3>BGP 邻居</h3><button class="quiet" type="button" :disabled="busy || plan.peers.length >= 64" @click="plan.peers.push(emptyPeer())">新增邻居</button></div>
          <div v-for="(peer, index) in plan.peers" :key="index" class="peer-card">
            <div class="row between"><b>邻居 {{ index + 1 }}</b><button class="quiet danger" type="button" :disabled="busy || plan.peers.length === 1" @click="plan.peers.splice(index, 1)">移除</button></div>
            <div class="form-grid four">
              <label>对端 ASN<input v-model.number="peer.peer_asn" type="number" min="1" max="4294967295" required :disabled="busy"/></label>
              <label>本地地址<input v-model.trim="peer.local_ip" required placeholder="169.254.169.180" :disabled="busy"/></label>
              <label>对端地址<input v-model.trim="peer.peer_ip" required placeholder="169.254.169.179" :disabled="busy"/></label>
              <label>最大前缀数<input v-model.number="peer.max_prefixes" type="number" min="1" max="10000000" required :disabled="busy"/></label>
              <label>多跳数<input v-model.number="peer.multihop" type="number" min="1" max="255" required :disabled="busy"/></label>
              <label>MD5 密码<input v-model="peer.password" type="password" autocomplete="new-password" placeholder="留空表示不启用" :disabled="busy"/></label>
              <label>导入前缀<textarea v-model="peer.import_prefixes" rows="2" placeholder="每行一个；全表模式留空" :disabled="busy || peer.import_full_table"/></label>
              <label>导出前缀<textarea v-model="peer.export_prefixes" rows="2" placeholder="只能选择本计划宣告的前缀" :disabled="busy"/></label>
            </div>
            <div class="switch-row compact">
              <label class="check"><input v-model="peer.bfd" type="checkbox" :disabled="busy"/>BFD 快速故障检测</label>
              <label class="check"><input v-model="peer.import_full_table" type="checkbox" :disabled="busy"/>接收全表 RIB</label>
            </div>
          </div>
        </div>
        <div class="form-actions"><button type="submit" :disabled="busy || !plan.machine_id">{{ busy ? '正在保存…' : '创建路由计划' }}</button></div>
      </form>
    </section>

    <RecordsPanel v-if="page === 'bgp'" :list="changes" title="计划、审批与发布" name="路由计划">
      <template #notice><label v-if="policy?.required" class="inline-field">审批说明<input v-model.trim="approvalReason" maxlength="256" :disabled="busy"/></label></template>
      <table><thead><tr><th>计划</th><th>机器与配置</th><th>状态</th><th>摘要</th><th>操作</th></tr></thead>
        <tbody><tr v-for="change in changes.items" :key="change.id">
          <td data-label="计划"><code>{{ change.id.slice(0, 12) }}</code><small>版本 {{ change.revision }} · 到期 {{ localTime(change.expires_at) }}</small></td>
          <td data-label="机器与配置"><b>{{ machineName(change.machine_id) }}</b><small>AS {{ change.config.local_asn }}<template v-if="!change.config.host_network || change.config.bgp_enabled"> · {{ change.config.router_id }} · {{ change.config.fib_mode }}</template><template v-else> · 仅接入</template></small><span class="config-tags"><span v-if="change.config.host_network" class="tag">主机网络 · {{ change.config.host_addresses?.length || 0 }} 个 IP</span><span v-if="change.config.ecmp" class="tag">ECMP {{ change.config.ecmp_max_paths }}</span><span v-if="change.config.rpki_enabled" class="tag">RPKI</span><span v-if="linksForPlan(change.plan_id).length" class="tag">WG {{ linksForPlan(change.plan_id).length }}</span></span>
            <small v-for="a in change.config.host_addresses" :key="a.address">{{ a.address }} · {{ a.device || (a.mode === 'dummy' ? 'edgevip0' : '已有地址') }} {{ a.next_hop || '' }} · {{ a.anycast_group || '单播' }}</small></td>
          <td data-label="状态"><span class="tag" :class="change.state">{{ stateName(change.state) }}</span><small v-if="policy?.required && ['planned','approved'].includes(change.state)">批准 {{ change.approval_count }}/2</small><small v-if="change.author_id === actor">由我提交</small></td>
          <td data-label="摘要"><code class="digest">{{ change.digest.slice(0, 16) }}</code></td>
          <td data-label="操作" class="actions">
            <button v-if="['planned','approved'].includes(change.state)" class="quiet" type="button" :disabled="busy" @click="preview(change)">预览</button>
            <template v-if="policy?.required && change.state === 'planned' && change.author_id !== actor">
              <button type="button" :disabled="busy" @click="decide(change, 'approve')">批准</button>
              <button class="quiet danger" type="button" :disabled="busy" @click="decide(change, 'reject')">拒绝</button>
            </template>
            <button v-if="canPublish(change)" type="button" :disabled="busy" @click="publish(change)">{{ direct ? '直接发布' : '发布' }}</button>
            <button v-if="change.state === 'committed'" class="quiet" type="button" :disabled="busy" @click="openRollback(change)">回滚</button>
          </td>
        </tr></tbody>
      </table>
    </RecordsPanel>

    <section v-if="page === 'bgp' && rollback" class="panel form-panel rollback" aria-label="创建回滚草案">
      <div class="row between"><div><h2>创建回滚草案</h2><p class="muted">计划 <code>{{ rollback.primary.id }}</code> · 机器 {{ machineName(rollback.primary.machine_id) }}</p></div><button class="quiet" type="button" :disabled="busy" @click="rollback = undefined">取消</button></div>
      <div class="form-grid four">
        <label>回滚目标版本<input v-model.trim="rollback.primaryRevision" required pattern="[1-9][0-9]*" :disabled="busy"/></label>
        <label v-if="rollback.peer">对端计划<input :value="rollback.peer.change_id" disabled/></label>
        <label v-if="rollback.peer">对端目标版本<input v-model.trim="rollback.peerRevision" required pattern="[1-9][0-9]*" :disabled="busy"/></label>
        <label>回滚原因<input v-model.trim="rollback.reason" required maxlength="256" :disabled="busy"/></label>
      </div>
      <div class="form-actions"><button type="button" :disabled="busy" @click="submitRollback">创建回滚草案</button></div>
    </section>

    <KeepAlive>
      <BackbonePlanner v-if="page === 'planner'" :machines="machines.items" :csrf @expired="expired"/>
    </KeepAlive>
    <KeepAlive>
      <AnycastPlanner v-if="page === 'planner'" :machines="machines.items" :csrf @expired="expired"/>
    </KeepAlive>

    <section v-if="page === 'wireguard'" class="panel form-panel" aria-label="创建 WireGuard 链路">
      <div class="row between"><div><h2>创建 WireGuard 链路</h2><p class="muted">选择两份尚未审批的计划。绑定后会同时更新两端的计划摘要。</p></div><span class="tag">{{ linkableChanges.length }} 份候选计划</span></div>
      <form class="link-form" @submit.prevent="createLink">
        <label class="check"><input v-model="link.service" type="checkbox" :disabled="busy || hostOnly" @change="link.left_plan = link.right_plan = ''"/>独立业务接入</label>
        <p v-if="link.service" class="muted">两端均须开启主机网络托管，允许关闭 BGP。限同一组织的私网主机对接，自动绑定对端 /32 或 /128。使用设备生成的公钥，监听端口须大于 1023。</p>
        <div class="form-grid two">
          <label>左端计划<select v-model="link.left_plan" required :disabled="busy"><option value="" disabled>选择计划</option><option v-for="item in leftCandidates" :key="item.id" :value="item.plan_id">{{ machineName(item.machine_id) }} · v{{ item.revision }} · {{ item.id.slice(0, 8) }}</option></select></label>
          <label>右端计划<select v-model="link.right_plan" required :disabled="busy"><option value="" disabled>选择计划</option><option v-for="item in linkableChanges" :key="item.id" :value="item.plan_id">{{ machineName(item.machine_id) }} · v{{ item.revision }} · {{ item.id.slice(0, 8) }}</option></select></label>
          <label>左端公网 IP<input v-model.trim="link.left_endpoint_ip" required placeholder="198.51.100.1" :disabled="busy"/></label>
          <label>右端公网 IP<input v-model.trim="link.right_endpoint_ip" required placeholder="198.51.100.2" :disabled="busy"/></label>
          <label>左端监听端口<input v-model.number="link.left_port" type="number" min="1" max="65535" required :disabled="busy"/></label>
          <label>右端监听端口<input v-model.number="link.right_port" type="number" min="1" max="65535" required :disabled="busy"/></label>
          <label>左端隧道地址<input v-model.trim="link.left_tunnel" required placeholder="10.20.0.1/32" :disabled="busy"/></label>
          <label>右端隧道地址<input v-model.trim="link.right_tunnel" required placeholder="10.20.0.2/32" :disabled="busy"/></label>
          <label v-if="!link.service">左端允许前缀<textarea v-model="link.left_allowed" rows="2" required placeholder="通过隧道允许访问的前缀" :disabled="busy"/></label>
          <label v-if="!link.service">右端允许前缀<textarea v-model="link.right_allowed" rows="2" required placeholder="通过隧道允许访问的前缀" :disabled="busy"/></label>
          <label>MTU<input v-model.number="link.mtu" type="number" min="1280" max="9000" required :disabled="busy"/></label>
        </div>
        <div class="form-actions"><button type="submit" :disabled="busy || !link.left_plan || !link.right_plan || link.left_plan === link.right_plan">绑定并刷新计划摘要</button></div>
      </form>
    </section>

    <section v-if="page === 'wireguard'" class="records panel" aria-label="WireGuard 链路拓扑">
      <div class="row between"><h2>WireGuard 链路拓扑</h2><button class="quiet" type="button" :disabled="busy" @click="loadAuxiliary">刷新拓扑</button></div>
      <table v-if="visibleLinks.length"><thead><tr><th>链路</th><th>端点与隧道</th><th>左端计划</th><th>右端计划</th><th>MTU</th></tr></thead><tbody>
        <tr v-for="item in visibleLinks" :key="item.id"><td data-label="链路"><code>{{ item.id.slice(0, 12) }}</code><small>{{ item.service ? '业务接入' : 'BGP 骨干' }} · 代次 {{ item.generation }}</small></td><td data-label="端点与隧道"><span>{{ item.left.endpoint_ip }}:{{ item.left.endpoint_port }} ↔ {{ item.right.endpoint_ip }}:{{ item.right.endpoint_port }}</span><small>{{ item.left.tunnel_address }} ↔ {{ item.right.tunnel_address }}</small></td><td data-label="左端计划"><code>{{ item.left.change_id.slice(0, 10) }}</code><small>v{{ item.left.revision }} · {{ stateName(item.left.change_state) }}</small></td><td data-label="右端计划"><code>{{ item.right.change_id.slice(0, 10) }}</code><small>v{{ item.right.revision }} · {{ stateName(item.right.change_state) }}</small></td><td data-label="MTU">{{ item.mtu }}</td></tr>
      </tbody></table>
      <p v-else class="empty">暂无 WireGuard 链路。</p>
    </section>

    <section v-if="page === 'prefixes'" class="panel form-panel" aria-label="授权宣告前缀">
      <h2>前缀授权</h2><p class="muted">只有未过期且覆盖到具体长度的授权前缀才能进入路由计划。</p>
      <form class="form-grid" @submit.prevent="authorizePrefix">
        <label>前缀<input v-model.trim="authorization.prefix" required placeholder="2a0f:6284:8010::/48" :disabled="busy"/></label>
        <label>Origin ASN<input v-model.number="authorization.origin_asn" type="number" min="1" max="4294967294" required :disabled="busy"/></label>
        <label>最大前缀长度<input v-model.number="authorization.max_len" type="number" min="1" max="128" required :disabled="busy"/></label>
        <label>用途<input v-model.trim="authorization.purpose" required maxlength="96" :disabled="busy"/></label>
        <label>有效天数<input v-model.number="authorization.expires_days" type="number" min="1" max="366" required :disabled="busy"/></label>
        <button type="submit" :disabled="busy">保存授权</button>
      </form>
    </section>

    <RecordsPanel v-if="page === 'prefixes'" :list="authorizations" title="已授权前缀" name="前缀授权">
      <table><thead><tr><th>前缀</th><th>Origin ASN</th><th>允许最大长度</th><th>用途</th><th>到期时间</th></tr></thead><tbody><tr v-for="item in authorizations.items" :key="item.id"><td data-label="前缀"><code>{{ item.prefix }}</code></td><td data-label="Origin ASN">{{ item.origin_asn }}</td><td data-label="允许最大长度">/{{ item.max_len }}</td><td data-label="用途">{{ item.purpose }}</td><td data-label="到期时间">{{ localTime(item.expires_at) }}</td></tr></tbody></table>
    </RecordsPanel>

    <section v-if="page === 'prefixes'" class="records panel" aria-label="已批准宣告">
      <div class="row between"><h2>已批准宣告</h2><button class="quiet" type="button" :disabled="busy" @click="loadAuxiliary">刷新宣告</button></div>
      <table v-if="announcements.length"><thead><tr><th>机器</th><th>Origin ASN</th><th>状态</th><th>前缀</th></tr></thead><tbody><tr v-for="item in announcements" :key="item.change_id"><td data-label="机器">{{ machineName(item.machine_id) }}</td><td data-label="Origin ASN">{{ item.origin_asn }}</td><td data-label="状态">{{ stateName(item.state) }}</td><td data-label="前缀"><code v-for="prefix in item.prefixes" :key="prefix" class="prefix-chip">{{ prefix }}</code></td></tr></tbody></table>
      <p v-else class="empty">暂无已批准宣告。</p>
    </section>

    <RecordsPanel v-if="showHealth" :list="peers" title="BGP 邻居" name="邻居">
      <table><thead><tr><th>对端</th><th>本地地址</th><th>对端地址</th><th>多跳</th><th>策略</th><th>计划状态</th></tr></thead><tbody><tr v-for="item in peers.items" :key="item.id"><td data-label="对端"><b>AS {{ item.peer_asn }}</b><small>{{ machineName(item.machine_id) }}</small></td><td data-label="本地地址"><code>{{ item.local_ip }}</code></td><td data-label="对端地址"><code>{{ item.peer_ip }}</code></td><td data-label="多跳">{{ item.multihop }}</td><td data-label="策略"><span v-if="item.bfd" class="tag">BFD</span><span v-if="item.password_set" class="tag">MD5</span><span class="tag">{{ item.max_prefixes }} 条上限</span></td><td data-label="计划状态">{{ stateName(item.plan_state) }}</td></tr></tbody></table>
    </RecordsPanel>
  </div>
</template>

<style scoped>
.routing-admin > .panel, .routing-admin > .records { margin-top: 24px; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 12px; margin: 24px 0; }
.metric { display: grid; gap: 5px; padding: 18px; }.metric b { font-size: 28px; line-height: 1; }.metric span { color: var(--muted); font-size: 13px; }.metric.alert b { color: var(--danger); }
.form-panel { padding: 20px; }.form-panel h2, .form-panel h3 { margin: 0; }.form-panel h3 { font-size: 15px; }.form-panel p { margin: 6px 0 0; }
.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(180px, 100%), 1fr)); gap: 13px; align-items: end; margin-top: 16px; }.form-grid.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }.form-grid.four { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.plan-form, .link-form { display: grid; gap: 6px; }.switch-row { display: flex; flex-wrap: wrap; gap: 12px 22px; margin-top: 14px; }.switch-row.compact { margin-top: 8px; }.check { display: flex; flex-direction: row; align-items: center; gap: 8px; margin: 0; color: var(--ink); }.check input { width: auto; margin: 0; }
.peer-editor { margin-top: 18px; border-top: 1px solid var(--rule); padding-top: 14px; }.peer-card { border-top: 1px solid var(--rule); margin-top: 14px; padding-top: 12px; }.peer-card:first-of-type { border-top: 0; margin-top: 10px; padding-top: 0; }
.form-actions { display: flex; justify-content: flex-end; margin-top: 14px; }.inline-field { display: flex; align-items: center; gap: 10px; margin: 0 0 10px; color: var(--muted); }.inline-field input { max-width: 360px; }
.config-tags { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }.peer-chip, .prefix-chip { display: inline-flex; margin: 2px 5px 2px 0; padding: 3px 7px; border-radius: 3px; background: var(--wash); color: var(--ink); font-size: 12px; overflow-wrap: anywhere; }.prefix-chip { font-family: ui-monospace, monospace; }
.ready { color: var(--success); background: var(--success-bg); }.failed, .rejected { color: var(--danger); background: var(--danger-bg); }.committed { color: var(--success); background: var(--success-bg); }.released, .approved { color: var(--warning); background: var(--warning-bg); }
.actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }.danger { color: var(--danger); }.digest { white-space: nowrap; }.rollback { border-left: 3px solid var(--accent); }
td, td div { min-width: 0; overflow-wrap: anywhere; white-space: normal;} td small { display: block; color: var(--muted); margin-top: 3px; }.form-grid button { justify-self: start; }
@media (max-width: 820px) { .form-grid.four { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 560px) { .form-grid.two, .form-grid.four { grid-template-columns: 1fr; }.form-actions button, .form-grid button { width: 100%; }.inline-field { align-items: stretch; flex-direction: column; }.inline-field input { max-width: none; } }
</style>
