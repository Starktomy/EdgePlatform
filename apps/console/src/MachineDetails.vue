<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { maintenanceSummary, type Resources } from './machineResources'
import RoutingAdmin from './RoutingAdmin.vue'
import CDNClusterManager from './CDNClusterManager.vue'
import ProxyNodes from './ProxyNodes.vue'

type Node = { id: string; name: string; fault_domain: string; lifecycle: string; capabilities?: string[] }
type Deployment = { id: string; module: string; desired_revision: string; active_revision: string; state: string }
const props = defineProps<{ node: Node; actor: string; roles: string[]; csrf: string }>()
const emit = defineEmits<{ back: []; changed: []; expired: [] }>()
const data = ref<Resources>()
const tab = ref('overview')
const error = ref('')
const notice = ref('')
const filter = ref('')
const busy = ref(false)
const controller = new AbortController()
const { signal } = controller
const url = '/api/v1/admin/machines/' + props.node.id
const deployments = collection<Deployment>(() => tab.value === 'versions' ? url + '/deployments' : '', () => emit('expired'))
const names: Record<string, string> = { routing: '主机网络', cdn: 'CDN', proxy: '代理' }
const modules = ['routing','cdn','proxy'] as const
const can = (role: string) => props.roles.includes(role) || props.roles.includes('superadmin')
const tabs = computed(() => [
  ['overview', '机器总览'], ['network', '网卡与 IP'], ['ports', '端口占用'],
  ...(can('network') ? [['bgp','BGP 与地址'], ['wireguard','WireGuard']] : []),
  ...(can('cdn') ? [['clusters','CDN 集群']] : []),
  ...(can('proxy') ? [['nodes','代理节点']] : []),
  ['versions', '部署版本']
])
const free = computed(() => {
  const p = data.value?.policy
  return p ? p.capacity_mbps - p.cdn_mbps - p.proxy_mbps : 0
})
const sockets = computed(() => data.value?.network?.sockets?.filter(s =>
  (s.transport + ' ' + s.address + ':' + s.port).includes(filter.value.trim().toLowerCase())) ?? [])
const modes: Record<string, string> = { dummy: '专用虚拟网卡', interface: '指定网卡', existing: '已有地址', forward: '网关转发' }
function addressStatus(a: Resources['addresses'][number]) {
  const snapshot = data.value
  if (!snapshot?.network || !snapshot.fresh) return '等待新上报'
  const observed = snapshot.network.interfaces?.flatMap(n =>
    n.addresses?.filter(addr => addr.split('/')[0] === a.address).map(addr => ({ nic: n.name, addr, up: n.up })) ?? []) ?? []
  if (a.mode === 'forward') return observed.length ? '异常，本机已绑定' : '由路由工作进程验证'
  if (!observed.length) return snapshot.network.incomplete ? '采样不完整' : '未发现地址'
  const expected = a.mode === 'dummy' ? 'edgevip0' : a.device
  const bits = a.mode === 'dummy' ? (a.address.includes(':') ? 128 : 32) : a.mask_bits
  if (observed.length > 1) return '多个接口存在相同地址'
  const match = observed[0]
  if ((expected && match.nic !== expected) || (bits && match.addr !== a.address + '/' + bits)) return '不一致 · ' + match.nic + ' ' + match.addr
  return (match.up ? '已绑定 · ' : '接口已关闭 · ') + match.nic
}
function volume(n?: number) {
  if (n === undefined) return '—'
  return n > 1048576 ? (n / 1048576).toFixed(1) + ' MiB' : n.toLocaleString() + ' B'
}
async function load(save = false) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  let updated = false
  try {
    if (save && data.value) {
      await request(url + '/resources', { method: 'PUT', csrf: props.csrf, signal, ifMatch: '"' + data.value.revision + '"', body: data.value.policy })
      updated = true
      emit('changed')
    }
    data.value = await request<Resources>(url + '/resources', { signal })
    if (updated) notice.value = '已保存资源策略。各模块仍需单独发布。'
  } catch (e) {
    if (signal.aborted) return
    if (e instanceof RequestError && e.status === 401) emit('expired')
    else if (updated) error.value = '已保存，读取最新版本失败，请刷新。'
    else if (e instanceof RequestError && e.status === 412) error.value = '机器配置已变化，请刷新后再保存。'
    else if (e instanceof RequestError && e.status === 409) error.value = '机器已撤销，或该角色仍有关联部署。请先检查依赖。'
    else error.value = message(e)
  } finally { busy.value = false }
}
onMounted(() => { void load() })
onScopeDispose(() => controller.abort())
</script>

<template>
  <div class="machine-detail">
    <div class="row between">
      <button class="link" @click="emit('back')">← 返回机器列表</button>
      <button class="quiet" :disabled="busy" @click="load()">刷新资源</button>
    </div>
    <h1>{{ node.name }}</h1>
    <p class="muted">故障域 {{ node.fault_domain }} · <code>{{ node.id }}</code></p>
    <div class="ops-tabs" aria-label="机器详情">
      <button v-for="entry in tabs" :key="entry[0]" :aria-pressed="entry[0] === tab" @click="tab = entry[0]">{{ entry[1] }}</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <p v-if="!data && busy" class="muted">正在读取机器资源…</p>
    <template v-if="data">
      <template v-if="tab === 'overview'">
        <div class="ops-metrics">
          <div><span>网卡</span><b>{{ data.network?.interfaces?.length ?? '—' }}</b></div>
          <div><span>CDN 集群</span><b>{{ data.clusters.length }}</b></div>
          <div><span>站点副本</span><b>{{ data.impact.sites }}</b></div>
          <div><span>代理部署</span><b>{{ data.impact.proxy_nodes }}</b></div>
          <div><span>BGP 邻居</span><b>{{ data.impact.peers }}</b></div>
          <div><span>WG 隧道</span><b>{{ data.impact.tunnels }}</b></div>
        </div>
        <form class="panel" @submit.prevent="load(true)">
          <div class="row between"><h2>资源与角色</h2><span class="tag">{{ data.configured ? '已配置' : '沿用默认策略' }}</span></div>
          <p class="muted">勾选的角色可在此机器发布。实际运行能力由已安装的工作进程决定。</p>
          <div class="row choices">
            <label v-for="key in modules" :key class="inline-check"><input v-model="data.policy[key]" type="checkbox" :disabled="busy"/>{{ names[key] }}</label>
          </div>
          <div class="ops-fields">
            <label>运营区域<input v-model.trim="data.policy.region" maxlength="96" placeholder="香港" :disabled="busy"/></label>
            <label>机房<input v-model.trim="data.policy.facility" maxlength="96" placeholder="HK-01" :disabled="busy"/></label>
          </div>
          <div class="ops-fields">
            <label>总带宽预算 (Mbps)<input v-model.number="data.policy.capacity_mbps" required type="number" min="0" max="100000000" :disabled="busy"/></label>
            <label>CDN 共用预留<input v-model.number="data.policy.cdn_mbps" required type="number" min="0" :max="data.policy.cdn ? data.policy.capacity_mbps : 0" :disabled="busy"/></label>
            <label>代理预留<input v-model.number="data.policy.proxy_mbps" required type="number" min="0" :max="data.policy.proxy ? data.policy.capacity_mbps : 0" :disabled="busy"/></label>
          </div>
          <p :class="free < 0 ? 'error' : 'muted'">{{ free < 0 ? '已超出预算 ' + -free : '剩余可分配 ' + free }} Mbps · 预留仅用于资源规划。总预算为 0 时不设预留。</p>
          <button :disabled="busy || free < 0 || node.lifecycle === 'revoked'">保存资源策略</button>
        </form>
        <section class="panel" aria-label="维护影响">
          <h2>维护影响预览</h2>
          <ul><li v-for="line in maintenanceSummary(data.impact)" :key="line">{{ line }}</li></ul>
          <p :class="data.impact.confirmation ? 'caution' : 'muted'">维护会暂停新调度。下线前先核对站点最低副本、代理入口和代替本机的转发路径，等待已有连接排空。</p>
        </section>
        <section v-if="data.clusters.length" class="panel">
          <h2>集群成员关系</h2>
          <table class="ops-table"><thead><tr><th>集群</th><th>区域</th><th>成员设置</th><th>权重</th><th>站点来源数</th></tr></thead>
            <tbody><tr v-for="c in data.clusters" :key="c.region + '/' + c.name">
              <td data-label="集群">{{ c.name }}</td><td data-label="区域">{{ c.region }}</td><td data-label="成员设置">{{ !c.enabled ? '停用' : c.draining ? '排空' : '启用' }}</td>
              <td data-label="权重">{{ c.weight }}</td><td data-label="站点来源数">{{ c.sites }}</td>
            </tr></tbody>
          </table>
        </section>
      </template>
      <template v-else-if="tab === 'network' || tab === 'ports'">
        <p v-if="!data.network" class="muted">尚无网络盘点记录。请确认机器已接入并运行支持网络盘点的 EdgeNode。</p>
        <p v-else :class="data.fresh && !data.network.incomplete ? 'muted' : 'caution'">
          {{ data.fresh ? '最近上报' : '历史快照' }} · {{ data.observed_at && localTime(data.observed_at) }}
          {{ data.network.incomplete ? ' · 部分网络数据未能采集' : '' }}
        </p>
        <section v-if="tab === 'network' && data.addresses?.length" class="panel">
          <h2>业务地址 · 期望版本 {{ data.network_revision }}</h2>
          <table class="ops-table"><thead><tr><th>期望 IP</th><th>交付方式</th><th>目标接口</th><th>实际状态</th></tr></thead>
            <tbody><tr v-for="a in data.addresses" :key="a.address">
              <td data-label="期望 IP"><code>{{ a.address }}{{ a.mask_bits ? '/' + a.mask_bits : '' }}</code></td>
              <td data-label="交付方式">{{ modes[a.mode] }}</td><td data-label="目标接口">{{ a.mode === 'dummy' ? 'edgevip0' : a.device || '沿用现有接口' }}</td>
              <td data-label="实际状态">{{ addressStatus(a) }}</td>
            </tr></tbody>
          </table>
        </section>
        <section v-if="tab === 'network' && data.network" class="panel">
          <h2>网卡与 IP</h2>
          <table class="ops-table"><thead><tr><th>接口</th><th>状态</th><th>MTU</th><th>实际地址</th><th>累计接收 / 发送</th></tr></thead>
            <tbody><tr v-for="nic in data.network.interfaces" :key="nic.name">
              <td data-label="接口">{{ nic.name }}</td><td data-label="状态">{{ nic.up ? '已启用' : '已关闭' }}</td><td data-label="MTU">{{ nic.mtu ?? '—' }}</td>
              <td data-label="实际地址"><div v-for="addr in nic.addresses" :key="addr"><code>{{ addr }}</code></div></td>
              <td data-label="接收 / 发送">{{ volume(nic.rx_bytes) }} / {{ volume(nic.tx_bytes) }}</td>
            </tr></tbody>
          </table>
          <p class="muted">仅展示设备上报的当前地址。地址变更需要网络管理员审批或发布。</p>
          <button v-if="can('network')" class="quiet" @click="tab = 'bgp'">管理地址与路由</button>
        </section>
        <template v-if="tab === 'ports'">
          <section class="panel">
            <h2>平台监听预留</h2>
            <p v-if="!data.listeners.length" class="muted">暂无预留。旧部署会在下一次发布时登记。</p>
            <table v-else class="ops-table"><thead><tr><th>模块</th><th>地址</th><th>端口</th><th>版本</th><th>状态</th></tr></thead>
              <tbody><tr v-for="(l,i) in data.listeners" :key="i">
                <td data-label="模块">{{ names[l.module] }}</td><td data-label="地址"><code>{{ l.ip }}</code> {{ l.v6_only ? '仅 IPv6' : '' }}</td>
                <td data-label="端口">{{ l.transport.toUpperCase() }} / {{ l.port }}</td><td data-label="版本">v{{ l.revision }}</td><td data-label="状态">{{ l.status === 'active' ? '已生效' : '预留中' }}</td>
              </tr></tbody>
            </table>
          </section>
          <section v-if="data.network" class="panel">
            <div class="row between"><h2>本机实际监听</h2><input aria-label="筛选本机监听" placeholder="按协议、IP 或端口筛选" v-model="filter"/></div>
            <p class="muted">仅采集设备所在网络命名空间的 TCP 监听与未连接 UDP 套接字，最多 512 项。</p>
            <div class="bindings"><code v-for="(s,idx) in sockets" :key="idx">{{ s.transport.toUpperCase() }} · {{ s.address }} / {{ s.port }}</code></div>
            <p v-if="!sockets.length" class="muted">没有匹配的监听。</p>
          </section>
        </template>
      </template>
      <RecordsPanel v-else-if="tab === 'versions'" :list="deployments" title="当前部署" name="部署">
        <table class="ops-table"><thead><tr><th>模块</th><th>期望版本</th><th>生效版本</th><th>状态</th></tr></thead>
          <tbody><tr v-for="d in deployments.items" :key="d.id">
            <td data-label="模块">{{ names[d.module] }}</td><td data-label="期望版本">{{ d.desired_revision }}</td>
            <td data-label="生效版本">{{ d.active_revision }}</td><td data-label="状态">{{ d.state }}</td>
          </tr></tbody>
        </table>
      </RecordsPanel>
      <CDNClusterManager v-else-if="tab === 'clusters' && can('cdn')" :csrf :machineID="node.id" @expired="emit('expired')"/>
      <ProxyNodes v-else-if="tab === 'nodes' && can('proxy')" :csrf :machine-id="node.id" @expired="emit('expired')"/>
      <RoutingAdmin v-else-if="(tab === 'bgp' || tab === 'wireguard') && can('network')" :key="tab + node.id" :page="tab" :machine-id="node.id" :actor :csrf @expired="emit('expired')"/>
    </template>
  </div>
</template>

<style scoped>
.machine-detail { min-width: 0; overflow-wrap: anywhere; }
.machine-detail h1 { margin-top: 12px; }
.machine-detail .row { flex-wrap: wrap; }
.choices { gap: 22px; margin-block: 18px; }
.caution { color: var(--warning); padding: 10px 14px; background: var(--warning-bg); border-radius: 6px; }
.bindings { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(100%,230px),1fr)); gap: 5px; }
.bindings code { background: var(--surface-2); padding: 7px 10px; }
li { margin-block: 6px; }
</style>
