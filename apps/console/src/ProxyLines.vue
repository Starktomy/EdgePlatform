<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { request, message, RequestError } from '../../../packages/ui/http'
import UsagePanel from '../../../packages/ui/UsagePanel.vue'
import ProxyServiceForm from './ProxyServiceForm.vue'
import { proxyActions, proxyBase, proxyDNSName, proxyFeatures, proxyOptions, releaseState, type ProxyMachine, type ProxyGroup,
  type ProxyService, type ProxyEndpoint } from './proxy'

type Receipt = { revision: string; state: string; expires_at: string; received_at?: string; error_code?: string }
const states: Record<string, string> = { verified: '验证通过', expired: '已过期', failed: '验证失败', pending: '待回执' }
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const { busy, notice, error, mutate } = proxyActions(() => props.csrf, expired)
const { items: machines, reload: loadMachines, error: machineError } = proxyOptions<ProxyMachine>(() => '/machines', expired, 5000)
const { items: services, reload: loadServices, error: serviceError } = proxyOptions<ProxyService>(() => '/services', expired)
const { items: endpoints, reload: loadEndpoints, error: endpointError } = proxyOptions<ProxyEndpoint>(() => '/endpoints', expired)
const { items: groups, reload: loadGroups, error: groupError } = proxyOptions<ProxyGroup>(() => '/groups', expired)
const nodes = computed(() => machines.value.filter(m => m.mode === 'subscription'))
const readError = computed(() => machineError.value || serviceError.value || endpointError.value || groupError.value)
const locked = computed(() => busy.value || !!readError.value)
const serviceID = ref('')
const machineID = ref('')
const host = ref('')
const port = ref(443)
const listenPort = ref(18443)
const weight = ref(1)
const cert = ref('')
const groupName = ref('')
const region = ref('')
const included = ref<string[]>([])
const service = computed(() => services.value.find(s => s.id === serviceID.value))
const listener = computed(() => ['quic', 'udp'].includes(service.value?.link_transport ?? '') ? 'UDP' : 'TCP')
const features = computed(() => proxyFeatures(service.value?.client_options ?? {}))
const invalidECHHost = computed(() => {
  const options = service.value?.client_options
  return !!options?.ech_public_name && !options.server_name && !!host.value && !proxyDNSName(host.value)
})
const ttl = ref(300)
const publishing = ref<ProxyMachine>()
const dialog = ref<HTMLDialogElement>()
const latest = ref<{ id: string; receipt: Receipt }>()
const inspecting = ref('')
let pending: AbortController | undefined
onScopeDispose(() => pending?.abort())

watch(services, list => {
  if (!list.some(item => item.id === serviceID.value)) serviceID.value = list[0]?.id ?? ''
})
watch(nodes, list => {
  if (!list.some(m => m.id === machineID.value)) machineID.value = list[0]?.id ?? ''
})
watch([serviceID, machineID], () => {
  cert.value = ''
  host.value = service.value?.security_mode === 'none' ? '127.0.0.1' : ''
})
watch(endpoints, list => { included.value = included.value.filter(id => list.some(e => e.id === id)) })

function machineName(id: string) { return machines.value.find(m => m.id === id)?.name ?? id }
function serviceName(id: string) { return services.value.find(s => s.id === id)?.name ?? id }
function address(ep: ProxyEndpoint) {
  return (ep.host.includes(':') ? '[' + ep.host + ']' : ep.host) + ':' + ep.port
}
const uniqueEndpoints = computed(() => [...new Map(endpoints.value.map(item => [item.id, item])).values()])
function placements(machine: string) { return endpoints.value.filter(e => e.machine_id === machine && e.enabled) }

function refresh() {
  notice.value = error.value = ''
  void Promise.all([loadServices(), loadMachines(), loadEndpoints(), loadGroups()])
}
async function created(id: string) {
  await loadServices()
  serviceID.value = id
  notice.value = '服务已创建，请选择节点并登记入口。'
  error.value = ''
}
function addEndpoint() {
  if (!service.value || !machineID.value || invalidECHHost.value) return
  void mutate({ path: '/endpoints', method: 'POST', body: {
    service_id: serviceID.value, machine_id: machineID.value, host: host.value, port: port.value,
    listen_address: '127.0.0.1', listen_port: listenPort.value, weight: weight.value,
    tls_certificate_sha256: service.value.security_mode === 'tls' ? cert.value.toLowerCase() : undefined
  } }, async result => {
    await loadEndpoints()
    if (!included.value.includes(result.resource_id)) included.value.push(result.resource_id)
    notice.value = '入口已登记，已为下方的新线路组选中该入口。'
  })
}
function addGroup() {
  void mutate({ path: '/groups', method: 'POST', body: {
    name: groupName.value, region: region.value, endpoint_ids: included.value
  } }, async () => {
    groupName.value = region.value = ''
    included.value = []
    await loadGroups()
    notice.value = '线路组已创建。请在“线路授权”分配权益，并发布相关节点的配置。'
  })
}

function review(m: ProxyMachine) {
  publishing.value = m
  notice.value = error.value = ''
  dialog.value?.showModal()
}
function close() {
  dialog.value?.close()
  publishing.value = undefined
  error.value = ''
}
function publish() {
  const machine = publishing.value
  if (!machine) return
  pending?.abort()
  void mutate<Receipt>({ path: '/machines/' + machine.id + '/releases', method: 'POST', body: {
    expires_in_seconds: ttl.value
  } }, async receipt => {
    close()
    latest.value = { id: machine.id, receipt }
    notice.value = '已提交 ' + machine.name + ' 的第 ' + receipt.revision + ' 版配置，请核对节点回执。'
    await loadMachines()
  })
}
async function inspect(id: string) {
  pending?.abort()
  const controller = new AbortController()
  pending = controller
  inspecting.value = id
  error.value = ''
  try {
    const receipt = await request<Receipt>(proxyBase + '/machines/' + id + '/releases', { signal: controller.signal })
    if (!controller.signal.aborted) {
      latest.value = { id, receipt }
      if (receipt.state === 'verified') await loadEndpoints()
    }
  } catch (err) {
    if (controller.signal.aborted) return
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  } finally {
    if (pending === controller) inspecting.value = ''
  }
}
watch(machines, list => {
  if (inspecting.value || busy.value || !latest.value) return
  const { id, receipt } = latest.value
  const machine = list.find(m => m.id === id)
  if (machine && (machine.desired_revision !== receipt.revision ||
    receipt.state === 'pending' && (machine.ready || machine.rejected))) void inspect(id)
})
</script>

<template>
  <div class="row between">
    <div><div class="eyebrow">代理运营</div><h1>订阅线路</h1></div>
    <button class="quiet" type="button" @click="refresh" :disabled="busy">刷新全部</button>
  </div>
  <p class="muted">创建服务、登记节点入口、组成线路组。通过“线路授权”绑定客户权益，再按节点发布。HTTP 和 SOCKS5 账号由正向代理节点提供。</p>
  <p v-if="notice" role="status" class="notice">{{ notice }}</p>
  <p v-if="readError || (error && !publishing)" role="alert" class="error">{{ readError || error }}</p>
  <div class="columns">
    <ProxyServiceForm :csrf="csrf" @expired="expired" @created="created"/>
    <section class="panel" aria-label="登记入口">
      <h2>2 · 登记入口</h2>
      <p class="muted">订阅展示客户访问地址。节点仅监听 127.0.0.1，外部接入需在节点单独配置。</p>
      <p v-if="!services.length" class="empty">请先创建协议服务</p>
      <template v-else>
        <label class="choose">协议服务<select v-model="serviceID" :disabled="busy">
          <option v-for="s in services" :key="s.id" :value="s.id">{{ s.name }} · {{ s.protocol }} / {{ s.link_transport }} / {{ s.security_mode }}</option>
        </select></label>
        <p class="muted" v-if="service">{{ listener }} 监听 · 至少 {{ service.min_ready }} 台就绪 · {{ service.flow_key || '默认流控' }}
          <template v-if="service.client_options?.server_name"> · SNI {{ service.client_options.server_name }}</template>
          <template v-if="service.client_options?.congestion_control"> · {{ service.client_options.congestion_control }}</template>
          <template v-if="service.client_options?.udp_over_stream"> · UDP over Stream</template>
          <template v-if="features"> · {{ features }}</template>
        </p>
        <p class="empty" v-if="!nodes.length">等待订阅代理节点接入。已分配正向代理的节点不参与订阅发布。</p>
        <form class="fields" @submit.prevent="addEndpoint" v-else-if="service">
          <label class="full">部署节点<select v-model="machineID" :disabled="busy" required>
            <option v-for="m in nodes" :key="m.id" :value="m.id">{{ m.name }} · {{ m.fault_domain }} · {{ m.online ? '在线' : '离线' }}</option>
          </select></label>
          <label>客户访问主机<input v-model.trim="host" maxlength="253" :readonly="service.security_mode === 'none'" :disabled="busy" placeholder="proxy.example.com" required/></label>
          <label>客户访问端口<input v-model.number="port" type="number" min="1" max="65535" :disabled="busy" required/></label>
          <label>本机监听端口<input v-model.number="listenPort" type="number" min="1024" max="65535" :disabled="busy" required/></label>
          <label>入口权重<input v-model.number="weight" type="number" min="1" max="1000" :disabled="busy" required/></label>
          <label v-if="service.security_mode === 'tls'" class="full">节点证书 SHA-256 指纹
            <input v-model.trim="cert" required maxlength="64" pattern="[0-9a-fA-F]{64}" :disabled="busy" placeholder="叶证书的 64 位十六进制摘要"/>
          </label>
          <p class="error full" role="alert" v-if="invalidECHHost">此服务使用入口主机作为 ECH 的服务器名称，请填写公网域名。</p>
          <button class="full" :disabled="locked || !machineID || !host || invalidECHHost">登记入口</button>
        </form>
      </template>
    </section>
  </div>
  <section class="panel records" aria-label="线路组">
    <h2>3 · 线路组</h2>
    <form @submit.prevent="addGroup" v-if="endpoints.length">
      <table>
        <thead><tr><th>选择</th><th>协议服务</th><th>访问地址</th><th>节点与监听端口</th><th>权重</th><th>目录状态</th></tr></thead>
        <tbody><tr v-for="ep in uniqueEndpoints" :key="ep.id">
          <td data-label="选择"><input type="checkbox" v-model="included" :aria-label="'加入 ' + address(ep)" :value="ep.id" :disabled="busy"/></td>
          <td data-label="协议服务">{{ serviceName(ep.service_id) }}</td>
          <td data-label="访问地址"><code>{{ address(ep) }} / {{ ep.transport }}</code></td>
          <td data-label="节点与监听端口"><span>{{ machineName(ep.machine_id) }} · {{ ep.listen_port }}</span></td>
          <td data-label="权重">{{ ep.weight }}</td>
          <td data-label="目录状态">{{ !ep.enabled ? '已停用' : ep.published_revision ? '已发布' : '待发布' }}</td>
        </tr></tbody>
      </table>
      <div class="fields group">
        <label>线路组名称<input v-model.trim="groupName" maxlength="96" required :disabled="busy"/></label>
        <label>线路区域<input v-model.trim="region" maxlength="96" required :disabled="busy"/></label>
        <button :disabled="locked || !region || !groupName || !included.length || included.length > 128">创建线路组</button>
      </div>
      <p class="muted">已选 {{ included.length }} 个入口，每组最多 128 个。</p>
    </form>
    <p v-else class="empty">暂无已登记入口</p>
    <details v-for="g in groups" :key="g.id">
      <summary>{{ g.name }} · {{ g.region }} · {{ g.endpoint_ids.length }} 个入口</summary>
      <p class="muted" v-for="ep in endpoints.filter(item => g.endpoint_ids.includes(item.id))" :key="ep.node_id">
        {{ serviceName(ep.service_id) }} · {{ address(ep) }} · {{ machineName(ep.machine_id) }}
      </p>
    </details>
  </section>
  <section class="panel records" aria-label="订阅发布">
    <div class="row between"><h2>4 · 订阅发布</h2>
      <button class="quiet" :disabled="busy" @click="loadMachines">刷新节点</button>
    </div>
    <p class="muted">每次发布包含本机全部已登记入口和当前授权。节点状态每 5 秒更新一次。</p>
    <table v-if="nodes.length">
      <thead><tr><th>节点</th><th>入口数</th><th>期望 / 生效版本</th><th>状态</th><th>操作</th></tr></thead>
      <tbody><tr v-for="m in nodes" :key="m.id">
        <td data-label="节点"><span>{{ m.name }} · {{ m.online ? '在线' : '离线' }}</span></td>
        <td data-label="入口数">{{ placements(m.id).length }}</td>
        <td data-label="期望 / 生效版本">{{ m.desired_revision }} / {{ m.active_revision }}</td>
        <td data-label="状态"><span class="tag" :class="{pending: !m.ready}">{{ releaseState(m) }}</span></td>
        <td data-label="操作"><div class="row">
          <button v-if="m.desired_revision !== '0'" class="quiet" @click="inspect(m.id)" :disabled="busy || inspecting === m.id">查看回执</button>
          <button @click="review(m)" :disabled="locked || !placements(m.id).length">发布配置</button>
        </div></td>
      </tr></tbody>
    </table>
    <p v-else class="empty">暂无订阅节点</p>
    <article v-if="latest">
      <b>{{ machineName(latest.id) }} · 第 {{ latest.receipt.revision }} 版 · {{ states[latest.receipt.state] }}</b>
      <p v-if="latest.receipt.error_code" class="error">{{ latest.receipt.error_code }}</p>
      <p class="muted">快照到期 {{ localTime(latest.receipt.expires_at) }}<template v-if="latest.receipt.received_at"> · 回执时间 {{ localTime(latest.receipt.received_at) }}</template></p>
    </article>
  </section>
  <UsagePanel title="代理用量" :path="proxyBase + '/usage'" @expired="expired"/>
  <dialog ref="dialog" aria-labelledby="publish-title" @cancel.prevent="!busy && close()">
    <form v-if="publishing" @submit.prevent="publish">
      <h2 id="publish-title">发布配置 · {{ publishing.name }}</h2>
      <p v-for="ep in placements(publishing.id)" :key="ep.id">{{ serviceName(ep.service_id) }} · {{ address(ep) }} → 127.0.0.1:{{ ep.listen_port }}</p>
      <p class="muted">将更新本机全部订阅入口。没有授权的账户无法连接。控制通道会在到期前续发配置。</p>
      <label class="choose">快照有效期（秒）<input type="number" v-model.number="ttl" min="15" max="86400" :disabled="busy" required/></label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between">
        <button class="quiet" type="button" :disabled="busy" @click="close">取消</button>
        <button :disabled="busy">确认发布</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.columns, .fields { display: grid; gap: 16px; grid-template-columns: repeat(2, minmax(0, 1fr)); align-items: start; margin-top: 20px; }
.fields { align-items: end; gap: 14px; }
.group { grid-template-columns: 1fr 1fr auto; }
.full { grid-column: 1 / -1; }
.choose { margin-top: 18px; }
.row { flex-wrap: wrap; }
td, label, h2, details, article, .row > div { white-space: normal; min-width: 0; overflow-wrap: anywhere; }
input[type=number] { width: 100%; }
input[type=checkbox] { width: 18px; min-height: 18px; margin: 0; accent-color: var(--accent); }
details, article { border-top: 1px solid var(--rule); padding-top: 16px; margin-top: 16px; }
summary { cursor: pointer; }
dialog { border: none; padding: 24px; border-radius: var(--radius); width: min(480px, 94vw); color: var(--ink); }
dialog::backdrop { background: var(--overlay); }
dialog .row { margin-top: 22px; }
@media (max-width: 850px) { .columns { grid-template-columns: minmax(0, 1fr); } }
@media (max-width: 560px) { .fields { grid-template-columns: minmax(0, 1fr); } }
</style>
