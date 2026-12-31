<script setup lang="ts">
import { computed, ref } from 'vue'
import DirectoryPage from './DirectoryPage.vue'
import { proxyActions, proxyOptions, proxyFeatures, proxyDNSName, releaseState, type ProxyMachine, type ProxyGroup,
  type ProxyService, type ProxyEndpoint } from './proxy'

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: []; create: [] }>()
const expired = () => emit('expired')
const machines = proxyOptions<ProxyMachine>(() => '/machines', expired)
const services = proxyOptions<ProxyService>(() => '/services', expired)
const endpoints = proxyOptions<ProxyEndpoint>(() => '/endpoints', expired)
const groups = proxyOptions<ProxyGroup>(() => '/groups', expired)
const lists = [machines, services, endpoints, groups]
const loading = computed(() => lists.some(list => list.loading.value))
const failed = computed(() => lists.find(list => list.error.value)?.error.value)
const { busy, notice, error, mutate } = proxyActions(() => props.csrf, expired)
const nodeMap = computed(() => new Map(machines.items.value.map(m => [m.id, m])))
const serviceMap = computed(() => new Map(services.items.value.map(s => [s.id, s])))
const labels = { services: '协议服务', endpoints: '节点入口', groups: '线路分组' }
const tab = ref<keyof typeof labels>('services')
const search = ref('')
const protocol = ref('')
const status = ref('')
const reset = computed(() => JSON.stringify([tab.value, search.value, protocol.value, status.value]))
const protocols = computed(() => [...new Set(services.items.value.map(s => s.protocol))].sort())
const groupMap = computed(() => {
  const map = new Map<string, ProxyGroup[]>()
  for (const group of groups.items.value) for (const id of group.endpoint_ids) {
    if (!map.has(id)) map.set(id, [])
    map.get(id)!.push(group)
  }
  return map
})
const entries = computed(() => endpoints.items.value.map(ep => {
  const node = nodeMap.value.get(ep.machine_id)
  const service = serviceMap.value.get(ep.service_id)
  const address = (ep.host.includes(':') ? '[' + ep.host + ']' : ep.host) + ':' + ep.port
  const membership = groupMap.value.get(ep.id) ?? []
  const ready = !!(ep.enabled && node?.online && node.ready && !node.rejected && node.desired_revision === node.active_revision && ep.published_revision)
  const state = !ep.enabled ? '已停用' : !node ? '节点不可用' : !node.online ? '节点离线' : !ep.published_revision ? '待发布' : releaseState(node)
  const words = [ep.id, address, ep.machine_id, node?.name, node?.fault_domain, service?.name, ...membership.map(g => g.name + ' ' + g.region)].join(' ').toLowerCase()
  return { ep, node, service, address, membership, ready, state, words }
}))
const endpointMap = computed(() => new Map(entries.value.map(row => [row.ep.id, row])))
const catalog = computed(() => {
  const rows = services.items.value.map(service => ({ service, nodes: new Set<string>(), ready: new Set<string>(), entries: [] as typeof entries.value }))
  const byId = new Map(rows.map(row => [row.service.id, row]))
  for (const item of entries.value) {
    const row = byId.get(item.ep.service_id)
    if (!row) continue
    row.entries.push(item)
    row.nodes.add(item.ep.machine_id)
    if (item.ready) row.ready.add(item.ep.machine_id)
  }
  return rows
})
const query = computed(() => search.value.toLowerCase())
const serviceRows = computed(() => catalog.value.filter(row => (!protocol.value || row.service.protocol === protocol.value) &&
  (!status.value || (status.value === 'ready') === (row.ready.size >= row.service.min_ready)) &&
  ([row.service.id, row.service.name].join(' ').toLowerCase().includes(query.value) || row.entries.some(e => e.words.includes(query.value)))))
const endpointRows = computed(() => entries.value.filter(row => (!protocol.value || row.service?.protocol === protocol.value) &&
  (!status.value || (status.value === 'ready' ? row.ready : status.value === 'unused' ? !row.membership.length : !row.ready)) &&
  row.words.includes(query.value)))
const groupRows = computed(() => groups.items.value.filter(group => [group.id, group.name, group.region].join(' ').toLowerCase().includes(query.value) ||
  group.endpoint_ids.some(id => endpointMap.value.get(id)?.words.includes(query.value))))
function switchTab(key: typeof tab.value) {
  tab.value = key
  search.value = protocol.value = status.value = ''
}
const modal = ref<HTMLDialogElement>()
const service = ref<ProxyService>()
const group = ref<ProxyGroup>()
const endpoint = ref<ProxyEndpoint>()
const selectedEntry = computed(() => endpoint.value && endpointMap.value.get(endpoint.value.id))
const host = ref('')
const port = ref(443)
const needsDNS = computed(() => {
  const options = selectedEntry.value?.service?.client_options
  return !!options?.ech_public_name && !options.server_name && !proxyDNSName(host.value)
})
const copy = ref(false)
const name = ref('')
const minimum = ref(1)
const region = ref('')
const chosen = ref<string[]>([])
const memberFilter = ref('')
const matches = computed(() => [...new Map(entries.value.filter(row => row.words.includes(memberFilter.value.toLowerCase())).map(row => [row.ep.id, row])).values()])
const added = computed(() => chosen.value.filter(id => !group.value?.endpoint_ids.includes(id)))
const removed = computed(() => group.value?.endpoint_ids.filter(id => !chosen.value.includes(id)) ?? [])
function editService(row: ProxyService) {
  service.value = row
  group.value = endpoint.value = undefined
  name.value = row.name
  minimum.value = row.min_ready
  notice.value = error.value = ''
  modal.value?.showModal()
}
function editEndpoint(row: ProxyEndpoint) {
  service.value = group.value = undefined
  endpoint.value = row
  host.value = row.host
  port.value = row.port
  notice.value = error.value = ''
  modal.value?.showModal()
}
function editGroup(row: ProxyGroup, duplicate = false) {
  group.value = row
  service.value = endpoint.value = undefined
  copy.value = duplicate
  name.value = duplicate ? '' : row.name
  region.value = row.region
  chosen.value = [...row.endpoint_ids]
  memberFilter.value = notice.value = error.value = ''
  modal.value?.showModal()
}
async function refresh() {
  await Promise.all(lists.map(list => list.reload()))
}
function save() {
  const s = service.value
  const g = group.value
  const ep = endpoint.value
  if (ep && !needsDNS.value) {
    void mutate({ path: '/endpoints/' + ep.id + '/address', method: 'PUT', revision: ep.revision, body: { host: host.value, port: port.value } }, async () => {
      modal.value?.close()
      notice.value = '已更新入口地址。用户重新获取订阅后将使用新地址。'
      await endpoints.reload()
    })
  } else if (s) {
    void mutate({ path: '/services/' + s.id, method: 'PATCH', revision: s.revision, body: { name: name.value, min_ready: minimum.value } }, async () => {
      modal.value?.close()
      notice.value = '已保存服务。后续获取订阅时将使用新的名称和就绪门槛。'
      await services.reload()
    })
  } else if (g && chosen.value.length && chosen.value.length <= 128) {
    void mutate({ path: copy.value ? '/groups' : '/groups/' + g.id, method: copy.value ? 'POST' : 'PUT', revision: copy.value ? undefined : g.revision,
      body: { name: name.value, region: region.value, endpoint_ids: chosen.value } }, async () => {
      modal.value?.close()
      notice.value = copy.value ? '已创建线路组，未复制授权。' : '已保存线路组。成员变更会更新受影响节点的已发布配置，请核对节点回执。'
      await refresh()
    })
  }
}
</script>

<template>
  <div class="row between">
    <h1>线路目录</h1>
    <div class="row"><button class="quiet" :disabled="busy || loading" @click="refresh">刷新目录</button>
      <button @click="emit('create')">新建线路</button></div>
  </div>
  <p class="muted">按协议服务、节点入口和线路分组管理订阅。就绪数按在线且已生效的机器去重，用户可见线路还取决于授权和剩余额度。</p>
  <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  <p v-if="failed" class="error" role="alert">{{ failed }}</p>
  <p v-else-if="loading" class="empty" role="status">正在读取线路目录…</p>
  <template v-else>
    <div class="ops-metrics">
      <div><span>协议服务数</span><b>{{ catalog.length }}</b></div>
      <div><span>已登记入口</span><b>{{ endpointMap.size }}</b></div>
      <div><span>未分组入口</span><b>{{ [...endpointMap.values()].filter(e => !e.membership.length).length }}</b></div>
      <div><span>线路组数</span><b>{{ groups.items.value.length }}</b></div>
    </div>
    <section class="records panel" aria-label="线路资源">
      <div class="ops-tabs">
        <button v-for="(label, key) in labels" :key :aria-pressed="tab === key" @click="switchTab(key)">{{ label }}</button>
      </div>
      <div class="ops-filter">
        <label>搜索线路<input type="search" v-model.trim="search" placeholder="名称、节点、区域、地址或编号"/></label>
        <template v-if="tab !== 'groups'">
          <label>协议<select v-model="protocol"><option value="">全部协议</option><option v-for="p in protocols" :key="p">{{ p }}</option></select></label>
          <label>可用性<select v-model="status">
            <option value="">全部状态</option><option value="ready">已就绪</option><option value="pending">未就绪</option>
            <option v-if="tab === 'endpoints'" value="unused">未分组</option>
          </select></label>
        </template>
        <button class="quiet" @click="switchTab(tab)">重置</button>
      </div>
      <DirectoryPage v-if="tab === 'services'" :items="serviceRows" :reset v-slot="{ rows }">
        <table class="ops-table">
          <thead><tr><th>服务</th><th>协议与传输</th><th>入口 / 节点</th><th>就绪 / 最少</th><th>操作</th></tr></thead>
          <tbody><tr v-for="row in rows" :key="row.service.id">
            <td data-label="服务"><div><b>{{ row.service.name }}</b><small>{{ row.service.id }}</small></div></td>
            <td data-label="协议与传输"><div>{{ row.service.protocol }} · {{ row.service.link_transport }} / {{ row.service.security_mode }}
              <small>{{ proxyFeatures(row.service.client_options ?? {}) }}</small></div></td>
            <td data-label="入口 / 节点">{{ row.entries.length }} / {{ row.nodes.size }}</td>
            <td data-label="就绪 / 最少"><span :class="['tag', row.ready.size >= row.service.min_ready ? 'active' : 'pending']">{{ row.ready.size }} / {{ row.service.min_ready }}</span></td>
            <td data-label="操作"><button class="quiet" @click="editService(row.service)">编辑服务</button></td>
          </tr></tbody>
        </table>
      </DirectoryPage>
      <DirectoryPage v-else-if="tab === 'endpoints'" :items="endpointRows" :reset v-slot="{ rows }">
        <table class="ops-table">
          <thead><tr><th>访问地址</th><th>节点与本机端口</th><th>服务</th><th>线路组</th><th>节点状态</th><th>操作</th></tr></thead>
          <tbody><tr v-for="row in rows" :key="row.ep.node_id">
            <td data-label="访问地址"><div><code>{{ row.address }}</code><small>{{ row.ep.transport }} · 权重 {{ row.ep.weight }}</small></div></td>
            <td data-label="节点与端口">{{ row.node?.name ?? row.ep.machine_id }} · {{ row.ep.listen_port }}</td>
            <td data-label="服务">{{ row.service?.name ?? row.ep.service_id }}</td>
            <td data-label="线路组"><div><button v-for="g in row.membership" :key="g.id" class="link" @click="editGroup(g)">{{ g.name }}</button>
              <span v-if="!row.membership.length">未分组</span></div></td>
            <td data-label="节点状态"><span :class="['tag', row.ready ? 'active' : 'pending']">{{ row.state }}</span></td>
            <td data-label="操作"><button class="quiet" :disabled="!row.service" @click="editEndpoint(row.ep)">编辑入口</button></td>
          </tr></tbody>
        </table>
      </DirectoryPage>
      <DirectoryPage v-else :items="groupRows" :reset v-slot="{ rows }">
        <table class="ops-table">
          <thead><tr><th>线路组</th><th>区域</th><th>成员</th><th>操作</th></tr></thead>
          <tbody><tr v-for="g in rows" :key="g.id">
            <td data-label="线路组"><div><b>{{ g.name }}</b><small>v{{ g.revision }} · {{ g.id }}</small></div></td>
            <td data-label="区域">{{ g.region }}</td>
            <td data-label="成员"><details><summary>{{ g.endpoint_ids.length }} 个入口</summary>
              <small v-for="id in g.endpoint_ids" :key="id">{{ endpointMap.get(id)?.address ?? id }}</small></details></td>
            <td data-label="操作"><div class="row"><button class="quiet" @click="editGroup(g)">编辑分组</button>
              <button class="quiet" @click="editGroup(g, true)">复制分组</button></div></td>
          </tr></tbody>
        </table>
      </DirectoryPage>
    </section>
  </template>
  <dialog ref="modal" class="ops-dialog" aria-labelledby="directory-title" @cancel.prevent="!busy && modal?.close()">
    <form @submit.prevent="save">
      <h2 id="directory-title">{{ endpoint ? '编辑入口' : service ? '编辑服务' : copy ? '复制线路组' : '编辑线路组' }}</h2>
      <template v-if="endpoint">
        <p>{{ selectedEntry?.service?.name }} · {{ selectedEntry?.address }} · v{{ endpoint.revision }}</p>
        <label>客户访问主机<input v-model.trim="host" required maxlength="253" :disabled="busy"/></label>
        <label>客户访问端口<input type="number" min="1" max="65535" v-model.number="port" required :disabled="busy"/></label>
        <p v-if="needsDNS" class="error" role="alert">此 ECH 服务需要公网域名。</p>
        <p v-if="selectedEntry?.service?.security_mode === 'none'" class="muted">未启用加密的入口只允许回环 IP。</p>
        <p class="muted">此地址会用于所有已授权订阅。请先核对域名解析、证书和端口映射。本机监听端口 {{ endpoint.listen_port }} 保持不变。</p>
      </template>
      <label v-else>{{ service ? '服务名称' : '线路组名称' }}<input v-model.trim="name" required maxlength="96" :disabled="busy"/></label>
      <template v-if="service">
        <label>最少就绪节点数<input type="number" min="1" max="4294967295" v-model.number="minimum" required :disabled="busy"/></label>
        <p class="muted">{{ service.protocol }} / {{ service.link_transport }} · 如果用户有权使用的就绪节点不足，该服务会从其订阅中隐藏。</p>
      </template>
      <template v-else-if="group">
        <label>线路区域<input v-model.trim="region" required maxlength="96" :disabled="busy"/></label>
        <label>筛选入口<input type="search" v-model.trim="memberFilter" placeholder="按服务、节点或地址筛选"/></label>
        <div class="members">
          <label v-for="item in matches" :key="item.ep.id">
            <input type="checkbox" :value="item.ep.id" v-model="chosen" :disabled="busy"/>
            <span>{{ item.service?.name }} · {{ item.address }}<small class="muted">{{ item.node?.name ?? item.ep.machine_id }} · {{ item.state }}</small></span>
          </label>
          <p v-if="!matches.length" class="muted">没有匹配入口。</p>
        </div>
        <p>已选 {{ chosen.length }} / 128 个入口</p>
        <p class="muted" v-if="copy">只复制入口成员，新组需要单独授权。</p>
        <p class="muted" v-else>新增 {{ added.length }} 个，移出 {{ removed.length }} 个。变更将影响所有已授权客户。</p>
      </template>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <div class="row between"><button type="button" class="quiet" :disabled="busy" @click="modal?.close()">取消</button>
        <button :disabled="busy || (endpoint ? (!host || needsDNS || (host === endpoint.host && port === endpoint.port)) : !name || (!!group && (!region || !chosen.length || chosen.length > 128)))">{{ copy && group ? '创建副本' : '保存更改' }}</button></div>
    </form>
  </dialog>
</template>

<style scoped>
.ops-tabs { margin-top: 0; }
.members { max-height: 28vh; overflow: auto; }
.members label { display: flex; align-items: center; gap: 12px; padding: 10px 4px; border-top: 1px solid var(--rule); }
.members small { display: block; font-weight: 400; }
</style>
