<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import DirectoryPage from './DirectoryPage.vue'
import { nodeAddress, proxyActions, proxyOptions, type NodeAddress, type ProxyGroup, type ProxyMachine, type ProxyNode, type ProxyService } from './proxy'

const props = defineProps<{ csrf: string; machineId?: string }>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const { busy, notice, error, mutate } = proxyActions(() => props.csrf, expired)
const filter = ref('')
const query = ref('')
const machines = proxyOptions<ProxyMachine>(() => '/machines', expired, 12000)
const services = proxyOptions<ProxyService>(() => '/services', expired)
const groups = proxyOptions<ProxyGroup>(() => '/groups', expired)
const machine = computed(() => props.machineId || filter.value)
const nodes = proxyOptions<ProxyNode>(() => '/nodes' + (machine.value ? '?machine_id=' + encodeURIComponent(machine.value) : ''), expired, 12000)
const lists = [machines, services, groups, nodes]
const loading = computed(() => lists.some(item => item.loading.value))
const failed = computed(() => lists.find(item => item.error.value)?.error.value)
const managed = computed(() => machines.items.value.filter(m => m.mode === 'subscription'))
const byId = computed(() => new Map(managed.value.map(m => [m.id, m])))
const pools = proxyOptions<{ id: string; name: string }>(() => managed.value.some(m => m.pool_id) ? '/egress-pools' : '', expired)
const poolNames = computed(() => new Map(pools.items.value.map(p => [p.id, p.name])))
const templates = computed(() => new Map(services.items.value.map(s => [s.id, s])))
const memberships = computed(() => {
  const map = new Map<string, string[]>()
  for (const g of groups.items.value) for (const id of g.endpoint_ids) {
    if (!map.has(id)) map.set(id, [])
    map.get(id)!.push(g.name)
  }
  return map
})
const rows = computed(() => nodes.items.value.filter(n => [n.name, n.id, n.host, n.listen_port, byId.value.get(n.machine_id)?.name,
  templates.value.get(n.service_id)?.name, ...(memberships.value.get(n.endpoint_id) ?? []), ...n.aliases.map(nodeAddress)]
  .join(' ').toLowerCase().includes(query.value.toLowerCase())))
const addressCount = computed(() => new Set(rows.value.flatMap(n => [n.endpoint_id, ...n.aliases.map(a => n.endpoint_id + nodeAddress(a))])).size)
const readyCount = computed(() => new Set(rows.value.filter(n => n.ready).map(n => n.machine_id)).size)
const migrations = computed(() => rows.value.filter(n => n.migration).length)
const dialog = ref<HTMLDialogElement>()
const selected = ref<ProxyNode>()
const labels = { new: '新建节点', copy: '复制节点', edit: '编辑节点', prepare: '准备迁移', switch: '切换入口',
  finish: '完成排空', rollback: '回退入口', cancel: '取消迁移', retry: '重发目标配置', handoff: '交接额度', publish: '发布机器配置' }
type Action = keyof typeof labels
const action = ref<Action>('new')
const creating = computed(() => action.value === 'new' || action.value === 'copy')
const name = ref('')
const serviceId = ref('')
const owner = ref('')
const groupId = ref('')
const host = ref('')
const port = ref(443)
const listen = ref(18443)
const fingerprint = ref('')
const weight = ref(1)
const enabled = ref(true)
const aliases = ref<NodeAddress[]>([])
const confirmed = ref(false)
const ttl = ref(300)
const template = computed(() => templates.value.get(serviceId.value))
const group = computed(() => groups.items.value.find(g => g.id === groupId.value))
const targets = computed(() => managed.value.filter(m => m.id !== selected.value?.machine_id))
const local = computed(() => template.value?.security_mode === 'none')
const stale = computed(() => {
  const n = selected.value
  if (!n) return false
  const next = nodes.items.value.find(item => item.id === n.id)
  return next?.revision !== n.revision || next.endpoint_revision !== n.endpoint_revision
})
const conflict = computed(() => {
  if (machine.value && machine.value !== owner.value) return false
  return nodes.items.value.some(n => n.machine_id === owner.value && n.listen_port === listen.value && (creating.value || n.id !== selected.value?.id))
})
function machineName(id: string) { return byId.value.get(id)?.name ?? id }
function egress(id: string) {
  const m = byId.value.get(id)
  if (!m) return '出口未知'
  return m.pool_id ? '出口池 ' + (poolNames.value.get(m.pool_id) ?? m.pool_id) : '本机默认出口'
}
function deployment(id: string) {
  const m = byId.value.get(id)
  if (!m || m.desired_revision === '0') return ''
  return '生效 v' + m.active_revision + ' / 期望 v' + m.desired_revision
}
function close() {
  dialog.value?.close()
  error.value = ''
  selected.value = undefined
}
function changeTemplate() {
  host.value = local.value ? '127.0.0.1' : ''
  fingerprint.value = ''
}
watch(machine, close)
function open(mode: Action, node?: ProxyNode) {
  selected.value = node
  action.value = mode
  notice.value = error.value = groupId.value = ''
  confirmed.value = false
  name.value = mode === 'copy' ? '' : node?.name ?? ''
  owner.value = mode === 'prepare' ? targets.value[0]?.id ?? '' : node?.machine_id ?? (machine.value || managed.value[0]?.id || '')
  serviceId.value = node?.service_id ?? services.items.value[0]?.id ?? ''
  host.value = node?.host ?? (local.value ? '127.0.0.1' : '')
  port.value = node?.port ?? 443
  listen.value = node?.listen_port ?? 18443
  weight.value = node?.weight ?? 1
  enabled.value = node?.enabled ?? true
  aliases.value = node?.aliases.map(a => ({ ...a })) ?? []
  fingerprint.value = node?.tls_certificate_sha256 ?? ''
  dialog.value?.showModal()
}
async function reload() {
  await Promise.all([...lists, pools].map(item => item.reload()))
}
async function done(text: string) {
  close()
  notice.value = text
  await reload()
}
function submit() {
  if (busy.value || stale.value) return
  const n = selected.value
  const mode = action.value
  if (creating.value) {
    if (!template.value || !owner.value || conflict.value || !name.value || !host.value) return
    void mutate({ method: 'POST', path: '/endpoints', body: {
      node_name: name.value, service_id: serviceId.value, machine_id: owner.value, host: host.value, port: port.value,
      listen_port: listen.value, weight: weight.value, tls_certificate_sha256: template.value.security_mode === 'tls' ? fingerprint.value.toLowerCase() : undefined,
      group_id: group.value?.id, group_revision: group.value?.revision
    } }, async () => done('已登记节点和入口。请核对外部映射并发布机器配置。'))
  } else if (!n) return
  else if (mode === 'edit') {
    if (conflict.value) return
    void mutate({ method: 'PUT', path: '/nodes/' + n.id, revision: n.revision, body: {
      name: name.value, endpoint_revision: n.endpoint_revision, weight: weight.value, listen_port: listen.value, enabled: enabled.value, aliases: aliases.value
    } }, async () => done('节点已保存。新增或重新启用的监听请核对机器发布回执。'))
  } else if (mode === 'publish') {
    void mutate<{ revision: string }>({ method: 'POST', path: '/machines/' + n.machine_id + '/releases', body: { expires_in_seconds: ttl.value } },
      async result => done(machineName(n.machine_id) + ' 已提交第 ' + result.revision + ' 版。就绪状态将在验证后更新。'))
  } else {
    const verify = mode === 'switch' || mode === 'rollback'
    if ((verify || mode === 'finish' || mode === 'handoff') && !confirmed.value) return
    void mutate({ method: 'POST', path: '/nodes/' + n.id + '/migrations', body: {
      action: mode, revision: n.revision, endpoint_revision: n.endpoint_revision,
      target_machine_id: mode === 'prepare' ? owner.value : undefined, listen_port: mode === 'prepare' ? listen.value : undefined,
      external_verified: verify, drained: mode === 'finish', accept_interruption: mode === 'handoff'
    } }, async () => done({ prepare: '已向目标机器发布，原机继续服务。验证回执和外部映射后再切换。',
      switch: '入口已切到目标机器，原机保留至排空。', finish: '迁移已完成。原机停止续发此节点，已签发的快照到期后失效。',
      retry: '目标配置已重新签发，请等待最新回执。', handoff: '已暂停原机此节点的额度续签。等待原机上报并结算余额后重发目标配置，也可取消迁移以恢复原机续签。',
      rollback: '入口已回退到原机，可重新切换或取消迁移。', cancel: '迁移已取消。目标机器停止续发此节点。' }[mode as 'prepare' | 'switch' | 'finish' | 'rollback' | 'cancel' | 'handoff' | 'retry']))
  }
}
</script>

<template>
  <div class="row between">
    <component :is="machineId ? 'h2' : 'h1'">代理节点</component>
    <div class="row"><button class="quiet" :disabled="busy || loading" @click="reload">刷新节点</button>
      <button :disabled="busy || loading || !!failed || !managed.length || !templates.size || (!!machineId && !byId.has(machineId))" @click="open('new')">新建节点</button>
    </div>
  </div>
  <p class="muted">一台机器可运行多个独立节点。订阅入口和别名共享节点的授权、监听与计量。变更按机器发布。</p>
  <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  <p v-if="failed" class="error" role="alert">{{ failed }}</p>
  <p v-else-if="loading" role="status" class="empty">正在读取节点…</p>
  <template v-else>
    <p v-if="!managed.length || (machineId && !byId.has(machineId))" class="empty">请先接入有订阅代理能力的机器，正向代理机器不能同时部署订阅代理。</p>
    <p v-else-if="!templates.size" class="empty">请先在“订阅线路”创建协议服务。</p>
    <div class="ops-metrics">
      <div><span>代理节点</span><b>{{ rows.length }}</b></div>
      <div><span>就绪机器</span><b class="good">{{ readyCount }}</b></div>
      <div><span>订阅入口与别名</span><b>{{ addressCount }}</b></div>
      <div><span>迁移中</span><b>{{ migrations }}</b></div>
    </div>
    <section class="panel records" aria-label="代理节点列表">
      <div class="ops-filter">
        <label>搜索节点<input v-model.trim="query" type="search" placeholder="节点、机器、服务、入口、端口或线路组"/></label>
        <label v-if="!machineId">所属机器<select v-model="filter"><option value="">全部机器</option>
          <option v-for="m in managed" :key="m.id" :value="m.id">{{ m.name }} · {{ m.fault_domain }}</option>
        </select></label>
        <button class="quiet" @click="query = filter = ''">重置</button>
      </div>
      <DirectoryPage :items="rows" :reset="machine + query" v-slot="{ rows: page }">
        <table class="ops-table"><thead><tr><th>节点与机器</th><th>服务与监听</th><th>订阅入口</th><th>状态</th><th>操作</th></tr></thead>
          <tbody><tr v-for="n in page" :key="n.id">
            <td data-label="节点与机器"><div><b>{{ n.name }}</b><small>{{ machineName(n.machine_id) }}</small>
              <small>{{ memberships.get(n.endpoint_id)?.join('、') || '未分组' }}</small></div></td>
            <td data-label="服务与监听"><div>{{ templates.get(n.service_id)?.name }} · {{ templates.get(n.service_id)?.protocol }}
              <small>{{ n.transport.toUpperCase() }} · 127.0.0.1:{{ n.listen_port }}</small><small>权重 {{ n.weight }} · {{ egress(n.machine_id) }}</small></div></td>
            <td data-label="订阅入口"><div><code>{{ nodeAddress(n) }}</code>
              <small v-for="alias in n.aliases" :key="nodeAddress(alias)">{{ nodeAddress(alias) }}</small></div></td>
            <td data-label="状态"><div><span :class="['tag', n.ready ? 'active' : 'pending']">{{ !n.enabled ? '已停用' : n.ready ? '就绪' : '待验证' }}</span>
              <small v-if="deployment(n.machine_id)">{{ deployment(n.machine_id) }}</small>
              <small v-if="n.migration">{{ machineName(n.migration.source_machine_id) }} → {{ machineName(n.migration.target_machine_id) }}</small>
              <small v-if="n.migration">v{{ n.migration.prepared_revision }} · {{ n.migration.switched ? '等待排空' : n.migration.target_ready ? '目标已验证' : '等待回执' }}</small>
              <small v-else-if="byId.get(n.machine_id)?.rejected">机器拒绝配置</small>
              <small v-if="n.migration?.quota_handoff">额度交接中，等待结算后重发</small></div></td>
            <td data-label="操作"><div class="row controls">
              <template v-if="!n.migration">
                <button class="link" @click="open('edit', n)">编辑节点</button>
                <button class="link" @click="open('copy', n)">复制</button>
                <button class="link" :disabled="!n.enabled" @click="open('prepare', n)">迁移</button>
                <button class="link" :disabled="!n.enabled" @click="open('publish', n)">发布</button>
              </template>
              <template v-else-if="n.migration.switched">
                <button class="link" @click="open('finish', n)">完成排空</button>
                <button class="link" @click="open('rollback', n)">回退入口</button>
              </template>
              <template v-else>
                <button class="link" :disabled="!n.migration.target_ready" @click="open('switch', n)">切换入口</button>
                <button class="link" @click="open('retry', n)">重发目标配置</button>
                <button v-if="n.migration.target_ready && !n.migration.quota_handoff" class="link" @click="open('handoff', n)">交接额度</button>
                <button class="link" @click="open('cancel', n)">取消迁移</button>
              </template>
            </div></td>
          </tr></tbody>
        </table>
      </DirectoryPage>
    </section>
  </template>
  <dialog ref="dialog" class="ops-dialog" aria-labelledby="node-title" @cancel.prevent="!busy && close()">
    <form @submit.prevent="submit">
      <h2 id="node-title">{{ labels[action] }}</h2>
      <fieldset :disabled="busy">
        <template v-if="creating">
          <label>所属机器<select required v-model="owner" :disabled="!!machineId && action === 'new'">
            <option v-for="m in managed" :key="m.id" :value="m.id">{{ m.name }} · {{ m.fault_domain }}</option></select></label>
          <label>协议服务<select v-model="serviceId" required @change="changeTemplate">
            <option v-for="s in services.items.value" :key="s.id" :value="s.id">{{ s.name }} · {{ s.protocol }} / {{ s.link_transport }} / {{ s.security_mode }}</option>
          </select></label>
        </template>
        <p v-else-if="selected">{{ selected.name }} · {{ machineName(selected.machine_id) }} · {{ nodeAddress(selected) }}</p>
        <template v-if="creating || action === 'edit'">
          <label>节点名称<input v-model.trim="name" maxlength="96" required/></label>
          <div class="ops-fields">
            <label>本机监听端口<input type="number" min="1024" max="65535" required v-model.number="listen"/></label>
            <label>权重<input type="number" min="1" max="1000" required v-model.number="weight"/></label>
          </div>
          <p v-if="conflict" class="error">此端口已有代理节点使用。</p>
          <template v-if="creating">
            <div class="ops-fields">
              <label>客户访问主机<input v-model.trim="host" required maxlength="253" :readonly="local"/></label>
              <label>客户访问端口<input type="number" min="1" max="65535" required v-model.number="port"/></label>
            </div>
            <label v-if="template?.security_mode === 'tls'">叶证书 SHA-256 指纹<input required v-model.trim="fingerprint" maxlength="64" pattern="[a-fA-F0-9]{64}"/></label>
            <label>线路组<select v-model="groupId"><option value="">暂不分组</option>
              <option v-for="g in groups.items.value" :key="g.id" :value="g.id">{{ g.name }} · {{ g.region }}</option></select></label>
            <p v-if="group" class="muted">该线路组的现有授权会覆盖新入口。发布前请确认机器上的外部映射和证书。</p>
            <p v-else class="muted">新入口不会继承用户授权。节点监听 127.0.0.1，请单独配置外部接入。</p>
          </template>
          <template v-else-if="selected">
            <label class="checkbox"><input type="checkbox" v-model="enabled"/>启用节点</label>
            <p v-if="!enabled" class="muted">停用后立即从新订阅中移除。最后一个监听停止续签，旧快照可能持续服务至租约到期。</p>
            <p v-if="selected.tls_certificate_sha256" class="muted">证书指纹 {{ selected.tls_certificate_sha256 }}</p>
            <div class="row between"><b>订阅别名</b><button type="button" class="quiet" :disabled="aliases.length >= 8" @click="aliases.push({ host: selected.host, port: selected.port })">添加别名</button></div>
            <div v-for="(item, i) in aliases" :key="i" class="alias">
              <label>主机<input required v-model.trim="item.host" maxlength="253"/></label>
              <label>端口<input required v-model.number="item.port" type="number" min="1" max="65535"/></label>
              <button type="button" class="link" @click="aliases.splice(i, 1)">移除</button>
            </div>
            <p class="muted">最多 8 个别名，与主入口共享一个监听。请确认域名与端口映射。主入口地址可在“线路目录”编辑。</p>
          </template>
        </template>
        <template v-else-if="action === 'publish'">
          <p>将发布这台机器上全部启用的订阅节点和当前授权。请先核对端口映射与证书。</p>
          <label>快照有效期（秒）<input type="number" min="15" max="86400" required v-model.number="ttl"/></label>
        </template>
        <template v-else-if="action === 'prepare'">
          <p v-if="!targets.length" class="empty">没有可供迁移的其他订阅机器。</p>
          <label v-else>目标机器<select v-model="owner" required><option v-for="m in targets" :key="m.id" :value="m.id">{{ m.name }} · {{ m.fault_domain }}</option></select></label>
          <label>目标监听端口<input required type="number" min="1024" max="65535" v-model.number="listen"/></label>
          <p class="muted">向目标机器发布全部订阅监听，沿用原入口、证书指纹和授权。准备完成后再验证外部访问并切换流量。</p>
        </template>
        <template v-else-if="selected?.migration">
          <p>原机 {{ machineName(selected.migration.source_machine_id) }} → 目标 {{ machineName(selected.migration.target_machine_id) }} · 127.0.0.1:{{ selected.migration.listen_port }}</p>
          <label v-if="action === 'switch' || action === 'rollback'" class="checkbox"><input required type="checkbox" v-model="confirmed"/>
            已验证{{ action === 'switch' ? '目标机器' : '原机器' }}的外部入口、别名、证书和实际访问，并已调整外部流量。</label>
          <label v-else-if="action === 'finish'" class="checkbox"><input required type="checkbox" v-model="confirmed"/>已确认原机存量连接排空，可以移除旧部署并结束回退窗口。</label>
          <template v-else-if="action === 'handoff'">
            <p class="error">仅在原机预留了全部额度、无法切换时使用。下次刷新将暂停原机此节点的授权，客户连接可能中断。等待旧快照到期、原机回传剩余额度并结算，再重发目标配置。</p>
            <label class="checkbox"><input required type="checkbox" v-model="confirmed"/>已安排维护窗口并接受交接期间的服务中断。</label>
          </template>
          <p v-else-if="action === 'retry'">重新编译并发布目标机器上全部启用的节点。额度尚未结算时请等待，不会提前转移已预留的额度。</p>
          <p v-else>撤销目标机上的临时部署。原机保留当前入口和授权。若已暂停续签，将重新下发原机配置，已预留的额度须等待结算。</p>
        </template>
      </fieldset>
      <p v-if="stale" class="error" role="alert">节点已更新，请关闭窗口后重新操作。</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between"><button type="button" class="quiet" :disabled="busy" @click="close">取消</button>
        <button :disabled="busy || stale || ((creating || action === 'edit') && conflict) || (action === 'prepare' && !owner)">{{ action === 'edit' ? '保存节点' : '确认' + labels[action] }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.row { flex-wrap: wrap; }
.controls { gap: 8px; }
fieldset { border: 0; margin: 0; padding: 0; min-width: 0; }
fieldset > label { margin-top: 14px; }
fieldset p { overflow-wrap: anywhere; }
.checkbox { display: flex; align-items: center; gap: 8px; }
.checkbox input { width: 17px; flex-shrink: 0; min-height: 17px; margin: 0; }
.alias { display: grid; grid-template-columns: 1fr 85px auto; align-items: end; gap: 10px; margin-top: 10px; }
.alias button { margin-bottom: 7px; }
.ops-filter { margin-top: 0; }
</style>
