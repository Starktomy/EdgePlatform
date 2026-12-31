<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref } from 'vue'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import { cdnBase, type Cluster, type ClusterMember } from './cdn'
import DirectoryPage from './DirectoryPage.vue'

const props = defineProps<{ csrf: string; machineID?: string }>()
const emit = defineEmits<{ expired: [] }>()
const controller = new AbortController()
const { signal } = controller
onScopeDispose(() => controller.abort())
type Machine = { id: string; name: string; lifecycle: string; fault_domain: string }
type MemberRow = ClusterMember & { addresses: string }
const clusters = ref<Cluster[]>([])
const machines = ref<Machine[]>([])
const search = ref('')
const active = ref<Cluster>()
const draft = ref<MemberRow[]>([])
const busy = ref(false)
const notice = ref('')
const error = ref('')
const name = ref('')
const region = ref('')
const selectedID = ref('')
const showNew = ref(false)
const members = computed(() => draft.value.filter(m => !props.machineID || m.machine_id === props.machineID))
const available = computed(() => machines.value.filter(m => (!props.machineID || m.id === props.machineID) && !draft.value.some(row => row.machine_id === m.id)))
const visible = computed(() => clusters.value.filter(c => [c.name, c.region, c.id].join(' ').toLowerCase().includes(search.value.toLowerCase())))
const assigned = computed(() => clusters.value.filter(c => includesMachine(c)).length)
const total = computed(() => clusters.value.filter(c => c.revision !== '0').length)
const unique = computed(() => new Set(clusters.value.flatMap(c => c.members.map(m => m.machine_id))).size)
const machine = (id: string) => machines.value.find(m => m.id === id)
const includesMachine = (c: Cluster) => c.members.some(m => m.machine_id === props.machineID)
const state = (c: Cluster) => c.revision === '0' ? '待启用' : props.machineID ? (includesMachine(c) ? '已加入' : '未加入') : '已启用'
const keyStore = new Map<string,string>()

async function perform(work: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  try { await work() }
  catch (err) {
    if (signal.aborted) return
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else if (err instanceof RequestError && err.status === 412) error.value = '集群已被其他人修改，请取消编辑、刷新后重试。'
    else error.value = message(err)
  } finally { busy.value = false }
}
function refresh() {
  return perform(async () => {
    const [list, nodes] = await Promise.all([
      pages<Cluster>(cdnBase + '/clusters', signal), pages<Machine>(cdnBase + '/machines', signal)
    ])
    if (signal.aborted) return
    clusters.value = list
    machines.value = nodes
  })
}
function edit(cluster: Cluster) {
  active.value = cluster
  draft.value = cluster.members.map(m => ({ ...m, addresses: m.listeners.join(', ') }))
  selectedID.value = props.machineID || ''
  showNew.value = false
  error.value = notice.value = ''
}
async function create() {
  await perform(async () => {
    const body = { name: name.value, region: region.value }
    const signature = JSON.stringify(body)
    const key = keyStore.get(signature) ?? crypto.randomUUID()
    keyStore.set(signature, key)
    const pool = await request<Pick<Cluster,'name' | 'region' | 'id'>>(cdnBase + '/pools', {
      method: 'POST', csrf: props.csrf, signal, key, body
    })
    keyStore.delete(signature)
    if (signal.aborted) return
    const next: Cluster = { ...pool, revision: '0', site_count: 0, members: [] }
    clusters.value.unshift(next)
    name.value = region.value = ''
    edit(next)
    notice.value = '资源池已登记。添加成员并保存后，站点才能选择这个集群。'
  })
}
function add() {
  if (!available.value.some(n => n.id === selectedID.value)) return
  const existing = clusters.value.flatMap(c => c.members).find(m => m.machine_id === selectedID.value)
  draft.value.push({
    machine_id: selectedID.value, addresses: existing?.listeners.join(', ') ?? '', listeners: [],
    weight: 100, priority: 1, site_limit: 128, enabled: true, drain: false
  })
  selectedID.value = props.machineID || ''
}
async function save() {
  const cluster = active.value
  if (!cluster || busy.value) return
  const rows = draft.value.map(({ addresses, ...row }) => ({ ...row, listeners: addresses.trim().split(/[,，\s]+/) }))
  if (cluster.site_count && !window.confirm('该集群已关联 ' + cluster.site_count + ' 个站点。保存将使之前的自动补位授权失效，需要在各站点重新预览。确认保存成员？')) return
  await perform(async () => {
    const body = { members: rows }
    const signature = JSON.stringify([cluster.id, cluster.revision, body])
    const key = keyStore.get(signature) ?? crypto.randomUUID()
    keyStore.set(signature, key)
    const result = await request<Cluster>(cdnBase + '/pools/' + cluster.id + '/cluster', {
      method: 'PUT', ifMatch: cluster.revision, key, csrf: props.csrf, signal, body
    })
    keyStore.delete(signature)
    if (signal.aborted) return
    clusters.value = clusters.value.map(c => c.id === result.id ? result : c)
    active.value = undefined
    notice.value = result.name + ' 已保存。请进入站点的“集群部署”预览并确认实际部署变更。'
  })
}
onMounted(refresh)
</script>

<template>
  <section class="cluster-manager" aria-label="CDN 集群管理">
    <div class="row between">
      <h2 v-if="machineID">所属集群 · {{ assigned }}</h2><h1 v-else>集群管理</h1>
      <div v-if="!active" class="row">
        <button class="quiet" :disabled="busy" @click="refresh">刷新集群</button>
        <button @click="showNew = !showNew" :disabled="busy">{{ showNew ? '取消创建' : '新建集群' }}</button>
      </div>
    </div>
    <p class="muted">机器能同时加入多个集群。只在站点确认部署后，才会向机器发布新配置。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <template v-if="!active">
      <div v-if="!machineID" class="ops-metrics">
        <div><span>已启用集群</span><b>{{ total }}</b></div>
        <div><span>成员机器 · 已去重</span><b>{{ unique }}</b></div>
        <div><span>待启用资源池</span><b>{{ clusters.length - total }}</b></div>
      </div>
      <form v-if="showNew" class="ops-filter panel" @submit.prevent="create">
        <label>集群名称<input required maxlength="96" v-model.trim="name" placeholder="香港精品"/></label>
        <label>调度区域<input required maxlength="96" v-model.trim="region" placeholder="hk"/></label>
        <button :disabled="busy || !name || !region">创建并选择成员</button>
      </form>
      <div class="panel records">
        <div class="row between"><h2>集群与资源池</h2>
          <label>搜索集群<input v-model.trim="search" type="search" placeholder="名称或调度区域"/></label>
        </div>
        <p v-if="busy" class="muted">正在读取集群…</p>
        <p v-else-if="!visible.length" class="muted">暂无匹配的 CDN 集群或独立资源池。</p>
        <DirectoryPage v-else :items="visible" :reset="search" v-slot="{ rows }">
          <table class="ops-table"><thead><tr><th>名称与区域</th><th>状态</th><th>成员</th><th>站点</th><th>操作</th></tr></thead>
            <tbody><tr v-for="c in rows" :key="c.id">
              <td data-label="集群"><div><b>{{ c.name }}</b><small>{{ c.region }}</small></div></td>
              <td data-label="状态"><span :class="['tag', c.revision !== '0' && (!machineID || includesMachine(c)) ? 'active' : 'pending']">{{ state(c) }}</span></td>
              <td data-label="成员">{{ c.members.length }} 台</td><td data-label="站点">{{ c.site_count }}</td>
              <td data-label="操作"><button class="quiet" @click="edit(c)">{{ machineID && !includesMachine(c) ? '加入集群' : '管理成员' }}</button></td>
            </tr></tbody>
          </table>
        </DirectoryPage>
      </div>
    </template>
    <form v-else class="panel records" @submit.prevent="save">
      <div class="row between"><h2>{{ active.name }} · {{ active.region }}</h2><span>版本 {{ active.revision }}</span></div>
      <p class="muted">优先级 1 为常规成员，2 至 1000 为备用成员。优先选择数值较小且权重较高的机器。容量按机器上全部站点计算。</p>
      <p class="muted">多个监听用逗号分隔，最多 8 个，端口相同。机器安装时要配置相同的地址集合，每个站点须授权完整集合。</p>
      <div v-if="!machineID || !members.length" class="ops-filter">
        <label>选择机器<select v-model="selectedID" :disabled="!!machineID || busy">
          <option value="" disabled>请选择 CDN 机器</option>
          <option v-for="m in available" :value="m.id" :key="m.id">{{ m.name }} · {{ m.fault_domain }}</option>
        </select></label>
        <button type="button" class="quiet" :disabled="busy || !selectedID || !available.length || draft.length >= 64" @click="add">添加成员</button>
      </div>
      <div v-for="m in members" :key="m.machine_id" class="member">
        <div class="row between">
          <b>{{ machine(m.machine_id)?.name || m.machine_id }} · {{ machine(m.machine_id)?.fault_domain || '未知故障域' }}</b>
          <button type="button" class="quiet" :disabled="busy" @click="draft = draft.filter(row => row.machine_id !== m.machine_id)">移出集群</button>
        </div>
        <label>CDN 监听地址<input v-model.trim="m.addresses" required maxlength="512" placeholder="192.0.2.1:443, [2001:db8::1]:443"/></label>
        <div class="ops-fields">
          <label>权重<input type="number" v-model.number="m.weight" required min="1" max="1000"/></label>
          <label>优先级<input type="number" v-model.number="m.priority" required min="1" max="1000"/></label>
          <label>站点容量<input type="number" v-model.number="m.site_limit" required min="1" max="128"/></label>
          <label>成员状态<select v-model="m.enabled"><option :value="true">启用</option><option :value="false">停用</option></select></label>
          <label>本集群调度<select v-model="m.drain"><option :value="false">可调度</option><option :value="true">排空</option></select></label>
        </div>
      </div>
      <div class="row actions">
        <button :disabled="busy || (!draft.length && active.revision === '0')">保存成员</button>
        <button class="quiet" type="button" :disabled="busy" @click="active = undefined">取消编辑</button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.cluster-manager { min-width: 0; overflow-wrap: anywhere; }
.row { flex-wrap: wrap; }
.panel, .error, .notice, .actions { margin-top: 16px; }
.member { padding-top: 16px; margin-top: 16px; border-top: 1px solid var(--rule); }
.member > label { margin-top: 10px; }
</style>
