<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { proxyActions, proxyOptions, releaseState, type ProxyMachine } from './proxy'

type Pool = { id: string; name: string; region: string; members: number }
type Member = { id: string; machine_id: string; ipv4?: string; ipv6?: string }
type Review = { action: '切换出口' | '恢复默认' | '移除成员' | '删除空池'; detail: string; apply: () => void }

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const { busy, notice, error, mutate } = proxyActions(() => props.csrf, expired)
const { items: machines, reload: refreshMachines, error: machineError } = proxyOptions<ProxyMachine>(() => '/machines', expired, 5000)
const { items: pools, reload: refreshPools, error: poolError } = proxyOptions<Pool>(() => '/egress-pools', expired)
const selected = ref('')
const pool = computed(() => pools.value.find(p => p.id === selected.value))
const memberPath = () => selected.value ? '/egress-pools/' + selected.value + '/members' : ''
const { items: members, reload: refreshMembers, loading: reading, error: memberError } = proxyOptions<Member>(memberPath, expired)
const byMachine = computed(() => new Map(machines.value.map(m => [m.id, m])))
const available = computed(() => machines.value.filter(m => !members.value.some(a => a.machine_id === m.id)))
const name = ref('')
const region = ref('')
const machine = ref('')
const ipv4 = ref('')
const ipv6 = ref('')
const dialog = ref<HTMLDialogElement>()
const review = ref<Review>()
const search = ref('')
const filtered = computed(() => machines.value.filter(m =>
  [m.name, m.fault_domain, m.id, poolName(m.pool_id)].join(' ').toLowerCase().includes(search.value.toLowerCase())))
const readError = computed(() => machineError.value || poolError.value || memberError.value)
const locked = computed(() => busy.value || !!readError.value)

watch(pools, list => {
  if (!list.some(p => p.id === selected.value)) selected.value = list[0]?.id ?? ''
})
watch(selected, () => { machine.value = ipv4.value = ipv6.value = '' })
watch(available, list => {
  if (!list.some(m => m.id === machine.value)) machine.value = list[0]?.id ?? ''
})

function poolName(id?: string) {
  return id ? pools.value.find(p => p.id === id)?.name ?? id : '本机默认'
}
function addresses(m: Member) { return [m.ipv4, m.ipv6].filter(Boolean).join(' · ') }
function reload() {
  error.value = notice.value = ''
  void Promise.all([refreshMachines(), refreshPools(), refreshMembers()])
}
function create() {
  void mutate({ path: '/egress-pools', method: 'POST', body: { name: name.value, region: region.value, exclusive_ip: false } }, async result => {
    name.value = region.value = ''
    selected.value = result.resource_id
    notice.value = '出口池已创建，请登记节点地址。'
    await refreshPools()
  })
}
function add() {
  void mutate({ path: memberPath(), method: 'POST', body: {
    machine_id: machine.value, ipv4: ipv4.value || undefined, ipv6: ipv6.value || undefined
  } }, async () => {
    ipv4.value = ipv6.value = ''
    notice.value = '地址已登记。切换出口后，节点将按本机授权检查地址。'
    await Promise.all([refreshMembers(), refreshPools()])
  })
}
function confirm(item: Review) {
  error.value = notice.value = ''
  review.value = item
  dialog.value?.showModal()
}
function close() {
  review.value = undefined
  error.value = ''
  dialog.value?.close()
}
function remove(member?: Member) {
  if (!pool.value) return
  const path = '/egress-pools/' + pool.value.id + (member ? '/members/' + member.id : '')
  confirm({
    action: member ? '移除成员' : '删除空池',
    detail: pool.value.name + ' · ' + (member ? addresses(member) : pool.value.region),
    apply: () => void mutate({ path, method: 'DELETE' }, async () => {
      close()
      notice.value = member ? '已从出口池移除该节点的地址。' : '空池已删除。'
      await Promise.all([refreshPools(), member ? refreshMembers() : undefined])
    })
  })
}
function select(target?: ProxyMachine, member?: Member) {
  if (!target) return
  const next = member ? poolName(selected.value) + '（' + addresses(member) + '）' : '本机默认'
  confirm({
    action: member ? '切换出口' : '恢复默认',
    detail: target.name + ' · ' + poolName(target.pool_id) + ' → ' + next,
    apply: () => void mutate({
      method: 'PUT', path: '/machines/' + target.id + '/egress', revision: target.revision,
      body: { member_id: member?.id ?? '' }
    }, async () => {
      close()
      notice.value = target.desired_revision === '0' ? '选择已保存，将在首次发布订阅配置时应用。' : '已提交出口变更，请核对下方节点回执。'
      await refreshMachines()
    })
  })
}
</script>

<template>
  <div class="row between">
    <div><div class="eyebrow">代理运营</div><h1>共享出口池</h1></div>
    <button class="quiet" :disabled="busy" @click="reload">刷新全部</button>
  </div>
  <p>出口池决定节点连接目标网站时使用的源 IP。切换会影响该节点的所有代理账户，客户连接的入口地址保持不变。</p>
  <p class="muted">只有一个出口时可沿用本机默认。要指定地址，请先在节点的 proxy.json 中授权，公网转发需在节点上单独启用。</p>
  <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  <p v-if="readError || (error && !review)" class="error" role="alert">{{ readError || error }}</p>
  <div class="layout">
    <section class="panel" aria-label="出口池列表">
      <h2>出口池</h2>
      <div class="pools">
        <button v-for="p in pools" :key="p.id" class="quiet row between" :aria-pressed="selected === p.id"
          :disabled="busy" @click="selected = p.id">
          <span>{{ p.name }}<small>{{ p.region }}</small></span><span>{{ p.members }} 台</span>
        </button>
      </div>
      <form @submit.prevent="create">
        <label>出口池名称<input v-model.trim="name" required maxlength="96" :disabled="busy" placeholder="如 美西共享出口"/></label>
        <label>区域<input v-model.trim="region" required maxlength="96" :disabled="busy" placeholder="如 las-vegas"/></label>
        <button :disabled="busy || !name || !region">创建出口池</button>
      </form>
    </section>
    <section class="panel" aria-label="节点地址">
      <div v-if="!pool" class="empty">创建或选择出口池后登记地址</div>
      <template v-else>
        <div class="row between">
          <h2>{{ pool.name }} · 节点地址</h2>
          <button class="quiet" :disabled="locked || reading || !!pool.members || !!members.length" @click="remove()">删除空池</button>
        </div>
        <p class="muted">每台节点可登记一组源地址。只填一种地址时，另一种地址的目标无法连接。</p>
        <form v-if="available.length" class="add" @submit.prevent="add">
          <label>代理节点<select v-model="machine" :disabled="busy || reading" required>
            <option v-for="m in available" :key="m.id" :value="m.id">{{ m.name }} · {{ m.fault_domain }} · {{ m.id.slice(0, 8) }}</option>
          </select></label>
          <label>IPv4 源地址<input v-model.trim="ipv4" maxlength="15" :disabled="busy" placeholder="192.0.2.10"/></label>
          <label>IPv6 源地址<input v-model.trim="ipv6" maxlength="39" :disabled="busy" placeholder="2001:db8::10"/></label>
          <button :disabled="locked || reading || !machine || (!ipv4 && !ipv6)">登记地址</button>
        </form>
        <p v-else-if="!machines.length" class="muted">尚无可选代理节点，请先接入节点并启用代理。</p>
        <article class="row between" v-for="m in members" :key="m.id">
          <div>
            <b>{{ byMachine.get(m.machine_id)?.name ?? m.machine_id }}</b>
            <small><code>{{ addresses(m) }}</code></small>
          </div>
          <div class="row">
            <span v-if="byMachine.get(m.machine_id)?.pool_id === pool.id" class="tag">已选用</span>
            <template v-else>
              <button class="quiet" :disabled="locked" @click="remove(m)">移除成员</button>
              <button :disabled="locked || !byMachine.has(m.machine_id)" @click="select(byMachine.get(m.machine_id), m)">切换出口</button>
            </template>
          </div>
        </article>
      </template>
    </section>
  </div>
  <section class="panel records" aria-label="节点回执">
    <div class="row between">
      <h2>节点回执</h2>
      <input type="search" v-model.trim="search" aria-label="筛选代理节点" placeholder="节点名称、编号、故障域或出口池"/>
    </div>
    <p class="muted">每 5 秒更新一次。已选出口为期望值，确认新版本生效后再撤下原地址。</p>
    <p class="empty" v-if="!filtered.length">{{ search ? '没有匹配的节点' : '暂无代理节点' }}</p>
    <table v-else>
      <thead><tr><th>节点</th><th>代理模式</th><th>已选出口</th><th>期望 / 生效版本</th><th>回执</th><th>操作</th></tr></thead>
      <tbody><tr v-for="m in filtered" :key="m.id">
        <td data-label="节点"><div><b>{{ m.name }}</b><small>{{ m.online ? '在线' : '离线' }} · {{ m.fault_domain }}</small></div></td>
        <td data-label="代理模式">{{ m.mode === 'forward' ? 'HTTP / SOCKS5' : '订阅代理' }}</td>
        <td data-label="已选出口"><span>{{ poolName(m.pool_id) }}</span></td>
        <td data-label="期望 / 生效版本">{{ m.desired_revision }} / {{ m.active_revision }}</td>
        <td data-label="回执"><span class="tag" :class="{ pending: !m.ready, rejected: m.rejected }">{{ releaseState(m) }}</span></td>
        <td data-label="操作">
          <button class="quiet" v-if="m.pool_id" :disabled="locked" @click="select(m)">恢复默认</button>
          <span class="muted" v-else>—</span>
        </td>
      </tr></tbody>
    </table>
  </section>
  <dialog ref="dialog" aria-labelledby="egress-action" @cancel.prevent="!busy && close()">
    <template v-if="review">
      <h2 id="egress-action">{{ review.action }}</h2>
      <p>{{ review.detail }}</p>
      <p v-if="review.action === '切换出口' || review.action === '恢复默认'" class="muted">此操作影响该节点的全部代理账户。已发布的配置将重新下发，首次发布需单独操作。</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between">
        <button class="quiet" :disabled="busy" @click="close">取消</button>
        <button :disabled="busy" @click="review.apply">确认{{ review.action }}</button>
      </div>
    </template>
  </dialog>
</template>

<style scoped>
.layout { display: grid; grid-template-columns: minmax(240px, 1fr) minmax(0, 2fr); gap: 16px; margin-top: 24px; align-items: start; }
.panel, label, .row > div, span { min-width: 0; overflow-wrap: anywhere; }
.pools, form { display: grid; gap: 12px; margin-top: 18px; }
.pools:empty { display: none; }
.pools button { text-align: left; white-space: normal; }
.pools button[aria-pressed=true] { background: var(--wash); color: var(--accent); border-color: var(--accent); }
small { display: block; color: var(--muted); font-weight: 400; }
.row { flex-wrap: wrap; }
.add { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.add label:first-child, .add button { grid-column: 1 / -1; }
.add button { justify-self: end; }
article { border-top: 1px solid var(--rule); padding-top: 18px; margin-top: 18px; }
td { white-space: normal; }
.rejected { color: var(--danger); background: var(--danger-bg); }
input[type=search] { max-width: 300px; }
dialog { border: none; padding: 24px; border-radius: var(--radius); width: min(440px, 94vw); color: var(--ink); }
dialog::backdrop { background: var(--overlay); }
dialog .row { margin-top: 22px; }
@media (max-width: 780px) {
  .layout, .add { grid-template-columns: minmax(0, 1fr); }
  .add button, input[type=search] { width: 100%; max-width: none; }
}
</style>
