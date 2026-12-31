<script setup lang="ts">
import { computed, ref, watch, onScopeDispose } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'
import { message, request, RequestError } from '../../../packages/ui/http'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { proxyActions, proxyBase, proxyOptions, type ProxyGroup } from './proxy'

type Entitlement = { id: string; project_id: string; organization_id: string; product: string; valid_until: string }
type Right = { id: string; group_id: string; valid_until: string; follows_contract: boolean }
type QuotaBreakdown = {
  entitlement_id: string; pool_key: string; unit: string
  limit_units: string; consumed_units: string; reserved_units: string; entitlement_reserved_units: string; available_units: string
}

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const { busy, error, notice, mutate } = proxyActions(() => props.csrf, expired)
const query = ref('')
const filter = ref('')
const selected = ref<Entitlement>()
const group = ref('')
const until = ref('')
const dialog = ref<HTMLDialogElement>()
const withdrawal = ref<Right>()
const grants = collection<Entitlement>(() => proxyBase + '/entitlements' + (filter.value ? '?search=' + filter.value : ''), expired)
const { items: groups, error: groupError, reload: refreshGroups } = proxyOptions<ProxyGroup>(() => '/groups', expired)
const path = () => selected.value ? '/entitlements/' + selected.value.id + '/rights' : ''
const { items: rights, error: rightError, loading, reload: refreshRights } = proxyOptions<Right>(path, expired)
const available = computed(() => groups.value.filter(g => !rights.value.some(r => r.group_id === g.id)))
const locked = computed(() => busy.value || !!groupError.value || loading.value || !!rightError.value)
const quota = ref<QuotaBreakdown>()
const noQuota = ref(false)
let quotaRequest: AbortController | undefined
onScopeDispose(() => quotaRequest?.abort())
async function loadQuota(id?: string) {
  quotaRequest?.abort()
  quota.value = undefined
  noQuota.value = false
  if (!id) return
  quotaRequest = new AbortController()
  const { signal } = quotaRequest
  try {
    const data = await request<QuotaBreakdown>(proxyBase + '/entitlements/' + id + '/quota', { signal })
    if (!signal.aborted && data.entitlement_id === id) quota.value = data
  } catch (err) {
    if (signal.aborted) return
    if (err instanceof RequestError && err.status === 401) expired()
    else if (err instanceof RequestError && err.status === 404) noQuota.value = true
    else error.value = message(err)
  }
}
function formatQuota(v: string, unit: string) {
  const n = BigInt(v)
  if (unit !== 'bytes') return n.toLocaleString('zh-CN') + ' ' + unit
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let s = n, i = 0
  while (s >= 1024n && i < units.length - 1) { s = (s + 512n) / 1024n; i++ }
  return s.toLocaleString('zh-CN') + ' ' + units[i]
}
function groupName(id: string) {
  const item = groups.value.find(g => g.id === id)
  return item ? item.name + ' · ' + item.region : id
}

function open(item?: Entitlement) {
  error.value = notice.value = group.value = until.value = ''
  if (selected.value?.id === item?.id && item) void refreshRights()
  selected.value = item
  void loadQuota(item?.id)
}
watch(() => grants.items, items => {
  if (selected.value) open(items.find(e => e.id === selected.value?.id))
})
function search(value: string) {
  open()
  query.value = value
  if (filter.value === value) void grants.refresh()
  else filter.value = value
}
function review(right?: Right) {
  if (!selected.value || locked.value) return
  notice.value = error.value = ''
  if (!right) {
    if (!available.value.some(g => g.id === group.value)) return
    if (until.value) {
      const end = new Date(until.value).getTime()
      if (!(end > Date.now() && end <= Date.parse(selected.value.valid_until))) {
        error.value = '授权截止时间应晚于当前时间，且不能超过合同截止时间。'
        return
      }
    }
  }
  withdrawal.value = right
  dialog.value?.showModal()
}
function close() {
  dialog.value?.close()
  error.value = ''
  withdrawal.value = undefined
}
function submit() {
  if (!selected.value) return
  const right = withdrawal.value
  void mutate(right ? { method: 'DELETE', path: path() + '/' + right.id } : {
    method: 'POST', path: path(), body: {
      group_id: group.value, valid_until: until.value ? new Date(until.value).toISOString() : undefined
    }
  }, async () => {
    close()
    group.value = until.value = ''
    notice.value = right ? '已撤销该线路组授权。请在订阅线路页核对节点回执。' : '线路组已授权。已部署的节点将自动更新，新节点请在订阅线路页首次发布。'
    await refreshRights()
  })
}
</script>

<template>
  <div class="eyebrow">代理运营</div>
  <h1>线路授权</h1>
  <p class="muted">按有效订阅权益分配线路组。客户可以使用所有已授权线路组中达到就绪要求的入口。</p>
  <form class="row search" @submit.prevent="search(query)">
    <input aria-label="查找订阅权益" type="search" pattern="[0-9a-f]{32}" maxlength="32" v-model.trim="query"
      placeholder="完整组织、项目或权益编号" title="输入 32 位小写十六进制编号" :disabled="busy"/>
    <button :disabled="busy">查找</button>
    <button class="quiet" type="button" :disabled="busy" @click="search('')">全部</button>
  </form>
  <section v-if="selected" class="panel records" aria-label="管理线路授权">
    <div class="row between">
      <h2>{{ selected.product }}</h2>
      <div class="row">
        <button class="quiet" :disabled="busy" @click="refreshGroups(); refreshRights()">刷新授权</button>
        <button class="quiet" :disabled="busy" @click="open()">收起</button>
      </div>
    </div>
    <p>权益 <code>{{ selected.id }}</code></p>
    <p class="muted">项目 <code>{{ selected.project_id }}</code> · 合同截止 {{ localTime(selected.valid_until) }}</p>
    <p v-if="noQuota" role="status">当前账期尚无额度分配记录。</p>
    <div v-if="quota" class="row" style="flex-wrap: wrap; gap: 16px; margin: 10px 0; padding: 10px 12px; border: 1px solid var(--rule); border-radius: 8px">
      <span>项目周期总额 <b>{{ formatQuota(quota.limit_units, quota.unit) }}</b></span>
      <span>项目已预留 <b>{{ formatQuota(quota.reserved_units, quota.unit) }}</b></span>
      <span>该权益预留 <b>{{ formatQuota(quota.entitlement_reserved_units, quota.unit) }}</b></span>
      <span>项目已实耗 <b>{{ formatQuota(quota.consumed_units, quota.unit) }}</b></span>
      <span>当前可分配 <b>{{ formatQuota(quota.available_units, quota.unit) }}</b></span>
    </div>
    <p role="alert" v-if="groupError || rightError || error" class="error">{{ groupError || rightError || error }}</p>
    <p role="status" v-if="notice" class="notice">{{ notice }}</p>
    <form class="grant" @submit.prevent="review()" v-if="available.length">
      <label>线路组<select v-model="group" :disabled="locked" required>
        <option value="" disabled>选择线路组</option>
        <option v-for="g in available" :value="g.id" :key="g.id">{{ groupName(g.id) }} · {{ g.endpoint_ids.length }} 个入口</option>
      </select></label>
      <label>指定截止时间（本地时间）<input type="datetime-local" v-model="until" :disabled="locked"/></label>
      <button :disabled="locked || !group">添加授权</button>
    </form>
    <p v-if="!groups.length" class="muted">请在订阅线路页创建线路组。</p>
    <p v-else-if="available.length" class="muted">留空时随合同付费续费及对应续费退款调整。填写时间后保持该截止时间。</p>
    <article class="row between" v-for="r in rights" :key="r.id">
      <div><b>{{ groupName(r.group_id) }}</b><p class="muted">授权至 {{ localTime(r.valid_until) }} · {{ r.follows_contract ? '随合同调整' : '固定期限' }}</p></div>
      <button class="quiet" :disabled="locked" @click="review(r)">撤销授权</button>
    </article>
  </section>
  <RecordsPanel :list="grants" title="有效订阅权益" name="订阅权益">
    <table>
      <thead><tr><th>商品与权益编号</th><th>项目与组织编号</th><th>合同截止</th><th>操作</th></tr></thead>
      <tbody><tr v-for="g in grants.items" :key="g.id">
        <td data-label="商品与权益编号"><div><b>{{ g.product }}</b><br/><code>{{ g.id }}</code></div></td>
        <td data-label="项目与组织编号"><div><code>{{ g.project_id }}</code><br/><code class="muted">{{ g.organization_id }}</code></div></td>
        <td data-label="合同截止">{{ localTime(g.valid_until) }}</td>
        <td data-label="操作"><button class="quiet" :disabled="busy" @click="open(g)">管理授权</button></td>
      </tr></tbody>
    </table>
  </RecordsPanel>
  <dialog ref="dialog" aria-labelledby="rights-action" @cancel.prevent="!busy && close()">
    <h2 id="rights-action">{{ withdrawal ? '撤销授权' : '添加授权' }}</h2>
    <template v-if="selected">
      <p>{{ selected.product }} · {{ groupName(withdrawal?.group_id ?? group) }}</p>
      <p class="muted">权益 <code>{{ selected.id }}</code></p>
      <p v-if="withdrawal">客户订阅将移除此线路组。节点收到新版本后停止对应授权，其他线路组的授权仍有效。</p>
      <p v-else-if="until">固定授权至 {{ localTime(until) }}</p>
      <p v-else>随合同付费续费和对应续费退款调整，当前至 {{ localTime(selected.valid_until) }}</p>
      <p role="alert" v-if="error" class="error">{{ error }}</p>
      <div class="row between">
        <button class="quiet" :disabled="busy" @click="close">取消</button>
        <button :disabled="busy" @click="submit">{{ withdrawal ? '确认撤销授权' : '确认授权' }}</button>
      </div>
    </template>
  </dialog>
</template>

<style scoped>
.search { margin-top: 20px; flex-wrap: wrap; }
.search input { flex: 1 1 300px; max-width: 460px; }
.grant { display: grid; gap: 14px; grid-template-columns: 1fr 1fr auto; align-items: end; margin-top: 18px; }
.row { flex-wrap: wrap; }
h2, label, td, article div { min-width: 0; white-space: normal; overflow-wrap: anywhere; }
article { margin-top: 16px; border-top: 1px solid var(--rule); padding-top: 16px; }
article p { margin-top: 2px; }
dialog { border: none; padding: 24px; border-radius: var(--radius); width: min(480px, 94vw); color: var(--ink); }
dialog::backdrop { background: var(--overlay); }
dialog .row { margin-top: 22px; }
@media (max-width: 780px) { .grant { grid-template-columns: minmax(0, 1fr); } }
</style>
