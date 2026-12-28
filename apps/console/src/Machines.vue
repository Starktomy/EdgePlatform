<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'
import { message, request, RequestError } from '../../../packages/ui/http'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'

type Machine = {
  id: string
  name: string
  fault_domain: string
  lifecycle: string
  session_epoch: string
  forward_proxy: boolean
  owner_api?: string
  lease_until?: string
}
type Token = { id: string; value: string; expires_at: string; endpoints: string[] }
type Receipt = { resource_id: string }
type Probe = { id: string; state: string; receipt_id?: string; executed_under_epoch?: string; received_at?: string }
const states: Record<string, string> = {
  created: '待注册', enrolled: '已注册', online: '在线', unknown: '离线', revoked: '已撤销',
  queued: '等待连接', running: '等待回执', completed: '探测成功', failed: '探测失败', cancelled: '已取消'
}
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/machines'
const list = collection<Machine>(() => base, () => emit('expired'))
const controller = new AbortController()
const { signal } = controller
const name = ref('')
const domain = ref('')
const forwardProxy = ref(false)
const assigned = computed(() => list.items.some(m => m.forward_proxy && m.lifecycle !== 'revoked'))
const busy = ref(false)
const error = ref('')
const notice = ref('')
const token = ref<Token>()
const probe = ref<Probe>()
const target = ref('')
const removal = ref<Machine>()
const dialog = ref<HTMLDialogElement>()
const reason = ref('')
let timer: number | undefined
let tokenExpiry: number | undefined
let generation = 0
const refreshInterval = window.setInterval(() => {
  if (!document.hidden && !busy.value && !dialog.value?.open) void list.poll()
}, 4000)
onScopeDispose(() => {
  controller.abort()
  clearInterval(refreshInterval)
  clearTimeout(timer)
  clearTimeout(tokenExpiry)
  token.value = undefined
})

function failure(err: unknown) {
  if (signal.aborted) return
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}
async function write<T>(path: string, body: unknown) {
  return request<T>(base + path, { method: 'POST', csrf: props.csrf, signal, body })
}

async function submit(action: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  try { await action() } catch (err) { failure(err) }
  finally { busy.value = false }
}
async function create() {
  if (forwardProxy.value && assigned.value) {
    error.value = '已有正向代理节点，请取消勾选或先撤销原节点。'
    return
  }
  await write<Receipt>('', {
    name: name.value, fault_domain: domain.value, forward_proxy: forwardProxy.value
  })
  forwardProxy.value = false
  notice.value = '已创建 ' + name.value + '，请签发注册令牌。'
  name.value = domain.value = ''
  await list.refresh()
}
async function issue(m: Machine) {
  token.value = undefined
  clearTimeout(tokenExpiry)
  token.value = await write<Token>('/' + m.id + '/enrollments', {
    expires_at: new Date(Date.now() + 10 * 60 * 1000).toISOString()
  })
  tokenExpiry = window.setTimeout(() => { token.value = undefined }, 600000)
}
function download() {
  const issued = token.value
  if (!issued) return
  const url = URL.createObjectURL(new Blob([issued.value], { type: 'application/octet-stream' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'enroll-' + issued.id + '.token'
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  token.value = undefined
}
async function startProbe(m: Machine) {
  const current = ++generation
  clearTimeout(timer)
  target.value = m.name
  probe.value = undefined
  const path = '/' + m.id + '/probes'
  const result = await write<Receipt>(path, {})
  const url = base + path + '/' + result.resource_id
  const poll = async () => {
    try {
      const report = await request<Probe>(url, { signal })
      if (current !== generation || signal.aborted) return
      probe.value = report
      if (['queued', 'running'].includes(report.state)) timer = window.setTimeout(poll, 1500)
      else await list.reload()
    } catch (err) { failure(err) }
  }
  await poll()
}
async function revoke() {
  const m = removal.value
  if (!m) return
  await write<Receipt>('/' + m.id + '/revocations', { reason: reason.value })
  if (token.value?.id === m.id) token.value = undefined
  notice.value = m.name + ' 的证书和注册令牌已撤销。'
  await list.reload()
}
function confirmRevoke() {
  dialog.value?.close()
  void submit(revoke)
}
</script>

<template>
  <div class="eyebrow">设备管理</div>
  <h1>边缘节点</h1>
  <p class="muted">通过双向 gRPC 检查控制连接。链路探测不会更改节点配置。</p>
  <form class="panel create" @submit.prevent="submit(create)">
    <label>节点名称<input v-model.trim="name" name="machine" required maxlength="96" placeholder="edge-01" :disabled="busy"/></label>
    <label>故障域<input v-model.trim="domain" name="domain" required maxlength="96" placeholder="local-a" :disabled="busy"/></label>
    <label class="proxy-toggle">
      <span class="row">
        <input type="checkbox" name="forward_proxy" v-model="forwardProxy" :disabled="busy || (assigned && !forwardProxy)"/>
        启用正向代理
      </span>
      <small class="muted">{{ assigned ? '已有代理节点，撤销后可重新分配。' : '仅一台节点可提供本机 HTTP / SOCKS5 入口。' }}</small>
    </label>
    <button :disabled="busy">创建节点</button>
  </form>
  <p v-if="notice" role="status" class="notice">{{ notice }}</p>
  <p v-if="error" role="alert" class="error">{{ error }}</p>
  <RecordsPanel :list title="节点列表" name="节点">
    <table>
      <thead><tr><th>名称与节点编号</th><th>故障域</th><th>状态</th><th>控制实例与会话代次</th><th>操作</th></tr></thead>
      <tbody>
        <tr v-for="m in list.items" :key="m.id">
          <td data-label="节点"><div><b>{{ m.name }}</b>
            <span v-if="m.forward_proxy" class="tag proxy-role">正向代理</span><br/><code>{{ m.id }}</code></div></td>
          <td data-label="故障域">{{ m.fault_domain }}</td>
          <td data-label="状态"><span class="tag" :class="m.lifecycle">{{ states[m.lifecycle] ?? m.lifecycle }}</span></td>
          <td data-label="会话">
            <div v-if="m.owner_api"><code :title="m.owner_api">{{ m.owner_api.slice(0, 10) }}</code> · 第 {{ m.session_epoch }} 代
              <br/><small class="muted">租约至 {{ localTime(m.lease_until ?? null) }}</small></div>
            <span v-else>—</span>
          </td>
          <td data-label="操作">
            <div v-if="m.lifecycle !== 'revoked'" class="row actions">
              <button v-if="m.lifecycle === 'created'" :disabled="busy" @click="submit(() => issue(m))">签发令牌</button>
              <button v-else :disabled="busy" @click="submit(() => startProbe(m))">链路探测</button>
              <button class="quiet danger" :disabled="busy" @click="removal = m; reason = ''; dialog?.showModal()">撤销</button>
            </div>
            <span v-else>—</span>
          </td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
  <section class="panel records" v-if="token">
    <div class="row between">
      <h2>注册文件</h2>
      <button @click="download">下载一次性令牌</button>
    </div>
    <p>节点 <code>{{ token.id }}</code> · 有效至 {{ localTime(token.expires_at) }}</p>
    <p>控制地址 <code>{{ token.endpoints.join(',') }}</code></p>
    <p class="muted">仅可下载一次。重新签发将立即作废旧令牌。请妥善保管文件，注册成功后删除。</p>
  </section>
  <section class="panel records" v-if="probe" aria-label="探测结果">
    <div class="row between">
      <h2>链路探测 · {{ target }}</h2>
      <span class="tag" role="status">{{ states[probe.state] ?? probe.state }}</span>
    </div>
    <p>任务编号 <code>{{ probe.id }}</code></p>
    <p v-if="probe.receipt_id">回执编号 <code>{{ probe.receipt_id }}</code></p>
    <p v-if="probe.received_at" class="muted">第 {{ probe.executed_under_epoch }} 代会话 · 收到于 {{ localTime(probe.received_at) }}</p>
  </section>
  <dialog ref="dialog">
    <form @submit.prevent="confirmRevoke">
      <h2>撤销节点</h2>
      <p>撤销后，{{ removal?.name }} 的控制连接和证书将失效。此操作无法撤回。</p>
      <label>撤销原因<input required maxlength="256" v-model.trim="reason"/></label>
      <div class="row between">
        <button type="button" class="quiet" @click="dialog?.close()">取消</button>
        <button class="remove" :disabled="!reason || busy">确认撤销</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.create { display: flex; flex-wrap: wrap; align-items: end; gap: 16px; margin-top: 26px; }
.create label { flex: 1 1 230px; min-width: 0; }
.proxy-toggle span { gap: 8px; }
.proxy-toggle input { width: 18px; min-height: 18px; margin: 0; accent-color: var(--accent); }
.proxy-toggle small { font-weight: 400; font-size: 12px; }
.proxy-role { margin-left: 8px; }
.actions { flex-wrap: wrap; gap: 8px; }
.actions button { padding-inline: 13px; font-size: 14px; }
.danger { color: #ad2738; }
.remove { background: #ad2738; }
td, td div, p, h2 { overflow-wrap: anywhere; min-width: 0; }
td { white-space: normal; }
.online { background: #e5f7f1; color: #016152; }
.unknown, .revoked { background: #eef1f4; color: var(--muted); }
dialog { border: none; padding: 24px; border-radius: 14px; max-width: min(440px, 90%); color: var(--ink); }
dialog::backdrop { background: #10263788; }
dialog label { margin: 20px 0; }
@media (max-width: 780px) {
  .create button { width: 100%; }
  .actions { justify-content: flex-end; }
}
</style>
