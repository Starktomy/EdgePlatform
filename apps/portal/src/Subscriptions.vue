<script setup lang="ts">
import { computed, nextTick, onMounted, onScopeDispose, ref, watch } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'
import AccessPolicyDialog from '../../../packages/ui/AccessPolicyDialog.vue'
import { type AccountAccessPolicy } from '../../../packages/ui/proxyPolicy'

type Entitlement = { id: string; kind: string; state: string; valid_until?: string }
type Subscription = {
  id: string
  name: string
  format: string
  expires_at?: string
  state?: 'active' | 'pending' | 'expired' | 'revoked'
  credential_generation?: string
  ready_endpoints?: number
  follows_contract?: boolean
  access_policy: AccountAccessPolicy
}
type Issued = { id: string; value: string; url?: string; urls?: string[]; expires_at?: string }
type IssuedLink = { id: string; name: string; link: string; backups: string[]; expiresAt?: string }
type PendingAction =
  | { kind: 'rotate-token'; item: Subscription }
  | { kind: 'rotate-identity'; item: Subscription }
  | { kind: 'revoke'; item: Subscription }

const props = defineProps<{ project: string; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/projects/' + encodeURIComponent(props.project)
const rightsPath = base + '/entitlements'
const path = base + '/proxy/subscriptions'

const rights = ref<Entitlement[]>([])
const subscriptions = ref<Subscription[]>([])
const loading = ref(true)
const busy = ref(false)
const readError = ref('')
const error = ref('')
const notice = ref('')
const selectedEntitlement = ref('')
const name = ref('')
const expiresLocal = ref('')
const issued = ref<IssuedLink>()
const copied = ref(false)
const secretPanel = ref<HTMLElement>()
const pendingAction = ref<PendingAction>()
const actionDialog = ref<HTMLDialogElement>()

const availableRights = computed(() => rights.value.filter(right =>
  right.kind === 'subscription' && right.state === 'active' && !!right.valid_until &&
  Date.parse(right.valid_until) > Date.now()))
const selectedRight = computed(() => availableRights.value.find(right => right.id === selectedEntitlement.value))
const zeroReady = computed(() => subscriptions.value.some(item =>
  item.state === 'active' && (item.ready_endpoints ?? 0) === 0))
const actionTitle = computed(() => {
  if (!pendingAction.value) return ''
  if (pendingAction.value.kind === 'revoke') return '撤销 ' + pendingAction.value.item.name + '？'
  return pendingAction.value.kind === 'rotate-identity' ? '更换订阅身份和链接？' : '更换订阅链接？'
})
const actionText = computed(() => {
  if (!pendingAction.value) return ''
  switch (pendingAction.value.kind) {
    case 'rotate-token':
      return '旧链接会立即失效，客户端身份版本保持不变；新的订阅链接只显示一次。'
    case 'rotate-identity':
      return '旧链接会立即失效；后台会把旧身份版本标记为撤销。节点收到新配置后，旧客户端凭据不能再连接，新链接只显示一次。'
    case 'revoke':
      return '撤销后订阅链接和凭据都将失效，无法恢复；不会影响其他订阅或项目权益。'
  }
})
const stateNames: Record<string, string> = {
  active: '可用', pending: '等待发布', expired: '已过期', revoked: '已撤销'
}

let readController: AbortController | undefined
let clearTimer: number | undefined
const scope = new AbortController()
const { signal } = scope

function clearIssued() {
  if (clearTimer !== undefined) {
    window.clearTimeout(clearTimer)
    clearTimer = undefined
  }
  issued.value = undefined
  copied.value = false
}

function cancelRead() {
  readController?.abort()
  readController = undefined
}

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) {
    clearIssued()
    emit('expired')
    return ''
  }
  return message(err)
}

async function refresh(background = false) {
  if (signal.aborted || (background && (readController || busy.value || document.hidden))) return
  cancelRead()
  const read = new AbortController()
  readController = read
  if (!background) {
    loading.value = true
    error.value = ''
  }
  try {
    const [nextRights, nextSubscriptions] = await Promise.all([
      pages<Entitlement>(rightsPath, read.signal),
      pages<Subscription>(path, read.signal)
    ])
    if (read.signal.aborted) return
    readError.value = ''
    rights.value = nextRights
    subscriptions.value = nextSubscriptions
    if (!availableRights.value.some(right => right.id === selectedEntitlement.value)) {
      selectedEntitlement.value = availableRights.value[0]?.id ?? ''
    }
  } catch (err) {
    if (read.signal.aborted) return
    if (err instanceof RequestError && [403, 404].includes(err.status)) {
      clearIssued()
      rights.value = []
      subscriptions.value = []
    }
    readError.value = handle(err)
  } finally {
    if (readController === read) {
      readController = undefined
      loading.value = false
    }
  }
}

defineExpose({ refresh: () => refresh() })

watch(availableRights, next => {
  if (!next.some(right => right.id === selectedEntitlement.value)) {
    selectedEntitlement.value = next[0]?.id ?? ''
  }
})

async function showIssued(result: Issued, label: string) {
  clearIssued()
  const link = result.url || (window.location.origin + '/s/' + encodeURIComponent(result.value))
  const backups = (result.urls ?? []).filter(item => item && item !== link)
  issued.value = { id: result.id, name: label, link, backups, expiresAt: result.expires_at }
  clearTimer = window.setTimeout(clearIssued, 120000)
  await nextTick()
  secretPanel.value?.focus()
}

async function copyBackup(link: string) {
  try {
    await navigator.clipboard.writeText(link)
    notice.value = '已复制备用订阅链接。'
  } catch {
    error.value = '无法写入剪贴板，请手动复制备用链接。'
  }
}

function expiryValue() {
  if (!expiresLocal.value) return undefined
  const value = new Date(expiresLocal.value)
  if (!Number.isFinite(value.getTime())) return undefined
  return value.toISOString()
}

function validateExpiry() {
  if (!expiresLocal.value) return ''
  const value = new Date(expiresLocal.value)
  if (!Number.isFinite(value.getTime()) || value.getTime() <= Date.now()) return '订阅到期时间必须晚于当前时间。'
  if (selectedRight.value?.valid_until && value.getTime() > Date.parse(selectedRight.value.valid_until)) {
    return '订阅到期时间不能晚于所选权益的到期时间。'
  }
  return ''
}

async function create() {
  if (busy.value || loading.value || readError.value || signal.aborted) return
  const label = name.value.trim()
  if (!selectedEntitlement.value || !label) {
    error.value = '请选择订阅权益并填写名称。'
    return
  }
  const expiryError = validateExpiry()
  if (expiryError) {
    error.value = expiryError
    return
  }
  busy.value = true
  error.value = notice.value = ''
  clearIssued()
  cancelRead()
  const body: Record<string, string> = {
    entitlement_id: selectedEntitlement.value, name: label, format: 'sing-box'
  }
  const expiry = expiryValue()
  if (expiry) body.expires_at = expiry
  try {
    const result = await request<Issued>(path, {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(), body, signal
    })
    if (signal.aborted) return
    await showIssued(result, label)
    name.value = ''
    expiresLocal.value = ''
  } catch (err) {
    if (signal.aborted) return
    error.value = err instanceof RequestError && err.status === 409
      ? '该权益可能已有生效订阅，或状态已变化。已刷新列表；若上次创建成功但未保存链接，请对现有订阅更换链接。'
      : handle(err)
  } finally {
    busy.value = false
    if (!signal.aborted) await refresh(true)
  }
}

function ask(kind: PendingAction['kind'], item: Subscription) {
  if (busy.value || readError.value || signal.aborted) return
  pendingAction.value = { kind, item } as PendingAction
  actionDialog.value?.showModal()
}

function cancelAction() {
  actionDialog.value?.close()
  pendingAction.value = undefined
}

async function performRotation(item: Subscription, identity: boolean) {
  busy.value = true
  error.value = notice.value = ''
  clearIssued()
  cancelRead()
  try {
    const result = await request<Issued>(path + '/' + encodeURIComponent(item.id) + '/rotations', {
      method: 'POST', csrf: props.csrf, key: crypto.randomUUID(),
      body: { rotate_identity: identity }, signal
    })
    if (signal.aborted) return
    await showIssued(result, item.name)
  } catch (err) {
    if (signal.aborted) return
    error.value = err instanceof RequestError && [404, 409, 412].includes(err.status)
      ? '订阅状态或链接已变化，已刷新最新状态，请重新操作。'
      : handle(err)
  } finally {
    busy.value = false
    if (!signal.aborted) await refresh(true)
  }
}

async function revoke(item: Subscription) {
  busy.value = true
  error.value = notice.value = ''
  clearIssued()
  cancelRead()
  try {
    await request<unknown>(path + '/' + encodeURIComponent(item.id), {
      method: 'DELETE', csrf: props.csrf, key: crypto.randomUUID(), signal
    })
    if (signal.aborted) return
    notice.value = '订阅已撤销。节点同步新配置后，旧链接和凭据不再可用。'
  } catch (err) {
    if (signal.aborted) return
    error.value = err instanceof RequestError && [404, 409, 412].includes(err.status)
      ? '订阅状态已变化，已刷新最新状态。' : handle(err)
  } finally {
    busy.value = false
    if (!signal.aborted) await refresh(true)
  }
}

async function confirmAction() {
  const action = pendingAction.value
  actionDialog.value?.close()
  pendingAction.value = undefined
  if (!action) return
  if (action.kind === 'revoke') await revoke(action.item)
  else await performRotation(action.item, action.kind === 'rotate-identity')
}

async function copyLink() {
  if (!issued.value) return
  try {
    await navigator.clipboard.writeText(issued.value.link)
    copied.value = true
  } catch {
    error.value = '无法访问剪贴板，请手动选择并复制链接。'
  }
}

onMounted(() => {
  void refresh()
  window.addEventListener('pagehide', clearIssued)
})

onScopeDispose(() => {
  scope.abort()
  cancelRead()
  clearIssued()
  window.removeEventListener('pagehide', clearIssued)
})
</script>

<template>
  <section class="records panel subscriptions" aria-labelledby="subscription-title">
    <div class="row between">
      <h2 id="subscription-title">sing-box 订阅</h2>
      <button class="quiet" type="button" :disabled="loading || busy" @click="refresh()">刷新</button>
    </div>
    <p class="muted">客户端格式固定为 sing-box。每份有效订阅权益可创建一个身份；下载链接只在创建或轮换后显示一次。</p>
    <p v-if="readError || error" class="error" role="alert">{{ readError || error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <div v-if="issued" ref="secretPanel" class="notice secret" tabindex="-1" data-sensitive role="status">
      <div class="row between">
        <strong>{{ issued.name }} 的订阅链接仅显示一次，2 分钟后自动隐藏。</strong>
        <button class="quiet" type="button" @click="clearIssued">我已保存</button>
      </div>
      <p class="muted">刷新或离开页面后不会再次显示；服务端只保存令牌摘要。</p>
      <div class="link-row row">
        <code>{{ issued.link }}</code>
        <button class="quiet" type="button" @click="copyLink">{{ copied ? '已复制' : '复制链接' }}</button>
      </div>
      <template v-if="issued.backups.length">
        <p class="muted">备用订阅域名链接（可随时切换）：</p>
        <div v-for="alt in issued.backups" :key="alt" class="link-row row">
          <code>{{ alt }}</code>
          <button class="quiet" type="button" @click="copyBackup(alt)">复制备用</button>
        </div>
      </template>
      <p v-if="issued.expiresAt" class="muted">链接有效至 {{ localTime(issued.expiresAt) }}</p>
      <p class="muted">当前没有可下载线路时，打开链接会返回 no_ready_endpoints；请等待节点完成发布。</p>
    </div>

    <form v-if="!readError && availableRights.length" class="subscription-create" @submit.prevent="create">
      <h3>新建订阅</h3>
      <div class="form-grid">
        <label>订阅权益
          <select v-model="selectedEntitlement" name="subscription_entitlement" required :disabled="busy">
            <option v-for="right in availableRights" :key="right.id" :value="right.id">
              {{ right.id.slice(0, 8) }} · 至 {{ localTime(right.valid_until ?? null) }}
            </option>
          </select>
        </label>
        <label>订阅名称
          <input v-model.trim="name" name="subscription_name" maxlength="256" required
            placeholder="例如：我的订阅" :disabled="busy"/>
        </label>
        <label>过期时间（可选）
          <input v-model="expiresLocal" name="subscription_expires" type="datetime-local" :disabled="busy"
            aria-describedby="subscription-expiry-hint"/>
        </label>
        <button type="submit" :disabled="busy || !selectedEntitlement || !name.trim()">创建订阅</button>
      </div>
      <p id="subscription-expiry-hint" class="muted">
        客户端格式固定为 sing-box。留空时随合同付费续费调整。指定时间后保持固定期限，不能晚于所选权益到期时间。
      </p>
    </form>
    <p v-else-if="!loading && !readError && !availableRights.length" class="empty">
      {{ subscriptions.length ? '当前没有生效且未过期的订阅权益，无法新建订阅。' : '当前项目暂无订阅权益，请先购买订阅代理套餐。' }}
    </p>
    <p v-if="!loading && !readError && zeroReady" class="notice warning" role="status">
      当前订阅没有已发布且健康的线路（ready_endpoints 为 0）。订阅链接仍可保存，但下载会等待节点发布线路。
    </p>

    <p v-if="loading && !subscriptions.length" class="empty" role="status">正在读取订阅…</p>
    <template v-else-if="subscriptions.length">
      <table class="subscription-table">
        <thead>
          <tr><th>订阅</th><th>状态</th><th>身份版本</th><th>可用线路</th><th>到期时间</th><th>操作</th></tr>
        </thead>
        <tbody>
          <tr v-for="item in subscriptions" :key="item.id">
            <td data-label="订阅"><div><b>{{ item.name }}</b><small>{{ item.format || 'sing-box' }}</small><code>{{ item.id }}</code></div></td>
            <td data-label="状态">
              <span class="tag" :class="item.state">{{ stateNames[item.state ?? 'pending'] ?? item.state }}</span>
              <small v-if="item.state === 'active' && (item.ready_endpoints ?? 0) === 0">等待节点线路</small>
              <small v-else-if="item.state === 'pending'">等待发布就绪</small>
              <small v-else-if="item.state === 'expired'">链接或权益已过期</small>
            </td>
            <td data-label="身份版本">v{{ item.credential_generation || '—' }}</td>
            <td data-label="可用线路">{{ item.ready_endpoints ?? 0 }} 条</td>
            <td data-label="到期时间"><div>{{ localTime(item.expires_at ?? null) }}<small v-if="item.follows_contract">随合同续费</small></div></td>
            <td data-label="操作">
              <div v-if="item.state === 'active'" class="row actions">
                <AccessPolicyDialog :csrf="csrf" :path="path + '/' + item.id + '/access-policy'"
                  :policy="item.access_policy" :label="item.name" @saved="refresh()"
                  @refresh="refresh()" @expired="emit('expired')"/>
                <button class="quiet" type="button" :disabled="busy || !!readError" @click="ask('rotate-token', item)">换链接</button>
                <button class="quiet" type="button" :disabled="busy || !!readError" @click="ask('rotate-identity', item)">换身份和链接</button>
                <button class="quiet danger" type="button" :disabled="busy || !!readError" @click="ask('revoke', item)">撤销</button>
              </div>
              <span v-else>—</span>
            </td>
          </tr>
        </tbody>
      </table>
      <p class="muted">轮换链接不会改变客户端身份；轮换身份会生成新的凭据版本并在节点同步后撤销旧版本。撤销不可恢复。</p>
    </template>

    <dialog ref="actionDialog" aria-labelledby="subscription-action-title" @close="pendingAction = undefined">
      <h2 id="subscription-action-title">{{ actionTitle }}</h2>
      <p>{{ actionText }}</p>
      <div class="row between">
        <button class="quiet" type="button" autofocus @click="cancelAction">取消</button>
        <button :class="{ remove: pendingAction?.kind === 'revoke' }" type="button" :disabled="busy" @click="confirmAction">
          {{ pendingAction?.kind === 'revoke' ? '确认撤销' : '确认更换' }}
        </button>
      </div>
    </dialog>
  </section>
</template>

<style scoped>
.subscription-create { margin-top: 18px; }
.subscription-create h3 { margin: 0; font-size: 16px; }
.form-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr));
  gap: 14px; align-items: end; margin-top: 14px;
}
.form-grid button { min-height: 44px; justify-self: start; }
.secret { margin-top: 16px; overflow-wrap: anywhere; }
.secret > div { margin-top: 8px; }
.secret .link-row { align-items: flex-start; flex-wrap: wrap; gap: 10px; }
.secret code { user-select: all; flex: 1 1 320px; white-space: normal; word-break: break-all; font-size: 14px; }
.warning { color: var(--warning); background: var(--warning-bg); }
td, td div { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
td small, td code { display: block; }
td small { color: var(--muted); }
.actions { flex-wrap: wrap; gap: 8px; align-items: flex-start; }
.actions button { padding-inline: 11px; }
.danger { color: var(--danger); }
.remove { background: var(--destructive); }
.pending { background: var(--warning-bg); color: var(--warning); }
.expired, .revoked { background: var(--surface-2); color: var(--muted); }
dialog { border: 0; padding: 24px; border-radius: var(--radius); max-width: min(460px, 90%); color: var(--ink); }
dialog::backdrop { background: var(--overlay); }
dialog .row { justify-content: flex-end; margin-top: 20px; }
dialog h2 { overflow-wrap: anywhere; }
@media (max-width: 560px) {
  .form-grid button { width: 100%; }
  .actions { justify-content: flex-end; }
  .secret .link-row button { width: 100%; }
}
</style>
