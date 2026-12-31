<script setup lang="ts">
import { computed, nextTick, onMounted, onScopeDispose, ref } from 'vue'
import { pages, request, message, RequestError } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import AccessPolicyDialog from '../../../packages/ui/AccessPolicyDialog.vue'
import { type AccountAccessPolicy } from '../../../packages/ui/proxyPolicy'

type Entitlement = { id: string; kind: string; state: string; valid_until?: string }
type Login = {
  id: string
  entitlement_id: string
  username: string
  state: 'revoked' | 'expired' | 'offline' | 'pending' | 'active'
  generation: string
  expires_at: string
  follows_contract: boolean
  access_policy: AccountAccessPolicy
  http_address: string
  socks5_address: string
}
type Issued = { id: string; value: string; expires_at: string }

const props = defineProps<{ project: string; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
// OrganizationLedger keys this component by project. All work is tied to
// that instance, including a pending password response or a background read.
const base = '/api/v1/projects/' + encodeURIComponent(props.project)
const path = base + '/proxy/logins'
const entitlements = ref<Entitlement[]>([])
const logins = ref<Login[]>([])
const selected = ref('')
const username = ref('')
const loading = ref(true)
const saving = ref(false)
const readError = ref('')
const error = ref('')
const secret = ref<{ username: string; password: string }>()
const secretPanel = ref<HTMLElement>()
const removal = ref<Login>()
const dialog = ref<HTMLDialogElement>()
const controller = new AbortController()
const { signal } = controller
let pending: AbortController | undefined
let refreshTimer: number | undefined
let clearTimer: number | undefined
const states = { active: '可用', pending: '等待节点发布', offline: '节点离线', expired: '已过期', revoked: '已撤销' }
const active = (login: Login) => !['revoked', 'expired'].includes(login.state)
const available = computed(() => {
  const assigned = new Set(logins.value.filter(active).map(v => v.entitlement_id))
  return entitlements.value.filter(v => v.kind === 'forward' && v.state === 'active' &&
    v.valid_until && Date.parse(v.valid_until) > Date.now() && !assigned.has(v.id))
})

function clearSecret() {
  clearTimeout(clearTimer)
  secret.value = undefined
}

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) {
    clearSecret()
    emit('expired')
    return ''
  }
  return message(err)
}

async function refresh(background = false) {
  if (signal.aborted || (background && (pending || saving.value || document.hidden))) return
  pending?.abort()
  const read = new AbortController()
  pending = read
  loading.value = !background
  try {
    const [rights, accounts] = await Promise.all([
      pages<Entitlement>(base + '/entitlements', read.signal),
      pages<Login>(path, read.signal)
    ])
    if (read.signal.aborted) return
    readError.value = ''
    entitlements.value = rights
    logins.value = accounts
    if (!available.value.some(v => v.id === selected.value)) selected.value = available.value[0]?.id ?? ''
  } catch (err) {
    if (read.signal.aborted) return
    if (err instanceof RequestError && [403, 404].includes(err.status)) {
      clearSecret()
      entitlements.value = []
      logins.value = []
    }
    readError.value = handle(err)
  } finally {
    if (pending === read) {
      pending = undefined
      loading.value = false
    }
  }
}

defineExpose({ refresh })
onMounted(() => {
  void refresh()
  refreshTimer = window.setInterval(() => { void refresh(true) }, 4000)
  window.addEventListener('pagehide', clearSecret)
})
onScopeDispose(() => {
  controller.abort()
  pending?.abort()
  clearInterval(refreshTimer)
  clearSecret()
  window.removeEventListener('pagehide', clearSecret)
})

async function change(action: 'create' | 'rotate' | 'revoke', account?: Login) {
  if (saving.value || readError.value || signal.aborted) return
  if (!account && (!username.value || !available.value.some(v => v.id === selected.value))) return
  saving.value = true
  error.value = ''
  clearSecret()
  pending?.abort()
  const url = account ? path + '/' + account.id : path
  const options = { csrf: props.csrf, signal, key: crypto.randomUUID() }
  try {
    if (action === 'revoke') {
      await request(url, { ...options, method: 'DELETE' })
    } else {
      const issued = await request<Issued>(account ? url + '/rotations' : url, {
        ...options, method: 'POST',
        body: account ? { close_existing: true } : { entitlement_id: selected.value, username: username.value }
      })
      if (signal.aborted) return
      secret.value = { username: account?.username ?? username.value, password: issued.value }
      if (!account) username.value = ''
      clearTimer = window.setTimeout(clearSecret, 120000)
      await nextTick()
      secretPanel.value?.focus()
    }
  } catch (err) {
    if (signal.aborted) return
    error.value = err instanceof RequestError && err.status === 409
      ? '账号名或权益已使用。若上次未保存密码，请换密。' : handle(err)
  } finally {
    if (!signal.aborted) await refresh()
    saving.value = false
  }
}

function confirmRevoke() {
  dialog.value?.close()
  if (removal.value) void change('revoke', removal.value)
}
</script>

<template>
  <section class="records panel proxy-logins" aria-labelledby="proxy-logins-title">
    <div class="row between">
      <h2 id="proxy-logins-title">HTTP / SOCKS5 账号</h2>
      <button class="quiet" :disabled="loading || saving" @click="refresh()">刷新</button>
    </div>
    <p class="muted">每份正向代理权益可启用一个账号。两个入口仅在代理节点本机可访问。</p>
    <p v-if="readError || error" class="error" role="alert">{{ readError || error }}</p>
    <div v-if="secret" ref="secretPanel" class="notice secret" tabindex="-1" data-sensitive>
      <strong>{{ secret.username }} 的密码仅显示一次，2 分钟后自动隐藏。</strong>
      <div class="row between">
        <code>{{ secret.password }}</code>
        <button class="quiet" @click="clearSecret">我已保存</button>
      </div>
    </div>
    <form v-if="available.length" class="proxy-create" @submit.prevent="change('create')">
      <div class="row form-grid">
        <label>可用权益
          <select v-model="selected" :disabled="saving">
            <option v-for="right in available" :key="right.id" :value="right.id">
              {{ right.id.slice(0, 8) }} · 至 {{ localTime(right.valid_until ?? null) }}
            </option>
          </select>
        </label>
        <label>用户名
          <input v-model="username" name="proxy_username" pattern="[a-z][a-z0-9_]{3,31}" maxlength="32"
            autocomplete="off" placeholder="proxy_user" required :disabled="saving" aria-describedby="name-rule"/>
        </label>
        <button type="submit" :disabled="saving || !!readError || !selected">创建并生成密码</button>
      </div>
      <p id="name-rule" class="muted">用户名需以小写字母开头，共 4–32 位，可含小写字母、数字和下划线。撤销后原用户名保留。</p>
    </form>
    <p v-else-if="!loading && !readError && !logins.length" class="muted">当前项目暂无可用权益，请先选购正向代理。</p>
    <template v-if="logins.length">
      <table>
        <thead><tr><th>账号</th><th>状态</th><th>本机入口</th><th>到期时间</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="login in logins" :key="login.id">
            <td data-label="账号"><div><b>{{ login.username }}</b><small>密码版本 {{ login.generation }}</small></div></td>
            <td data-label="状态"><span class="tag" :class="login.state">{{ states[login.state] }}</span></td>
            <td data-label="本机入口"><div>
              <code>HTTP {{ login.http_address }}</code>
              <code>SOCKS5 {{ login.socks5_address }}</code>
            </div></td>
            <td data-label="到期时间"><div>{{ localTime(login.expires_at) }}<small v-if="login.follows_contract">随合同续费</small></div></td>
            <td data-label="操作">
              <div v-if="active(login)" class="row actions">
                <AccessPolicyDialog :csrf="csrf" :path="path + '/' + login.id + '/access-policy'"
                  :policy="login.access_policy" :label="login.username" @saved="refresh()"
                  @refresh="refresh()" @expired="emit('expired')"/>
                <button class="quiet" :disabled="saving || !!readError" @click="change('rotate', login)">换密</button>
                <button class="quiet danger" :disabled="saving || !!readError"
                  @click="removal = login; dialog?.showModal()">撤销</button>
              </div>
              <span v-else>—</span>
            </td>
          </tr>
        </tbody>
      </table>
      <p class="muted">换密或撤销后，节点收到新配置时会关闭旧连接。</p>
    </template>
    <dialog ref="dialog" aria-labelledby="revoke-title">
      <h2 id="revoke-title">撤销 {{ removal?.username }}？</h2>
      <p>撤销后账号无法恢复。你可以用同一份有效权益创建新账号。</p>
      <div class="row between">
        <button class="quiet" autofocus @click="dialog?.close()">取消</button>
        <button class="remove" :disabled="saving || !!readError" @click="confirmRevoke">确认撤销</button>
      </div>
    </dialog>
  </section>
</template>

<style scoped>
.proxy-create { margin-top: 18px; }
.form-grid { align-items: end; flex-wrap: wrap; gap: 14px; }
.form-grid label { flex: 1 1 240px; min-width: 0; }
.form-grid button { min-height: 44px; }
.secret { margin-top: 16px; overflow-wrap: anywhere; }
.secret div { margin-top: 6px; }
.secret code { user-select: all; font-size: 15px; }
td, td div { min-width: 0; overflow-wrap: anywhere; white-space: normal; }
td small, td code { display: block; }
td small { color: var(--muted); }
.actions { flex-wrap: wrap; gap: 8px; }
.actions button { padding-inline: 12px; }
.danger { color: var(--danger); }
.remove { background: var(--destructive); }
.offline, .expired, .revoked { background: var(--surface-2); color: var(--muted); }
dialog { border: 0; padding: 24px; border-radius: var(--radius); max-width: min(440px, 90%); color: var(--ink); }
dialog::backdrop { background: var(--overlay); }
dialog .row { margin-top: 20px; }
dialog h2 { overflow-wrap: anywhere; }
@media (max-width: 560px) {
  .form-grid button { width: 100%; }
  .actions { justify-content: end; }
}
</style>
