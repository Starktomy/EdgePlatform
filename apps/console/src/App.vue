<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import AuthPanel from '../../../packages/ui/AuthPanel.vue'
import Brand from '../../../packages/ui/Brand.vue'
import OrderTable from '../../../packages/ui/OrderTable.vue'
import ProxyLines from './ProxyLines.vue'
import ProxyRights from './ProxyRights.vue'
import ProxyEgress from './ProxyEgress.vue'
import Machines from './Machines.vue'
import CDNAdmin from './CDNAdmin.vue'
import RoutingAdmin from './RoutingAdmin.vue'
import SecurityCenter from './SecurityCenter.vue'
import CatalogAdmin from './CatalogAdmin.vue'
import FinanceAdmin from './FinanceAdmin.vue'
import Publications from './Publications.vue'
import CustomerAdmin from './CustomerAdmin.vue'
import SupportTickets from './SupportTickets.vue'
import StaffSecurity from './StaffSecurity.vue'
import PlatformSettings from './PlatformSettings.vue'
import SettlementTable, { type Settlement } from '../../../packages/ui/SettlementTable.vue'
import { request, message, RequestError } from '../../../packages/ui/http'
import { type Order } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'

type Profile = { id: string; email: string; email_mfa: boolean; csrf_token: string; session_id: string; roles: string[] }
const navigation = [
  { label: '机器管理', pages: [{ key: 'machine', label: '边缘节点', role: 'machine' }] },
  { label: '商业管理', pages: [
    { key: 'catalog', label: '商品与定价', role: 'catalog' },
    { key: 'finance', label: '财务订单', role: 'finance' },
    { key: 'customers', label: '客户管理', role: 'customers' }
  ] },
  { label: '代理管理', pages: [
    { key: 'proxy', label: '代理出口', role: 'proxy' },
    { key: 'proxyLines', label: '订阅线路', role: 'proxy' },
    { key: 'proxyRights', label: '线路授权', role: 'proxy' }
  ] },
  { label: 'CDN 管理', pages: [{ key: 'cdn', label: '站点与节点池', role: 'cdn' }] },
  { label: '客户支持', pages: [
    { key: 'support', label: '客户工单', role: 'support' },
    { key: 'publications', label: '内容与消息', role: 'support' }
  ] },
  { label: '网络管理', pages: [{ key: 'network', label: 'BGP 与 WireGuard', role: 'network' }] },
  { label: '安全中心', pages: [{ key: 'security', label: '安全中心', role: 'superadmin' }] },
  { label: '平台设置', pages: [{ key: 'settings', label: '平台设置', role: 'superadmin' }] }
] as const
type StaffPage = typeof navigation[number]['pages'][number]
const profile = ref<Profile>()
const view = ref<StaffPage['key'] | 'account'>()

function permitted(role: StaffPage['role']) {
  const roles = profile.value?.roles ?? []
  return roles.includes('superadmin') || roles.includes(role) || (role === 'support' && roles.includes('ops'))
}

const sections = computed(() => navigation.map(section => ({
  label: section.label,
  pages: section.pages.filter(page => permitted(page.role))
})).filter(section => section.pages.length))
const activeSection = computed(() => sections.value.find(section => section.pages.some(page => page.key === view.value)))
// Do not fetch or retain financial records while working in another module.
const canReadOrders = computed(() => view.value === 'finance' && permitted('finance'))
const booting = ref(true)
const notice = ref('')
function securityChanged(login: string, result: string) {
  profile.value = undefined
  view.value = undefined
  email.value = login
  reset()
  notice.value = result + '，请重新登录。'
}
const email = ref('')
const password = ref('')
const code = ref('')
const challenge = ref('')
const error = ref('')
const busy = ref(false)
const base = '/api/v1/admin'
const orders = collection<Order>(() => canReadOrders.value ? base + '/orders' : '', expired)
const payments = collection<Settlement>(() => canReadOrders.value ? base + '/payments' : '', expired)

function expired() {
  profile.value = undefined
  view.value = undefined
  error.value = '登录已失效，请重新登录。'
}

async function restore() {
  profile.value = await request<Profile>(base + '/me')
  if (!activeSection.value) {
    view.value = permitted('superadmin')
      ? (profile.value.email.endsWith('@edge.invalid') ? 'settings' : 'network')
      : sections.value[0]?.pages[0].key
  }
}

onMounted(async () => {
  try { await restore() }
  catch (err) {
    if (!(err instanceof RequestError && err.status === 401)) error.value = message(err)
  } finally { booting.value = false }
})

function reset() {
  code.value = challenge.value = password.value = error.value = ''
}

async function submit() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (!challenge.value) {
      const login = await request<{ status: string; challenge_id?: string }>(base + '/auth/sessions', {
        method: 'POST', body: { email: email.value, password: password.value }
      })
      if (login.status === 'authenticated') {
        reset()
        notice.value = ''
        await restore()
        return
      }
      if (login.status !== 'mfa_required' || !login.challenge_id) {
        error.value = '未获得二次验证请求，请重新登录。'
        return
      }
      password.value = ''
      challenge.value = login.challenge_id
      return
    }
    await request(base + '/auth/mfa', {
      method: 'POST', body: { challenge_id: challenge.value, code: code.value }
    })
    reset()
    notice.value = ''
    await restore()
  } catch (err) { error.value = message(err) }
  finally { busy.value = false }
}

async function logout() {
  if (!profile.value || busy.value) return
  busy.value = true
  error.value = ''
  try {
    await request(base + '/auth/sessions/' + profile.value.session_id, {
      method: 'DELETE', csrf: profile.value.csrf_token
    })
    profile.value = undefined
    view.value = undefined
    email.value = ''
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  } finally { busy.value = false }
}
</script>

<template>
  <main class="empty" v-if="booting">正在恢复会话…</main>
  <AuthPanel v-else-if="!profile" brand="运营控制台" :title="challenge ? '验证登录' : '员工登录'"
    :hint="challenge ? '请输入发送至 ' + email + ' 的验证码。' : '使用管理员账号或员工邮箱登录。'">
    <form @submit.prevent="submit">
      <template v-if="!challenge">
        <label>账号或员工邮箱
          <input type="email" name="email" v-model.trim="email" required :disabled="busy"
            autocomplete="username" placeholder="name@example.com"/>
        </label>
        <label>密码
          <input type="password" name="password" v-model="password" required :disabled="busy"
            autocomplete="current-password" placeholder="输入登录密码"/>
        </label>
      </template>
      <label v-else>邮箱验证码
        <input v-model.trim="code" name="code" inputmode="numeric" autocomplete="one-time-code"
          required pattern="[0-9]{6}" maxlength="6" placeholder="6 位数字" :disabled="busy"/>
      </label>
      <p v-if="notice && !error && !challenge" class="notice" role="status">{{ notice }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button type="submit" :disabled="busy">{{ busy ? '处理中…' : challenge ? '验证并登录' : '登录' }}</button>
      <button v-if="challenge" type="button" class="link" @click="reset" :disabled="busy">返回登录</button>
    </form>
  </AuthPanel>
  <template v-else>
    <header class="mast"><div class="wrap between row">
      <Brand>运营控制台</Brand>
      <div class="row account">
        <span>{{ profile.email }}</span>
        <button type="button" class="quiet" @click="view = 'account'" :disabled="busy" :aria-current="view === 'account' ? 'page' : undefined">账户安全</button>
        <button class="quiet" @click="logout" :disabled="busy">退出登录</button>
      </div>
    </div></header>
    <main class="wrap dashboard">
      <nav v-if="sections.length > 1 || (sections.length && view === 'account')" class="role-nav" aria-label="运营功能">
        <button v-for="section in sections" :key="section.label" type="button"
          :aria-current="activeSection === section ? (section.pages.length > 1 ? 'true' : 'page') : undefined"
          @click="activeSection !== section && (view = section.pages[0].key)">{{ section.label }}</button>
      </nav>
      <nav v-if="activeSection && activeSection.pages.length > 1" class="page-nav" :aria-label="activeSection.label">
        <button v-for="page in activeSection.pages" :key="page.key" type="button" class="quiet"
          :aria-current="view === page.key ? 'page' : undefined"
          @click="view = page.key">{{ page.label }}</button>
      </nav>
      <StaffSecurity v-if="view === 'account'" :profile="profile" @changed="securityChanged"
        @expired="expired" @settings="view = 'settings'"/>
      <Machines v-else-if="view === 'machine'" :csrf="profile.csrf_token" @expired="expired"/>
      <ProxyLines v-else-if="view === 'proxyLines'" :csrf="profile.csrf_token" @expired="expired"/>
      <ProxyRights v-else-if="view === 'proxyRights'" :csrf="profile.csrf_token" @expired="expired"/>
      <ProxyEgress v-else-if="view === 'proxy'" :csrf="profile.csrf_token" @expired="expired"/>
      <CDNAdmin v-else-if="view === 'cdn'" :csrf="profile.csrf_token" @expired="expired"/>
      <RoutingAdmin v-else-if="view === 'network'" :actor="profile.id" :csrf="profile.csrf_token" @expired="expired"/>
      <SecurityCenter v-else-if="view === 'security'" :csrf="profile.csrf_token" @expired="expired"/>
      <PlatformSettings v-else-if="view === 'settings'" :csrf="profile.csrf_token" :generated="profile.email.endsWith('@edge.invalid')" @security="view = 'account'" @expired="expired"/>
      <template v-else-if="view === 'finance'">
        <div class="eyebrow">财务管理</div>
        <h1>平台订单</h1>
        <p class="muted">核对各项目订单、收款金额与入账状态。</p>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <template v-if="canReadOrders">
          <OrderTable :list="orders"/>
          <SettlementTable :list="payments" staff/>
          <FinanceAdmin :csrf="profile.csrf_token" @expired="expired"/>
        </template>
      </template>
      <CatalogAdmin v-else-if="view === 'catalog'" :csrf="profile.csrf_token" @expired="expired"/>
      <Publications v-else-if="view === 'publications'" :csrf="profile.csrf_token" @expired="expired"/>
      <CustomerAdmin v-else-if="view === 'customers'" :csrf="profile.csrf_token" @expired="expired"/>
      <SupportTickets v-else-if="view === 'support'" :csrf="profile.csrf_token" @expired="expired"/>
      <template v-else>
        <h1>运营控制台</h1>
        <p class="muted">当前账户没有可用的运营功能。</p>
      </template>
      <p v-if="error && view !== 'finance'" class="error" role="alert">{{ error }}</p>
    </main>
  </template>
</template>

<style scoped>
.role-nav, .page-nav { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 22px; }
.role-nav { border-bottom: 1px solid var(--rule); }
.role-nav button {
  color: var(--muted); background: transparent; padding: 9px 16px 13px; font-size: 15px;
  border: 0; border-radius: 0; border-bottom: 3px solid transparent; margin-bottom: -1px;
}
.role-nav button:hover, .role-nav [aria-current] { color: var(--accent); }
.role-nav [aria-current] { border-color: var(--accent); }
.page-nav button { min-height: 38px; padding: 6px 14px; }
.page-nav [aria-current] { color: var(--accent); background: var(--wash); border-color: var(--accent); }
.account span { overflow-wrap: anywhere; }
@media (max-width: 880px) {
  .role-nav { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 4px; padding-bottom: 10px; }
  .role-nav button { font-size: 14px; padding: 5px 0; border: none; border-radius: 8px; margin: 0; }
  .role-nav [aria-current] { background: var(--wash); }
}
@media (max-width: 700px) {
  .page-nav button { flex: 1; padding-inline: 4px; }
  .account { width: 100%; gap: 8px; }
  .account span { width: 100%; }
  .account button { min-height: 36px; }
}
</style>
