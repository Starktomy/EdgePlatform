<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import AuthPanel from '../../../packages/ui/AuthPanel.vue'
import DashboardShell from '../../../packages/ui/DashboardShell.vue'
import PasswordInput from '../../../packages/ui/PasswordInput.vue'
import { useNavigation } from '../../../packages/ui/navigation'
import Overview from './Overview.vue'
import OrderTable from '../../../packages/ui/OrderTable.vue'
import ProxyNodes from './ProxyNodes.vue'
import ProxyDirectory from './ProxyDirectory.vue'
import ProxyLines from './ProxyLines.vue'
import ProxyRights from './ProxyRights.vue'
import ProxyEgress from './ProxyEgress.vue'
import Machines from './Machines.vue'
import CDNClusterManager from './CDNClusterManager.vue'
import CDNCertificates from './CDNCertificates.vue'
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
  { label: '平台概览', group: '', icon: 'overview', pages: [{ key: 'overview', label: '平台概览', role: 'superadmin' }] },
  { label: '机器管理', icon: 'server', group: '业务管理', pages: [
    { key: 'machine', label: '边缘节点', role: 'machine', keywords: '设备 探测 升级 排空 部署状态 IP 网卡 端口 容量 机器详情' },
    { key: 'machineTokens', label: '批量接入', role: 'machine', keywords: '接入令牌 Discovery' }
  ] },
  { label: '商业管理', icon: 'billing', group: '业务管理', pages: [
    { key: 'catalog', label: '商品与定价', role: 'catalog' },
    { key: 'finance', label: '财务订单', role: 'finance' },
    { key: 'customers', label: '客户管理', role: 'customers' }
  ] },
  { label: '代理管理', icon: 'proxy', group: '业务管理', pages: [
    { key: 'proxy', label: '代理出口', role: 'proxy' },
    { key: 'proxyNodes', label: '代理节点', role: 'proxy', keywords: '归属机器 迁移 入口别名' },
    { key: 'proxyDirectory', label: '线路目录', role: 'proxy', keywords: '服务 分组 入口 线路组 编辑' },
    { key: 'proxyLines', label: '订阅线路', role: 'proxy' },
    { key: 'proxyRights', label: '线路授权', role: 'proxy' }
  ] },
  { label: 'CDN 管理', icon: 'globe', group: '业务管理', pages: [
    { key: 'cdn', label: '站点管理', role: 'cdn', keywords: '域名 证书 发布 缓存 访问日志' },
    { key: 'clusters', label: '集群管理', role: 'cdn', keywords: '成员 排空 多入口 资源池' },
    { key: 'cdnNodes', label: 'CDN 节点', role: 'cdn', keywords: '命中率 缓存' },
    { key: 'certificates', label: '证书管理', role: 'cdn', keywords: '指纹 到期' },
    { key: 'pools', label: '资源池', role: 'cdn', keywords: 'CDN 集群 节点池 集群调度' },
    { key: 'waf', label: 'WAF 模板', role: 'cdn', keywords: '防护规则' }
  ] },
  { label: '客户支持', icon: 'support', group: '业务管理', pages: [
    { key: 'support', label: '客户工单', role: 'support' },
    { key: 'publications', label: '内容与消息', role: 'support' }
  ] },
  { label: '网络管理', icon: 'network', group: '系统管理', pages: [
    { key: 'network', label: '网络概览', role: 'network', keywords: '网络变更审批 BGP 邻居 FIB' },
    { key: 'bgp', label: '路由计划', role: 'network', keywords: 'BGP 审批 发布 回滚' },
    { key: 'planner', label: '拓扑规划', role: 'network', keywords: '骨干网络 Anycast GeoDNS' },
    { key: 'wireguard', label: 'WireGuard', role: 'network', keywords: '骨干链路' },
    { key: 'prefixes', label: '前缀授权', role: 'network', keywords: '宣告' }
  ] },
  { label: '安全中心', icon: 'security', group: '系统管理', pages: [{ key: 'security', label: '安全中心', role: 'superadmin' }] },
  { label: '平台设置', icon: 'settings', group: '系统管理', pages: [
    { key: 'settings', label: '节点控制', role: 'superadmin', keywords: '控制域名 安装脚本' },
    { key: 'delivery', label: '订阅交付', role: 'superadmin' },
    { key: 'smtp', label: '邮件与通知', role: 'superadmin' }
  ] }
] as const
type StaffPage = typeof navigation[number]['pages'][number]
const profile = ref<Profile>()

function permitted(role: StaffPage['role']) {
  const roles = profile.value?.roles ?? []
  return roles.includes('superadmin') || roles.includes(role) || (role === 'support' && roles.includes('ops'))
}

const sections = computed(() => navigation.map(section => ({
  ...section,
  pages: section.pages.filter(page => permitted(page.role))
})).filter(section => section.pages.length))
const { current: view, navigate, clear } = useNavigation(() => sections.value, () => !!profile.value)
// Do not fetch or retain financial records while working in another module.
const canReadOrders = computed(() => view.value === 'finance' && permitted('finance'))
const booting = ref(true)
const notice = ref('')
function securityChanged(login: string, result: string) {
  profile.value = undefined
  clear()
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
  clear()
  error.value = '登录已失效，请重新登录。'
}

async function restore() {
  profile.value = await request<Profile>(base + '/me')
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
    clear()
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
        <div>
          <label for="login-password">密码</label>
          <PasswordInput id="login-password" name="password" v-model="password" required :disabled="busy"
            autocomplete="current-password" placeholder="输入登录密码"/>
        </div>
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
  <DashboardShell v-else workspace="运营控制台" :sections :active="view" :email="profile.email"
    :role="permitted('superadmin') ? '超级管理员' : '运营员工'" :busy @navigate="navigate" @logout="logout">
    <Overview v-if="view === 'overview'" :generated="profile.email.endsWith('@edge.invalid')"
      @navigate="navigate" @expired="expired"/>
    <StaffSecurity v-else-if="view === 'account'" :profile="profile" @changed="securityChanged"
      @expired="expired" @settings="navigate('smtp')"/>
    <Machines :roles="profile.roles" :actor="profile.id" v-else-if="view === 'machine' || view === 'machineTokens'" :key="view" :tokens="view === 'machineTokens'" :csrf="profile.csrf_token" @expired="expired"/>
    <ProxyNodes v-else-if="view === 'proxyNodes'" :csrf="profile.csrf_token" @expired="expired"/>
    <ProxyDirectory v-else-if="view === 'proxyDirectory'" :csrf="profile.csrf_token" @create="navigate('proxyLines')" @expired="expired"/>
    <ProxyLines v-else-if="view === 'proxyLines'" :csrf="profile.csrf_token" @expired="expired"/>
    <ProxyRights v-else-if="view === 'proxyRights'" :csrf="profile.csrf_token" @expired="expired"/>
    <ProxyEgress v-else-if="view === 'proxy'" :csrf="profile.csrf_token" @expired="expired"/>
    <CDNClusterManager v-else-if="view === 'clusters'" :csrf="profile.csrf_token" @expired="expired"/>
    <CDNCertificates v-else-if="view === 'certificates'" :csrf="profile.csrf_token" @expired="expired"/>
    <CDNAdmin v-else-if="view === 'cdn' || view === 'cdnNodes' || view === 'pools' || view === 'waf'"
      :key="view" :page="view" :csrf="profile.csrf_token" @expired="expired"/>
    <RoutingAdmin v-else-if="view === 'network' || view === 'bgp' || view === 'planner' || view === 'wireguard' || view === 'prefixes'"
      :page="view" :actor="profile.id" :csrf="profile.csrf_token" @expired="expired"/>
    <SecurityCenter v-else-if="view === 'security'" :csrf="profile.csrf_token" @expired="expired"/>
    <PlatformSettings v-else-if="view === 'settings' || view === 'delivery' || view === 'smtp'"
      :key="view" :page="view" :csrf="profile.csrf_token" :generated="profile.email.endsWith('@edge.invalid')"
      @security="navigate('account')" @expired="expired"/>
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
  </DashboardShell>
</template>
