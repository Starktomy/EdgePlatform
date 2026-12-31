<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import DashboardShell from '../../../packages/ui/DashboardShell.vue'
import Icon from '../../../packages/ui/Icon.vue'
import { useNavigation, type Section } from '../../../packages/ui/navigation'
import ProxyLogins from './ProxyLogins.vue'
import Subscriptions from './Subscriptions.vue'
import CDNSites from './CDNSites.vue'
import UsagePanel from '../../../packages/ui/UsagePanel.vue'
import OrganizationLedger from './OrganizationLedger.vue'
import OrganizationManagement from './OrganizationManagement.vue'
import SupportTickets from './SupportTickets.vue'
import { incremental } from '../../../packages/ui/pager'
import { request, message, RequestError } from '../../../packages/ui/http'
import { money } from '../../../packages/ui/format'

type Scope = { id: string; name: string }
type Organization = Scope & { role_key: string }
type Price = { id: string; period_key: string; currency: string; amount_minor: string }
type Plan = Scope & { summary?: string; products: string[]; prices: Price[] }
type Quote = { id: string; currency: string; amount_minor: string; expires_at: string; breakdown: string[] }
const periods: Record<string, string> = { month: '月', quarter: '季度', year: '年', once: '次' }
const categories: Record<string, string> = { subscription: '订阅', forward: '正向代理', cdn: '内容分发' }
const props = defineProps<{ csrf: string; email: string; busy: boolean; error: string }>()
const emit = defineEmits<{ expired: []; logout: [] }>()
const expired = () => emit('expired')
const orgList = incremental<Organization>(expired)
const projectList = incremental<Scope>(expired)
const catalog = incremental<Plan>(expired)
const orgSearch = ref('')
const projectSearch = ref('')
const catalogSearch = ref('')
const organizations = computed(() => orgList.items)
const orgRole = computed(() => organizations.value.find(item => item.id === org.value)?.role_key)
const canManage = computed(() => orgRole.value === 'owner' || orgRole.value === 'admin')
const canBill = computed(() => canManage.value || orgRole.value === 'finance')
const projects = computed(() => projectList.items)
const projectNames = computed(() => Object.fromEntries(projects.value.map(p => [p.id, p.name])))
const org = ref('')
const project = ref('')
const offers = computed(() => catalog.items.flatMap(plan => plan.prices.map(price => ({
  name: plan.name, summary: plan.summary, category: plan.products.map(p => categories[p] ?? p).join(' · '), price
}))))
const priceID = ref('')
const quantity = ref(1)
const offer = computed(() => offers.value.find(v => v.price.id === priceID.value))
const filters = ref(false)
const selecting = ref(true)
const sections = computed(() => {
  const menu: Section[] = []
  if (canBill.value) {
    menu.push(
      { label: '选购服务', icon: 'shop', group: '', pages: [{ key: 'shop', label: '选购服务' }] },
      { label: '订单与账单', icon: 'billing', group: '', pages: [
        { key: 'orders', label: '订单记录' },
        { key: 'contracts', label: '合同与权益' },
        { key: 'history', label: '交易与退款' }
      ] },
      { label: '正向代理', icon: 'proxy', group: '项目服务', pages: [{ key: 'forward', label: 'HTTP / SOCKS5 账号' }] },
      { label: '订阅代理', icon: 'subscription', group: '项目服务', pages: [{ key: 'subscription', label: 'sing-box 订阅' }] },
      { label: 'CDN 站点', icon: 'globe', group: '项目服务', pages: [{ key: 'cdn', label: 'CDN 站点' }] },
      { label: '项目用量', icon: 'chart', group: '项目服务', pages: [{ key: 'usage', label: '项目用量' }] }
    )
  }
  if (canManage.value) menu.push({ label: '成员与项目', icon: 'team', group: '组织管理', pages: [{ key: 'team', label: '成员与项目' }] })
  if (org.value) menu.push({ label: '项目工单', icon: 'support', group: '支持', pages: [{ key: 'tickets', label: '项目工单' }] })
  menu.push({ label: '消息与帮助', icon: 'message', group: '支持', pages: [{ key: 'help', label: '消息与帮助' }] })
  return menu
})
const { current: view, navigate } = useNavigation(() => sections.value, () => !selecting.value)
const team = ref<InstanceType<typeof OrganizationManagement>>()
const roles: Record<string, string> = { owner: '组织所有者', admin: '组织管理员', finance: '财务成员', member: '组织成员' }
const pageTitle = computed(() => sections.value.find(s => s.pages.some(p => p.key === view.value))?.label)
const projectName = computed(() => projectNames.value[project.value])
const orgName = computed(() => organizations.value.find(o => o.id === org.value)?.name)
const icon = (type: string) => type === '订阅' ? 'subscription' : type === '内容分发' ? 'globe' : type === '正向代理' ? 'proxy' : 'box'
const planNames = computed(() => Object.fromEntries(catalog.items.map(p => [p.id, p.name])))
const quote = ref<Quote>()
const created = ref('')
const ordering = ref(false)
const busy = computed(() => ordering.value || !!team.value?.busy)
const error = ref('')
const base = '/api/v1/organizations'
const prefix = computed(() => base + '/' + encodeURIComponent(org.value))
const controller = new AbortController()
const { signal } = controller
onScopeDispose(() => controller.abort())

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else return message(err)
  return ''
}

function searchPath(path: string, text: string) {
  return path + (text.trim() ? '?search=' + encodeURIComponent(text.trim()) : '')
}
async function loadOrganizations() {
  if (busy.value) return
  selecting.value = true
  org.value = ''
  await orgList.start(searchPath(base, orgSearch.value))
  if (!org.value) org.value = organizations.value[0]?.id ?? ''
  selecting.value = false
}
async function loadPlans() {
  if (busy.value) return
  priceID.value = ''
  await catalog.start(searchPath('/api/v1/public/catalog', catalogSearch.value))
  if (!priceID.value) priceID.value = offers.value[0]?.price.id ?? ''
}
async function loadProjects() {
  if (busy.value) return
  project.value = ''
  const current = org.value
  await projectList.start(current ? searchPath(prefix.value + '/projects', projectSearch.value) : '')
  if (current === org.value && !project.value) project.value = projects.value[0]?.id ?? ''
}
watch(org, () => {
  projectSearch.value = ''
  void loadProjects()
})
void loadOrganizations()
watch(view, page => {
  if (page === 'shop' && !catalog.items.length && !catalog.loading) void loadPlans()
  if (page !== 'orders') created.value = ''
}, { immediate: true })

function projectCreated(id: string, name: string) {
  projectList.items = [{ id, name }, ...projects.value.filter(p => p.id !== id)]
  project.value = id
}

watch([org, project, priceID, quantity], () => {
  quote.value = undefined
  created.value = error.value = ''
})

async function submit() {
  if (busy.value || !offer.value || !project.value) return
  ordering.value = true
  created.value = error.value = ''
  const { price } = offer.value
  try {
    if (!quote.value) {
      quote.value = await request<Quote>(prefix.value + '/quotes', {
        method: 'POST', csrf: props.csrf, signal,
        body: { project_id: project.value, items: [{ price_id: price.id, quantity: quantity.value }],
          currency: price.currency, use_balance: false }
      })
      return
    }
    // A lost response must not produce a second order when the customer retries.
    const result = await request<{ resource_id: string }>(prefix.value + '/orders', {
      method: 'POST', csrf: props.csrf, signal, key: 'order-' + quote.value.id,
      body: { quote_id: quote.value.id }
    })
    created.value = result.resource_id
    quote.value = undefined
    if (!signal.aborted) navigate('orders')
  } catch (err) {
    if (signal.aborted) return
    if (err instanceof RequestError && err.status === 409 && err.code === 'quote_expired') quote.value = undefined
    error.value = handle(err)
  } finally { ordering.value = false }
}
</script>

<template>
  <DashboardShell workspace="客户工作台" :email :sections :active="view" :role="roles[orgRole ?? ''] ?? '客户账号'"
    :busy="busy || props.busy || selecting" @navigate="navigate" @logout="emit('logout')">
    <template #context>
      <p v-if="props.error" role="alert" class="error">{{ props.error }}</p>
      <div v-if="!['account', 'help'].includes(view) || !org" class="context">
        <div class="scopes">
          <label v-if="organizations.length" class="row">
            <Icon name="team" :size="16"/>组织
            <select v-model="org" :disabled="busy" :title="orgName">
              <option v-for="o in organizations" :key="o.id" :value="o.id">{{ o.name }}</option>
            </select>
          </label>
          <label v-if="org" class="row">
            <Icon name="layer" :size="16"/>项目
            <select v-model="project" :disabled="busy || !projects.length" :title="projectName">
              <option v-if="!projects.length" value="">{{ projectList.loading ? '读取中…' : '暂无项目' }}</option>
              <option v-for="p in projects" :key="p.id" :value="p.id">{{ p.name }}</option>
            </select>
          </label>
          <button class="quiet" type="button" :aria-expanded="filters" @click="filters = !filters">
            <Icon name="search" :size="15"/>{{ filters ? '收起查找' : '查找组织或项目' }}
          </button>
        </div>
        <div v-if="filters || (!org && !selecting)" class="filters">
          <form class="row" @submit.prevent="loadOrganizations">
            <input aria-label="按名称查找组织" v-model="orgSearch" maxlength="128" placeholder="组织名称" :disabled="busy"/>
            <button class="quiet" :disabled="busy || orgList.loading">查找组织</button>
            <button v-if="orgList.hasNext" type="button" class="quiet" :disabled="orgList.loading" @click="orgList.more">更多组织</button>
          </form>
          <form v-if="org" class="row" @submit.prevent="loadProjects">
            <input aria-label="按名称查找项目" v-model="projectSearch" maxlength="128" placeholder="项目名称" :disabled="busy"/>
            <button class="quiet" :disabled="busy || projectList.loading">查找项目</button>
            <button v-if="projectList.hasNext" class="quiet" type="button" :disabled="projectList.loading" @click="projectList.more">更多项目</button>
          </form>
        </div>
        <p v-if="orgList.error || projectList.error" class="error" role="alert">{{ orgList.error || projectList.error }}</p>
        <p v-if="!selecting && !org" class="muted">没有找到可用组织，请更换搜索条件。</p>
      </div>
    </template>
    <slot v-if="view === 'account'" name="account"/>
    <slot v-else-if="view === 'help'" name="help"/>
    <p v-else-if="selecting" class="empty" role="status">正在读取组织…</p>
    <template v-else-if="org">
      <h1 v-if="view !== 'tickets' || !project">{{ pageTitle }}</h1>
      <OrganizationManagement v-if="view === 'team' && canManage" :key="org" :owner="orgRole === 'owner'"
        ref="team" :org :project :projectName :csrf @expired="expired" @projects-changed="projectCreated"/>
      <template v-else-if="view === 'shop' && canBill">
        <div class="row between market-title">
          <p class="muted">选择套餐和购买数量，核对报价后下单。</p>
          <form class="row" @submit.prevent="loadPlans">
            <input aria-label="按名称查找套餐" v-model="catalogSearch" maxlength="128" placeholder="搜索套餐名称" :disabled="busy"/>
            <button class="quiet" :disabled="busy || catalog.loading">查找套餐</button>
            <button v-if="catalog.hasNext" type="button" class="quiet" :disabled="catalog.loading" @click="catalog.more">更多套餐</button>
          </form>
        </div>
        <p v-if="catalog.error" class="error" role="alert">{{ catalog.error }}</p>
        <p v-if="catalog.loading && !offers.length" class="empty" role="status">正在读取服务目录…</p>
        <p v-else-if="!offers.length" class="empty">没有找到在售套餐。</p>
        <form v-else @submit.prevent="submit">
          <div class="offers" role="radiogroup" aria-label="服务套餐">
            <label v-for="{ name, summary, category, price } in offers" :key="price.id"
              class="offer panel" :class="{ selected: priceID === price.id }">
              <span class="row between">
                <span class="category"><Icon :name="icon(category)" :size="17"/>{{ category }}</span>
                <input v-model="priceID" type="radio" name="price" :value="price.id" :disabled="busy"/>
              </span>
              <strong>{{ name }}</strong>
              <span v-if="summary" class="muted">{{ summary }}</span>
              <span class="muted"><b>{{ money(price.amount_minor, price.currency) }}</b> / {{ periods[price.period_key] ?? price.period_key }}</span>
            </label>
          </div>
          <div class="panel checkout">
            <div class="row between">
              <div v-if="offer" class="chosen"><small>已选套餐</small><strong>{{ offer.name }}</strong></div>
              <label class="row">购买数量
                <input v-model.number="quantity" type="number" min="1" max="512" step="1" required :disabled="busy"/>
              </label>
              <div v-if="quote" class="total">
                应付金额 <b>{{ money(quote.amount_minor, quote.currency) }}</b>
              </div>
              <div class="row">
                <button v-if="quote" class="quiet" type="button" @click="quote = undefined; error = ''" :disabled="busy">取消报价</button>
                <button type="submit" :disabled="busy || !project">{{ busy ? '处理中…' : quote ? '确认下单' : '获取报价' }}</button>
              </div>
            </div>
            <div class="summary" v-if="quote" role="status">
              <div v-for="line in quote.breakdown" :key="line">{{ line }}</div>
              <span class="muted">报价有效至 {{ new Date(quote.expires_at).toLocaleString('zh-CN') }}</span>
            </div>
            <p v-else-if="!project && !error" class="muted">请选择可用的项目。</p>
          </div>
        </form>
        <p class="error" v-if="error" role="alert">{{ error }}</p>
      </template>
      <template v-else-if="canBill && (view === 'orders' || view === 'contracts' || view === 'history')">
        <p class="notice" v-if="created" role="status">订单已创建 <code>{{ created }}</code></p>
        <OrganizationLedger :key="org" :prefix :project :projectNames :planNames :csrf :page="view"
          @expired="expired" @navigate="navigate"/>
      </template>
      <p v-else-if="!project" class="empty" role="status">{{ projectList.loading ? '正在读取项目…' : '请选择可用的项目。' }}</p>
      <SupportTickets v-else-if="view === 'tickets'" :key="project" :project :csrf @expired="expired"/>
      <template v-else-if="canBill">
        <ProxyLogins v-if="view === 'forward'" :key="project" :project :csrf @expired="expired"/>
        <Subscriptions v-else-if="view === 'subscription'" :key="project" :project :csrf @expired="expired"/>
        <CDNSites v-else-if="view === 'cdn'" :key="project" :project :csrf @expired="expired"/>
        <UsagePanel v-else-if="view === 'usage'" :key="project" title="用量明细"
          :path="'/api/v1/projects/' + encodeURIComponent(project) + '/usage'" @expired="expired"/>
      </template>
    </template>
  </DashboardShell>
</template>

<style scoped>
.context { margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid var(--rule); }
.scopes, .filters { display: flex; flex-wrap: wrap; gap: 14px 24px; align-items: center; }
.scopes label { white-space: nowrap; color: var(--muted); font-weight: 500; flex: 0 1 280px; }
.scopes select { color: var(--ink); font-size: 14px; font-weight: 500; text-overflow: ellipsis; }
.scopes .quiet { margin-left: auto; }
.filters { background: var(--sidebar); border: 1px solid var(--rule); border-radius: var(--radius); margin-top: 14px; padding: 14px; }
.filters form { flex: 1 1 340px; }
form.row { flex-wrap: wrap; min-width: 0; }
form.row input { flex: 1 1 9rem; }
.market-title { margin-block: 12px 20px; }
.market-title p { margin: 0; }
.offers { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(245px,100%),1fr)); gap: 16px; margin-bottom: 20px; }
.offer { display: flex; flex-direction: column; gap: 12px; cursor: pointer; font-weight: 400; padding: 21px; }
.offer:hover { border-color: var(--accent); }
.offer.selected { border-color: var(--accent); box-shadow: inset 0 0 0 1px var(--accent); background: color-mix(in srgb, var(--wash) 45%, var(--surface)); }
.category { display: inline-flex; align-items: center; gap: 8px; font-size: 13px; }
.offer strong { font-size: 18px; }
.offer > span:last-child { margin-top: auto; padding-top: 12px; }
.offer b, .total b { font-size: 24px; letter-spacing: -.02em; color: var(--ink); font-weight: 620; }
.chosen { display: grid; gap: 3px; overflow-wrap: anywhere; flex: 1; }
.chosen small { color: var(--muted); }
.checkout > .row { gap: 16px 32px; }
.checkout button[type=submit] { min-width: 120px; }
@media (max-width: 1050px) {
  .scopes { gap: 12px; }
  .scopes label { flex: 1 1 180px; }
}
@media (max-width: 630px) {
  .scopes { display: grid; grid-template-columns: minmax(0,1fr); gap: 8px; }
  .scopes .quiet { border: 0; color: var(--accent); min-height: 28px; padding: 0; font-size: 13px; }
  .context { margin-bottom: 16px; padding-bottom: 10px; }
  .market-title form { width: 100%; }
  .offers { grid-template-columns: 1fr; gap: 10px; }
  .offer { padding: 16px; gap: 7px; }
  .offer strong { font-size: 16px; }
  .offer b { font-size: 20px; }
  .offer > span:last-child { padding: 0; }
  .checkout .row .row:last-child { width: 100%; }
  .checkout button { flex: 1; }
}
</style>
