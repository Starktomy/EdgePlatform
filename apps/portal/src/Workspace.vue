<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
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
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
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
const ledger = ref<InstanceType<typeof OrganizationLedger>>()
const planNames = computed(() => Object.fromEntries(catalog.items.map(p => [p.id, p.name])))
const quote = ref<Quote>()
const created = ref('')
const busy = ref(false)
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
  org.value = ''
  await orgList.start(searchPath(base, orgSearch.value))
  if (!org.value) org.value = organizations.value[0]?.id ?? ''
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
void loadPlans()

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
  busy.value = true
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
    await ledger.value?.refreshOrders()
  } catch (err) {
    if (signal.aborted) return
    if (err instanceof RequestError && err.status === 409 && err.code === 'quote_expired') quote.value = undefined
    error.value = handle(err)
  } finally { busy.value = false }
}
</script>

<template>
  <main class="wrap dashboard">
    <div class="row between">
      <div><div class="eyebrow">客户工作台</div><h1>选购服务</h1></div>
      <div class="row scopes">
        <form class="row" @submit.prevent="loadOrganizations">
          <input aria-label="按名称查找组织" v-model="orgSearch" maxlength="128" placeholder="组织名称" :disabled="busy"/>
          <button class="quiet" :disabled="busy || orgList.loading">查找组织</button>
          <label v-if="organizations.length">组织
            <select v-model="org" :disabled="busy">
              <option v-for="o in organizations" :key="o.id" :value="o.id">{{ o.name }}</option>
            </select>
          </label>
          <button v-if="orgList.hasNext" type="button" class="quiet" :disabled="orgList.loading" @click="orgList.more">更多组织</button>
        </form>
        <form v-if="org" class="row" @submit.prevent="loadProjects">
          <input aria-label="按名称查找项目" v-model="projectSearch" maxlength="128" placeholder="项目名称" :disabled="busy"/>
          <button class="quiet" :disabled="busy || projectList.loading">查找项目</button>
          <label>项目
            <select v-model="project" :disabled="busy || !projects.length">
              <option v-for="p in projects" :key="p.id" :value="p.id">{{ p.name }}</option>
            </select>
          </label>
          <button v-if="projectList.hasNext" class="quiet" type="button" :disabled="projectList.loading" @click="projectList.more">更多项目</button>
        </form>
      </div>
    </div>
    <p v-if="orgList.error || projectList.error" class="error" role="alert">{{ orgList.error || projectList.error }}</p>
    <p v-if="orgList.loading && !org" class="empty" role="status">正在读取组织…</p>
    <p v-else-if="!org" class="empty">没有找到可用组织。</p>
    <template v-else>
      <OrganizationManagement v-if="canManage" :key="org" :owner="orgRole === 'owner'" :org :projects :csrf @expired="emit('expired')" @projects-changed="projectCreated"/>
      <template v-if="canBill">
      <form class="row" @submit.prevent="loadPlans">
        <input aria-label="按名称查找套餐" v-model="catalogSearch" maxlength="128" placeholder="套餐名称" :disabled="busy"/>
        <button class="quiet" :disabled="busy || catalog.loading">查找套餐</button>
        <button v-if="catalog.hasNext" type="button" class="quiet" :disabled="catalog.loading" @click="catalog.more">更多套餐</button>
      </form>
      <p v-if="catalog.error" class="error" role="alert">{{ catalog.error }}</p>
      <p v-if="catalog.loading && !offers.length" class="empty" role="status">正在读取服务目录…</p>
      <p v-else-if="!offers.length" class="empty">没有找到在售套餐。</p>
      <form v-else @submit.prevent="submit">
        <div class="offers" role="radiogroup" aria-label="服务套餐">
          <label v-for="{ name, summary, category, price } in offers" :key="price.id"
            class="offer panel" :class="{ selected: priceID === price.id }">
            <span class="row between">
              <span class="category">{{ category }}</span>
              <input v-model="priceID" type="radio" name="price" :value="price.id" :disabled="busy"/>
            </span>
            <strong>{{ name }}</strong>
            <span v-if="summary" class="muted">{{ summary }}</span>
            <span class="muted"><b>{{ money(price.amount_minor, price.currency) }}</b> / {{ periods[price.period_key] ?? price.period_key }}</span>
          </label>
        </div>
        <div class="panel checkout">
          <div class="row between">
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
          <p class="notice" v-if="created" role="status">订单已创建 <code>{{ created }}</code></p>
        </div>
      </form>
      <p class="error" v-if="error" role="alert">{{ error }}</p>
      <OrganizationLedger ref="ledger" :key="org" :prefix :project :projectNames :planNames :csrf
        @expired="emit('expired')"/>
      </template>
      <SupportTickets v-if="project" :key="project" :project :csrf @expired="emit('expired')"/>
    </template>
  </main>
</template>

<style scoped>
.scopes { display: grid; gap: 10px; min-width: 0; width: min(100%, 620px); }
form.row { flex-wrap: wrap; min-width: 0; margin-block: 10px; }
form.row input { flex: 1 1 9rem; max-width: 18rem; }
.scopes label { flex: 1 1 12rem; }
@media (max-width: 540px) {
  .scopes label { flex-basis: 100%; }
  .scopes form.row { margin: 0; }
}
</style>
