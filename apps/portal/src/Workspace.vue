<script setup lang="ts">
import { computed, onMounted, onScopeDispose, ref, watch } from 'vue'
import OrganizationLedger from './OrganizationLedger.vue'
import OrganizationManagement from './OrganizationManagement.vue'
import SupportTickets from './SupportTickets.vue'
import { request, pages, message, RequestError } from '../../../packages/ui/http'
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
const organizations = ref<Organization[]>([])
const orgRole = computed(() => organizations.value.find(item => item.id === org.value)?.role_key)
const canManage = computed(() => orgRole.value === 'owner' || orgRole.value === 'admin')
const canBill = computed(() => canManage.value || orgRole.value === 'finance')
const projects = ref<Scope[]>([])
const projectNames = computed(() => Object.fromEntries(projects.value.map(p => [p.id, p.name])))
const org = ref('')
const project = ref('')
const offers = ref<{ name: string; summary?: string; category: string; price: Price }[]>([])
const priceID = ref('')
const quantity = ref(1)
const offer = computed(() => offers.value.find(v => v.price.id === priceID.value))
const ledger = ref<InstanceType<typeof OrganizationLedger>>()
const planNames = ref<Record<string, string>>({})
const quote = ref<Quote>()
const created = ref('')
const busy = ref(false)
const initializing = ref(true)
const initError = ref('')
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

async function init() {
  initializing.value = true
  initError.value = ''
  try {
    const [orgs, plans] = await Promise.all([
      pages<Organization>(base, signal), pages<Plan>('/api/v1/public/catalog', signal)
    ])
    organizations.value = orgs
    planNames.value = Object.fromEntries(plans.map(p => [p.id, p.name]))
    offers.value = plans.flatMap(plan => plan.prices.map(price => ({
      name: plan.name, summary: plan.summary, category: plan.products.map(p => categories[p] ?? p).join(' · '), price
    })))
    priceID.value = offers.value[0]?.price.id ?? ''
    org.value = orgs[0]?.id ?? ''
  } catch (err) { if (!signal.aborted) initError.value = handle(err) }
  finally { initializing.value = false }
}
onMounted(init)

watch(org, async (id, _, cleanup) => {
  const scoped = new AbortController()
  cleanup(() => scoped.abort())
  projects.value = []
  project.value = created.value = error.value = ''
  if (!id) return
  try {
    const list = await pages<Scope>(prefix.value + '/projects', scoped.signal)
    if (scoped.signal.aborted) return
    projects.value = list
    project.value = list[0]?.id ?? ''
  } catch (err) { if (!scoped.signal.aborted) error.value = handle(err) }
})

async function projectCreated(id: string) {
  try {
    projects.value = await pages<Scope>(prefix.value + '/projects', signal)
    project.value = id
  } catch (err) { error.value = handle(err) }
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
      <div class="row scopes" v-if="organizations.length">
        <label>组织
          <select v-model="org" :disabled="busy">
            <option v-for="o in organizations" :key="o.id" :value="o.id">{{ o.name }}</option>
          </select>
        </label>
        <label>项目
          <select v-model="project" :disabled="busy || !projects.length">
            <option v-for="p in projects" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select>
        </label>
      </div>
    </div>
    <p v-if="initializing" class="empty" role="status">正在读取服务目录…</p>
    <div v-else-if="initError" class="row error" role="alert">
      {{ initError }} <button class="quiet" @click="init">重试</button>
    </div>
    <p v-else-if="!org" class="empty">当前没有可用组织。</p>
    <template v-else>
      <OrganizationManagement v-if="canManage" :key="org" :owner="orgRole === 'owner'" :org :projects :csrf @expired="emit('expired')" @projects-changed="projectCreated"/>
      <template v-if="canBill">
      <p v-if="!offers.length" class="empty">暂无在售套餐。</p>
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
