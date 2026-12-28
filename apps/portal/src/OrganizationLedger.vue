<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import ProxyLogins from './ProxyLogins.vue'
import Subscriptions from './Subscriptions.vue'
import CDNSites from './CDNSites.vue'
import UsagePanel from './UsagePanel.vue'
import OrderTable from '../../../packages/ui/OrderTable.vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import SettlementTable, { type Settlement } from '../../../packages/ui/SettlementTable.vue'
import { type Order, localTime, money, stateName } from '../../../packages/ui/format'
import { message, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'

type Method = { id: string; name: string }
type Contract = {
  id: string
  project_id: string
  order_id: string
  plan_version: string
  state: string
  expires_at?: string
  auto_renew: boolean
}
type Entitlement = { id: string; kind: string; state: string; contract_id: string; valid_until?: string }

const props = defineProps<{
  prefix: string
  csrf: string
  project: string
  projectNames: Record<string, string>
  planNames: Record<string, string>
}>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const kinds: Record<string, string> = { subscription: '订阅代理', forward: 'HTTP / SOCKS5 代理', cdn: 'CDN 加速' }

// The parent keys this component by organization, so the whole ledger and
// any in-flight payment are disposed together when its owner changes.
const orders = collection<Order>(() => props.prefix + '/orders', expired)
const methods = collection<Method>(() => props.prefix + '/payment-methods', expired)
const transactions = collection<Settlement>(() => props.prefix + '/transactions', expired)
const contracts = collection<Contract>(() => props.prefix + '/contracts', expired)
const rights = collection<Entitlement>(() =>
  props.project ? '/api/v1/projects/' + encodeURIComponent(props.project) + '/entitlements' : '', expired
)
const proxy = ref<InstanceType<typeof ProxyLogins>>()
const subscriptions = ref<InstanceType<typeof Subscriptions>>()
const cdn = ref<InstanceType<typeof CDNSites>>()
const usage = ref<InstanceType<typeof UsagePanel>>()
const sandbox = computed(() => methods.items.find(v => v.id && v.name === '本地模拟支付'))
// A dropped response can be retried with the original key. Rotate it only
// after the API explicitly rejects an expired payment attempt.
const replacements = new Map<string, string>()
const dialog = ref<HTMLDialogElement>()
const selected = ref<Order>()
const paying = ref('')
const notice = ref('')
const error = ref('')
let active: AbortController | undefined
onScopeDispose(() => {
  active?.abort()
  active = undefined
})

defineExpose({ refreshOrders: orders.refresh })

function confirm(order: Order) {
  if (order.state !== 'pending' || paying.value || !sandbox.value) return
  selected.value = order
  dialog.value?.showModal()
}

function waitForWorker(signal: AbortSignal) {
  return new Promise<void>(resolve => {
    const timer = window.setTimeout(done, 1000)
    function done() {
      clearTimeout(timer)
      signal.removeEventListener('abort', done)
      resolve()
    }
    signal.addEventListener('abort', done)
  })
}

async function checkout() {
  const method = sandbox.value
  const order = selected.value
  if (!method || !order || paying.value) return
  dialog.value?.close()
  selected.value = undefined
  paying.value = order.id
  error.value = ''
  notice.value = '正在提交本地模拟付款…'

  const control = new AbortController()
  const { signal } = control
  active = control
  const deadline = window.setTimeout(() => control.abort(), 20000)
  const key = `checkout-${order.id}-${method.id}`
  const path = props.prefix + '/orders/' + encodeURIComponent(order.id)
  try {
    const attempt = await request<{ id: string; state: string }>(path + '/checkout', {
      method: 'POST', csrf: props.csrf, signal, key: replacements.get(key) ?? key,
      body: { method_id: method.id }
    })
    signal.throwIfAborted()
    if (attempt.state !== 'succeeded') {
      notice.value = '尚未收到模拟付款成功回执，请刷新订单核对状态。'
      return
    }
    notice.value = '模拟付款成功，正在生成合同和项目权益…'
    while (true) {
      signal.throwIfAborted()
      const detail = await request<Order>(path, { signal })
      signal.throwIfAborted()
      orders.items = orders.items.map(item => item.id === detail.id ? detail : item)
      if (detail.state === 'completed') {
        notice.value = '模拟付款成功，订单已完成。正向代理权益可用于创建本机代理账号。'
        break
      }
      if (!['paid', 'fulfilling', 'pending'].includes(detail.state)) {
        notice.value = '模拟付款已受理，当前订单状态为' + stateName(detail.state) + '。'
        break
      }
      await waitForWorker(signal)
    }
  } catch (err) {
    if (control !== active) return
    notice.value = ''
    if (err instanceof RequestError && err.status === 401) {
      active = undefined
      expired()
      return
    }
    if (err instanceof RequestError && err.status === 409 && err.code === 'checkout_expired') {
      replacements.set(key, crypto.randomUUID())
    }
    error.value = signal.aborted ? '订单处理仍待确认，请稍后刷新订单、合同和权益。' : message(err)
  } finally {
    clearTimeout(deadline)
    if (control === active) {
      active = undefined
      paying.value = ''
      void orders.reload()
      void contracts.refresh()
      void transactions.refresh()
      if (props.project) {
        void rights.refresh()
        void proxy.value?.refresh()
        void subscriptions.value?.refresh()
        void cdn.value?.refresh()
        void usage.value?.refresh()
      }
    }
  }
}
</script>

<template>
  <OrderTable :list="orders" :projectNames>
    <template #notice>
      <p v-if="sandbox && !notice" class="muted">本地模拟支付不扣款。正向代理可通过已启用的节点提供服务。</p>
      <p v-if="notice" class="notice" role="status">{{ notice }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </template>
    <template #action="{ order }" v-if="sandbox && orders.items.some(item => item.state === 'pending')">
      <button v-if="order.state === 'pending'" type="button" :disabled="!!paying" @click="confirm(order)">
        {{ paying === order.id ? '处理中…' : '模拟付款' }}
      </button>
      <span v-else class="muted">—</span>
    </template>
  </OrderTable>

  <dialog ref="dialog" class="payment-dialog" aria-labelledby="payment-title" @cancel="selected = undefined">
    <h2 id="payment-title">本地模拟支付</h2>
    <template v-if="selected">
      <p class="muted">订单 <code>{{ selected.id }}</code></p>
      <p class="total">{{ projectNames[selected.project_id] ?? selected.project_id }}
        <b>{{ money(selected.amount_minor, selected.currency) }}</b>
      </p>
      <p>确认后生成合同和项目权益，不会实际扣款。购买正向代理后可创建 HTTP / SOCKS5 账号。</p>
      <div class="row">
        <button class="quiet" type="button" autofocus @click="dialog?.close(); selected = undefined">取消</button>
        <button type="button" @click="checkout">确认模拟付款</button>
      </div>
    </template>
  </dialog>

  <RecordsPanel v-if="project" :list="rights" title="项目权益" name="权益">
    <template #notice>
      <p class="muted">{{ projectNames[project] }} · 正向代理和 sing-box 订阅可在下方管理账号或下载链接，CDN 可配置站点域名与源站；具体节点发布状态以管理员配置为准。</p>
    </template>
    <table>
      <thead>
        <tr><th>权益类型</th><th>关联合同</th><th>到期时间</th><th>状态</th></tr>
      </thead>
      <tbody>
        <tr v-for="right in rights.items" :key="right.id">
          <td data-label="权益类型">{{ kinds[right.kind] ?? right.kind }}</td>
          <td data-label="关联合同"><code>{{ right.contract_id }}</code></td>
          <td data-label="到期时间">{{ right.valid_until ? localTime(right.valid_until) : '未设置' }}</td>
          <td data-label="状态"><span class="tag">{{ stateName(right.state) }}</span></td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
  <ProxyLogins v-if="project" :key="project" ref="proxy" :project :csrf @expired="expired"/>
  <Subscriptions v-if="project" :key="'subscriptions-' + project" ref="subscriptions" :project :csrf
    @expired="expired"/>
  <CDNSites v-if="project" :key="'cdn-' + project" ref="cdn" :project :csrf
    :entitlements="rights.items" @expired="expired"/>
  <UsagePanel v-if="project" :key="'usage-' + project" ref="usage" :project @expired="expired"/>
  <RecordsPanel :list="contracts" title="组织合同" name="合同">
    <table>
      <thead>
        <tr><th>套餐与合同编号</th><th>所属项目与关联订单</th><th>到期时间</th><th>状态</th></tr>
      </thead>
      <tbody>
        <tr v-for="contract in contracts.items" :key="contract.id">
          <td data-label="套餐与合同编号">
            <div>{{ planNames[contract.plan_version] ?? contract.plan_version }}<br><code>{{ contract.id }}</code></div>
          </td>
          <td data-label="项目与关联订单">
            <div>{{ projectNames[contract.project_id] ?? contract.project_id }}<br><code>{{ contract.order_id }}</code></div>
          </td>
          <td data-label="到期时间">{{ contract.expires_at ? localTime(contract.expires_at) : '未设置' }}</td>
          <td data-label="状态">
            <div><span class="tag">{{ stateName(contract.state) }}</span>
              <span class="muted" v-if="contract.auto_renew"> 自动续约</span>
            </div>
          </td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
  <SettlementTable :list="transactions"/>
</template>
<style scoped>
.payment-dialog {
  width: min(440px, calc(100% - 32px));
  padding: 24px;
  border: 0;
  border-radius: 16px;
  color: var(--ink);
}
.payment-dialog::backdrop { background: #10263788; }
.payment-dialog .row { justify-content: flex-end; margin-top: 22px; }
.payment-dialog button { padding-inline: 14px; }
</style>
