<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import ProxyLogins from './ProxyLogins.vue'
import Subscriptions from './Subscriptions.vue'
import CDNSites from './CDNSites.vue'
import UsagePanel from '../../../packages/ui/UsagePanel.vue'
import OrderTable from '../../../packages/ui/OrderTable.vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import SettlementTable, { type Settlement } from '../../../packages/ui/SettlementTable.vue'
import { type Order, localTime, money, stateName } from '../../../packages/ui/format'
import { message, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'

type Method = { id: string; name: string; provider?: string }
type Contract = {
  id: string
  project_id: string
  order_id: string
  plan_version: string
  plan_name?: string
  state: string
  expires_at?: string
  auto_renew: boolean
  price_id?: string
  renewal_amount_minor?: string
}
type Entitlement = { id: string; kind: string; state: string; contract_id: string; valid_until?: string }
type Refund = {
  id: string; payment_id: string; order_id: string; amount_minor: string; currency: string
  reason: string; state: string; channel_ref?: string; created_at: string
}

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
const refunds = collection<Refund>(() => props.prefix + '/refunds', expired)
const contracts = collection<Contract>(() => props.prefix + '/contracts', expired)
const rights = collection<Entitlement>(() =>
  props.project ? '/api/v1/projects/' + encodeURIComponent(props.project) + '/entitlements' : '', expired
)
const proxy = ref<InstanceType<typeof ProxyLogins>>()
const subscriptions = ref<InstanceType<typeof Subscriptions>>()
const cdn = ref<InstanceType<typeof CDNSites>>()
const usage = ref<InstanceType<typeof UsagePanel>>()
const sandbox = computed(() => methods.items.find(v => v.id && v.name === '本地模拟支付'))
const recurringMethods = computed(() => methods.items.filter(method => method.provider === 'stripe'))
// A dropped response can be retried with the original key. Rotate it only
// after the API explicitly rejects an expired payment attempt.
const replacements = new Map<string, string>()
const dialog = ref<HTMLDialogElement>()
const selected = ref<Order>()
const selectedMethod = ref<Method>()
const paying = ref('')
const notice = ref('')
const error = ref('')
const refundOrder = ref<Order>()
const refundAmount = ref('')
const refundReason = ref('')
const refundDialog = ref<HTMLDialogElement>()
// A response can disappear after the server has reserved the refundable
// amount. Retain the key only for the same request in this organization.
const pendingRefunds = new Map<string, string>()
const cancelOrder = ref<Order>()
const cancelReason = ref('')
const cancelDialog = ref<HTMLDialogElement>()
const cancelling = ref('')
const pendingCancellations = new Map<string, string>()
const autoDialog = ref<HTMLDialogElement>()
const autoContract = ref<Contract>()
const autoChannel = ref('')
const autoPaymentMethod = ref('')
let active: AbortController | undefined
let cancelActive: AbortController | undefined
onScopeDispose(() => {
  active?.abort()
  cancelActive?.abort()
  active = undefined
  cancelActive = undefined
})

defineExpose({ refreshOrders: orders.refresh })

function confirm(order: Order) {
  if (order.state !== 'pending' || order.payment_pending || paying.value || cancelling.value || !methods.items.length) return
  selected.value = order
  selectedMethod.value = sandbox.value ?? methods.items[0]
  dialog.value?.showModal()
}

function openCancellation(order: Order) {
  if (order.state !== 'pending' || paying.value || cancelling.value) return
  error.value = notice.value = ''
  cancelOrder.value = order
  cancelReason.value = ''
  cancelDialog.value?.showModal()
}

function closeCancellation() {
  if (cancelling.value) return
  cancelDialog.value?.close()
  cancelOrder.value = undefined
}

async function submitCancellation() {
  const order = cancelOrder.value
  const reason = cancelReason.value.trim()
  if (!order || cancelling.value) return
  if (!reason) {
    error.value = '请填写取消原因。'
    return
  }
  const control = new AbortController()
  cancelActive = control
  cancelling.value = order.id
  error.value = notice.value = ''
  const signature = JSON.stringify([order.id, reason])
  const key = pendingCancellations.get(signature) ?? crypto.randomUUID()
  pendingCancellations.set(signature, key)
  try {
    await request(props.prefix + '/orders/' + encodeURIComponent(order.id) + '/cancellations', {
      method: 'POST', csrf: props.csrf, signal: control.signal, key, body: { reason }
    })
    pendingCancellations.delete(signature)
    cancelDialog.value?.close()
    cancelOrder.value = undefined
    notice.value = '订单已取消，不会创建合同或扣款。'
    await orders.reload()
  } catch (err) {
    if (err instanceof RequestError && err.status < 500) pendingCancellations.delete(signature)
    if (err instanceof RequestError && err.status === 401) expired()
    else if (cancelActive === control) error.value = message(err)
  } finally {
    if (cancelActive === control) {
      cancelActive = undefined
      cancelling.value = ''
    }
  }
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
  const method = selectedMethod.value
  const order = selected.value
  if (!method || !order || paying.value) return
  dialog.value?.close()
  selected.value = undefined
  paying.value = order.id
  error.value = ''
  notice.value = method.provider === 'sandbox' ? '正在提交本地模拟付款…' : '正在创建支付渠道会话…'

  const control = new AbortController()
  const { signal } = control
  active = control
  const deadline = window.setTimeout(() => control.abort(), 20000)
  const key = `checkout-${order.id}-${method.id}`
  const path = props.prefix + '/orders/' + encodeURIComponent(order.id)
  try {
    const attempt = await request<{ id: string; state: string; provider?: string; payment_url?: string }>(path + '/checkout', {
      method: 'POST', csrf: props.csrf, signal, key: replacements.get(key) ?? key,
      body: { method_id: method.id }
    })
    signal.throwIfAborted()
    if (attempt.payment_url) {
      const target = new URL(attempt.payment_url, window.location.origin)
      const allowed = target.protocol === 'https:' || (window.location.protocol === 'http:' && target.protocol === 'http:')
      if (!allowed) {
        error.value = '支付跳转地址无效，请联系支持人员。'
        return
      }
      notice.value = '支付会话已创建，正在跳转到支付渠道…'
      window.location.assign(target.href)
      return
    }
    if (attempt.state !== 'succeeded') {
      notice.value = '尚未收到付款成功回执，请刷新订单核对状态。'
      return
    }
    notice.value = '付款成功，正在生成合同和项目权益…'
    while (true) {
      signal.throwIfAborted()
      const detail = await request<Order>(path, { signal })
      signal.throwIfAborted()
      orders.items = orders.items.map(item => item.id === detail.id ? detail : item)
      if (detail.state === 'completed') {
        notice.value = '付款成功，订单已完成。请查看合同和项目权益。'
        break
      }
      if (!['paid', 'fulfilling', 'pending'].includes(detail.state)) {
        notice.value = '付款已受理，当前订单状态为' + stateName(detail.state) + '。'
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
      void refunds.refresh()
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

function canRefund(order: Order) {
  return ['completed', 'partial_refund'].includes(order.state) && !paying.value
}

function toMinor(raw: string) {
  const text = raw.trim()
  if (!/^\d+(\.\d{1,2})?$/.test(text)) return ''
  const [whole, fraction = ''] = text.split('.')
  const value = BigInt(whole) * 100n + BigInt((fraction + '00').slice(0, 2))
  return value > 0n ? value.toString() : ''
}

function openRefund(order: Order) {
  if (!canRefund(order)) return
  error.value = ''
  refundOrder.value = order
  const digits = order.amount_minor.padStart(3, '0')
  refundAmount.value = digits.slice(0, -2) + '.' + digits.slice(-2)
  refundReason.value = ''
  refundDialog.value?.showModal()
}

async function submitRefund() {
  if (paying.value) return
  const order = refundOrder.value
  const amount = toMinor(refundAmount.value)
  if (!order || !amount || !refundReason.value.trim()) {
    error.value = '请输入最多两位小数的有效金额和退款原因。'
    return
  }
  if (BigInt(amount) > BigInt(order.amount_minor)) {
    error.value = '退款金额不能超过订单金额。'
    return
  }
  const control = new AbortController()
  active = control
  paying.value = order.id
  error.value = notice.value = ''
  const body = { amount_minor: amount, reason: refundReason.value.trim() }
  const action = JSON.stringify([order.id, body])
  const key = pendingRefunds.get(action) ?? crypto.randomUUID()
  pendingRefunds.set(action, key)
  try {
    await request(props.prefix + '/orders/' + encodeURIComponent(order.id) + '/refund-requests', {
      method: 'POST', csrf: props.csrf, signal: control.signal, key, body
    })
    pendingRefunds.delete(action)
    refundDialog.value?.close()
    refundOrder.value = undefined
    notice.value = '退款申请已提交，等待财务审批。'
  } catch (err) {
    if (err instanceof RequestError && err.status < 500) pendingRefunds.delete(action)
    if (err instanceof RequestError && err.status === 401) { active = undefined; expired(); return }
    if (control === active) error.value = message(err)
  } finally {
    if (control === active) {
      active = undefined
      paying.value = ''
      void refunds.refresh()
    }
  }
}

const refundStateNames: Record<string, string> = {
  requested: '待审批', approved: '已批准', rejected: '已拒绝', submitted: '提交中',
  review: '待核对', settled: '已退款', failed: '失败'
}

async function renew(contract: Contract) {
  if (!contract.price_id || paying.value) return
  const control = new AbortController()
  active = control
  paying.value = contract.id
  error.value = notice.value = ''
  try {
    const quote = await request<{ id: string }>(props.prefix + '/contracts/' + encodeURIComponent(contract.id) + '/renewals', {
      method: 'POST', csrf: props.csrf, signal: control.signal, key: crypto.randomUUID(),
      body: { price_id: contract.price_id }
    })
    await request(props.prefix + '/orders', {
      method: 'POST', csrf: props.csrf, signal: control.signal, key: crypto.randomUUID(),
      body: { quote_id: quote.id }
    })
    notice.value = '续费订单已创建，请在订单列表中选择支付方式。'
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) { active = undefined; expired(); return }
    if (control === active) error.value = message(err)
  } finally {
    if (control === active) {
      active = undefined
      paying.value = ''
      void orders.refresh()
    }
  }
}

function openAutoRenew(contract: Contract) {
  if (!contract.price_id || !contract.renewal_amount_minor || !recurringMethods.value.length) return
  error.value = ''
  autoContract.value = contract
  autoChannel.value = recurringMethods.value[0].id
  autoPaymentMethod.value = ''
  autoDialog.value?.showModal()
}

function closeAutoRenew() {
  autoDialog.value?.close()
  autoContract.value = undefined
  autoPaymentMethod.value = ''
}

async function configureAutoRenew() {
  const contract = autoContract.value
  if (!contract?.price_id || !contract.renewal_amount_minor || !autoChannel.value || !autoPaymentMethod.value.trim()) {
    error.value = '请选择支付渠道并填写有效的 Stripe 支付方式引用。'
    return
  }
  const control = new AbortController()
  active = control
  paying.value = contract.id
  error.value = notice.value = ''
  try {
    await request(props.prefix + '/contracts/' + encodeURIComponent(contract.id) + '/renewal-mandates', {
      method: 'POST', csrf: props.csrf, signal: control.signal, key: crypto.randomUUID(),
      body: { channel_id: autoChannel.value, payment_method_ref: autoPaymentMethod.value.trim(),
        price_id: contract.price_id, max_minor: contract.renewal_amount_minor }
    })
    closeAutoRenew()
    notice.value = '自动续费已开启。到期前将以授权限额自动续费同一合同。'
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) { active = undefined; expired(); return }
    if (control === active) error.value = message(err)
  } finally {
    if (control === active) {
      active = undefined
      paying.value = ''
      void contracts.refresh()
    }
  }
}

async function disableAutoRenew(contract: Contract) {
  if (paying.value) return
  const control = new AbortController()
  active = control
  paying.value = contract.id
  error.value = notice.value = ''
  try {
    await request(props.prefix + '/contracts/' + encodeURIComponent(contract.id), {
      method: 'PATCH', csrf: props.csrf, signal: control.signal, key: crypto.randomUUID(),
      ifMatch: '*', body: { auto_renew: false }
    })
    notice.value = '自动续费已关闭。'
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) { active = undefined; expired(); return }
    if (control === active) error.value = message(err)
  } finally {
    if (control === active) {
      active = undefined
      paying.value = ''
      void contracts.refresh()
    }
  }
}
</script>

<template>
  <OrderTable :list="orders" :projectNames>
    <template #notice>
      <p v-if="methods.items.length && !notice" class="muted">支付由所选渠道完成；真实支付成功回执入账后自动履约。</p>
      <p v-if="notice" class="notice" role="status">{{ notice }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </template>
    <template #action="{ order }">
      <span v-if="order.payment_pending" class="muted">请勿重复付款</span>
      <div v-else-if="order.state === 'pending'" class="row order-actions">
        <button v-if="methods.items.length" type="button" :disabled="!!paying || !!cancelling" @click="confirm(order)">
          {{ paying === order.id ? '处理中…' : '去支付' }}
        </button>
        <button class="quiet" type="button" :disabled="!!paying || !!cancelling" @click="openCancellation(order)">
          {{ cancelling === order.id ? '取消中…' : '取消订单' }}
        </button>
      </div>
      <button v-else-if="canRefund(order)" class="quiet" type="button" :disabled="!!paying" @click="openRefund(order)">
        {{ paying === order.id ? '提交中…' : '申请退款' }}
      </button>
      <span v-else class="muted">—</span>
    </template>
  </OrderTable>

  <dialog ref="dialog" class="payment-dialog" aria-labelledby="payment-title" @cancel="selected = undefined">
    <h2 id="payment-title">选择支付方式</h2>
    <template v-if="selected">
      <p class="muted">订单 <code>{{ selected.id }}</code></p>
      <p class="total">{{ projectNames[selected.project_id] ?? selected.project_id }}
        <b>{{ money(selected.amount_minor, selected.currency) }}</b>
      </p>
      <div class="method-list">
        <label v-for="method in methods.items" :key="method.id" class="method-option">
          <input v-model="selectedMethod" type="radio" :value="method" :name="'payment-' + selected.id"/>
          <span><b>{{ method.name }}</b><small>{{ method.provider === 'sandbox' ? '仅开发环境使用，不会实际扣款' : '跳转到支付渠道托管页面，签约信息不经过本站' }}</small></span>
        </label>
      </div>
      <div class="row">
        <button class="quiet" type="button" autofocus @click="dialog?.close(); selected = undefined">取消</button>
        <button type="button" :disabled="!selectedMethod" @click="checkout">{{ selectedMethod?.provider === 'sandbox' ? '确认模拟付款' : '前往支付' }}</button>
      </div>
    </template>
  </dialog>

  <dialog ref="cancelDialog" class="payment-dialog" aria-labelledby="cancel-title"
    @cancel.prevent="closeCancellation" @close="cancelOrder = undefined; error = ''">
    <h2 id="cancel-title">取消订单？</h2>
    <template v-if="cancelOrder">
      <p class="muted">订单 <code>{{ cancelOrder.id }}</code> · {{ money(cancelOrder.amount_minor, cancelOrder.currency) }}</p>
      <form @submit.prevent="submitCancellation">
        <p>取消后该订单不能继续付款，也不会创建合同或项目权益。已发起外部支付的订单须先完成核对。</p>
        <label>取消原因<input v-model.trim="cancelReason" required maxlength="256" :disabled="!!cancelling" placeholder="说明取消原因"/></label>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <div class="row">
          <button class="quiet" type="button" :disabled="!!cancelling" @click="closeCancellation">保留订单</button>
          <button type="submit" :disabled="!!cancelling || !cancelReason.trim()">{{ cancelling === cancelOrder.id ? '取消中…' : '确认取消订单' }}</button>
        </div>
      </form>
    </template>
  </dialog>

  <dialog ref="refundDialog" class="payment-dialog" aria-labelledby="refund-title" @cancel.prevent="!paying && refundDialog?.close()" @close="refundOrder = undefined">
    <h2 id="refund-title">申请退款</h2>
    <template v-if="refundOrder">
      <p class="muted">订单 <code>{{ refundOrder.id }}</code> · 实付 {{ money(refundOrder.amount_minor, refundOrder.currency) }}</p>
      <form @submit.prevent="submitRefund">
        <label>退款金额（元）<input v-model.trim="refundAmount" inputmode="decimal" required maxlength="21" pattern="[0-9]+(\.[0-9]{1,2})?" :disabled="!!paying"/></label>
        <label>退款原因<input v-model.trim="refundReason" required maxlength="253" :disabled="!!paying" placeholder="说明退款原因"/></label>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <div class="row">
          <button class="quiet" type="button" :disabled="!!paying" @click="refundDialog?.close(); refundOrder = undefined">取消</button>
          <button type="submit" :disabled="!!paying">{{ paying === refundOrder.id ? '提交中…' : '提交退款申请' }}</button>
        </div>
      </form>
    </template>
  </dialog>

  <dialog ref="autoDialog" class="payment-dialog" aria-labelledby="auto-title" @cancel.prevent="!paying && closeAutoRenew()">
    <h2 id="auto-title">开启自动续费</h2>
    <template v-if="autoContract">
      <p class="muted">合同 <code>{{ autoContract.id }}</code></p>
      <form @submit.prevent="configureAutoRenew">
        <label>支付渠道<select v-model="autoChannel" required :disabled="!!paying"><option v-for="method in recurringMethods" :key="method.id" :value="method.id">{{ method.name }}</option></select></label>
        <label>Stripe 支付方式引用<input v-model.trim="autoPaymentMethod" type="password" data-sensitive required autocomplete="off" pattern="pm_[a-zA-Z0-9_]+" maxlength="128" placeholder="pm_..." :disabled="!!paying"/></label>
        <p v-if="autoContract.renewal_amount_minor" class="muted">本合同每月扣款上限为 <b>{{ money(autoContract.renewal_amount_minor, 'CNY') }}</b>，通常在到期前三天扣款。关闭后不会再发起新扣款。</p>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <div class="row"><button class="quiet" type="button" :disabled="!!paying" @click="closeAutoRenew">取消</button><button type="submit" :disabled="!!paying">确认开启</button></div>
      </form>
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
  <UsagePanel v-if="project" :key="'usage-' + project" ref="usage" title="项目用量"
    :path="'/api/v1/projects/' + encodeURIComponent(project) + '/usage'" @expired="expired"/>
  <RecordsPanel :list="refunds" title="退款记录" name="退款">
    <table>
      <thead><tr><th>退款编号</th><th>关联订单</th><th>金额</th><th>原因</th><th>状态</th><th>申请时间</th></tr></thead>
      <tbody><tr v-for="refund in refunds.items" :key="refund.id">
        <td data-label="退款编号"><code>{{ refund.id }}</code></td>
        <td data-label="关联订单"><code>{{ refund.order_id }}</code></td>
        <td data-label="金额">{{ money(refund.amount_minor, refund.currency) }}</td>
        <td data-label="原因">{{ refund.reason }}</td>
        <td data-label="状态"><span class="tag">{{ refundStateNames[refund.state] ?? refund.state }}</span><small v-if="refund.channel_ref">渠道 {{ refund.channel_ref }}</small></td>
        <td data-label="申请时间">{{ localTime(refund.created_at) }}</td>
      </tr></tbody>
    </table>
  </RecordsPanel>
  <RecordsPanel :list="contracts" title="组织合同" name="合同">
    <table>
      <thead>
        <tr><th>套餐与合同编号</th><th>所属项目与关联订单</th><th>到期时间</th><th>状态</th><th>操作</th></tr>
      </thead>
      <tbody>
        <tr v-for="contract in contracts.items" :key="contract.id">
          <td data-label="套餐与合同编号">
            <div>{{ contract.plan_name ?? planNames[contract.plan_version] ?? contract.plan_version }}<br><code>{{ contract.id }}</code></div>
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
          <td data-label="操作" class="contract-actions">
            <button v-if="contract.price_id && contract.state === 'active'" class="quiet" type="button" :disabled="!!paying" @click="renew(contract)">{{ paying === contract.id ? '处理中…' : '续费' }}</button>
            <button v-if="contract.auto_renew" class="quiet" type="button" :disabled="!!paying" @click="disableAutoRenew(contract)">关闭自动续费</button>
            <button v-else-if="contract.price_id && contract.renewal_amount_minor && contract.state === 'active' && recurringMethods.length" class="quiet" type="button" :disabled="!!paying" @click="openAutoRenew(contract)">开启自动续费</button>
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
.payment-dialog form { display: grid; gap: 14px; }
.method-list { display: grid; gap: 8px; margin-top: 16px; }
.method-option { display: flex; flex-direction: row; align-items: flex-start; gap: 10px; padding: 12px; border: 1px solid var(--rule); border-radius: 6px; }
.method-option input { width: auto; margin-top: 3px; }.method-option span { display: grid; gap: 3px; }.method-option small { color: var(--muted); }
.order-actions { gap: 8px; flex-wrap: wrap; }
</style>
