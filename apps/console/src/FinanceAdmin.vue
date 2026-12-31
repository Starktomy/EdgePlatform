<script setup lang="ts">
import { onScopeDispose, ref } from 'vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { localTime, money } from '../../../packages/ui/format'
import { message, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'

type Refund = {
  id: string; payment_id: string; order_id: string; amount_minor: string; currency: string
  reason: string; state: string; channel_ref?: string; created_at: string
}
type Channel = { id: string; method: string; account_key: string; state: string }
type Reconciliation = {
  id: string; merchant_id: string; business_day: string; currency: string
  reported_minor: string; booked_minor: string; state: string
}
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const controller = new AbortController()
const refunds = collection<Refund>(() => '/api/v1/admin/refunds', () => emit('expired'))
const channels = collection<Channel>(() => '/api/v1/admin/payment-channels', () => emit('expired'))
const reconciliations = collection<Reconciliation>(() => '/api/v1/admin/reconciliations', () => emit('expired'))
const busy = ref(false)
const error = ref('')
const notice = ref('')
const reason = ref('财务复核')
const accountKey = ref('')
const signingRef = ref('')
const reconcileChannel = ref('')
const reconcileDay = ref(new Date().toISOString().slice(0, 10))
const reconcileReported = ref('0')
onScopeDispose(() => controller.abort())

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) { emit('expired'); return '' }
  if (err instanceof RequestError && err.status === 403) return '当前账户没有财务运营权限。'
  return message(err)
}

async function perform(action: () => Promise<string>) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  try {
    notice.value = await action()
    await Promise.all([refunds.refresh(), channels.refresh(), reconciliations.refresh()])
  } catch (err) {
    if (!controller.signal.aborted) error.value = handle(err)
  } finally { busy.value = false }
}

function reconcile() {
  void perform(async () => {
    const result = await request<Reconciliation>('/api/v1/admin/reconciliations', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: crypto.randomUUID(),
      body: { merchant_id: reconcileChannel.value, business_day: reconcileDay.value, currency: 'CNY',
        reported_minor: reconcileReported.value.trim() }
    })
    return result.state === 'matched' ? '渠道流水与账面净额一致。' : `发现对账差异：渠道 ${result.reported_minor} 分，账面 ${result.booked_minor} 分。`
  })
}

function review(refund: Refund, decision: 'approve' | 'reject') {
  void perform(async () => {
    const text = reason.value.trim() || (decision === 'approve' ? '财务复核通过' : '财务复核拒绝')
    await request(`/api/v1/admin/refunds/${encodeURIComponent(refund.id)}/reviews`, {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: crypto.randomUUID(),
      body: { decision, reason: text }
    })
    return decision === 'approve' ? '退款已批准，可提交到原支付渠道。' : '退款申请已拒绝。'
  })
}

function submit(refund: Refund) {
  void perform(async () => {
    const result = await request<Refund>(`/api/v1/admin/refunds/${encodeURIComponent(refund.id)}/submissions`, {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: crypto.randomUUID(), body: {}
    })
    return result.state === 'settled' ? '渠道退款已成功并完成账务冲回。' : '退款尚未结算，请核对原渠道处理结果。'
  })
}

function createChannel() {
  void perform(async () => {
    await request('/api/v1/admin/payment-channels', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: crypto.randomUUID(),
      body: { method: 'stripe', account_key: accountKey.value.trim(), signing_ref: signingRef.value.trim() }
    })
    accountKey.value = signingRef.value = ''
    return 'Stripe 支付渠道已登记并启用。'
  })
}

const stateNames: Record<string, string> = {
  requested: '待审批', approved: '已批准', rejected: '已拒绝', submitted: '提交中', review: '待核对', settled: '已退款', failed: '失败'
}
</script>

<template>
  <div class="finance-admin">
    <div class="eyebrow">财务运营</div>
    <h2>支付渠道</h2>
    <p class="muted">渠道配置文件必须由服务账号持有、权限为 0400 或 0600；界面只登记配置引用，不保存密钥。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <form class="panel form-grid" @submit.prevent="createChannel">
      <label>渠道<select disabled><option>Stripe Checkout</option></select></label>
      <label>账户标识<input v-model.trim="accountKey" required maxlength="96" placeholder="main" :disabled="busy"/></label>
      <label>私有配置路径<input v-model.trim="signingRef" required placeholder="file:/etc/edge-api/payments/stripe.json" :disabled="busy"/></label>
      <button type="submit" :disabled="busy || !accountKey.trim() || !signingRef.trim()">登记渠道</button>
    </form>
    <RecordsPanel :list="channels" title="支付渠道" name="渠道">
      <table><thead><tr><th>渠道</th><th>账户</th><th>状态</th><th>编号</th></tr></thead><tbody>
        <tr v-for="channel in channels.items" :key="channel.id"><td data-label="渠道"><b>{{ channel.method }}</b></td><td data-label="账户">{{ channel.account_key }}</td><td data-label="状态">{{ channel.state === 'enabled' ? '已启用' : '已停用' }}</td><td data-label="编号"><code>{{ channel.id }}</code></td></tr>
      </tbody></table>
    </RecordsPanel>
    <section class="panel form-grid" aria-label="渠道对账">
      <label>支付渠道<select v-model="reconcileChannel" required :disabled="busy"><option value="" disabled>选择渠道</option><option v-for="channel in channels.items" :key="channel.id" :value="channel.id">{{ channel.account_key }} · {{ channel.method }}</option></select></label>
      <label>营业日<input v-model="reconcileDay" type="date" required :disabled="busy"/></label>
      <label>渠道净额（分）<input v-model.trim="reconcileReported" required pattern="-?[0-9]+" :disabled="busy"/></label>
      <button type="button" :disabled="busy || !reconcileChannel || !reconcileDay" @click="reconcile">执行对账</button>
    </section>
    <RecordsPanel :list="reconciliations" title="渠道对账结果" name="对账记录">
      <table><thead><tr><th>营业日</th><th>渠道</th><th>渠道净额</th><th>账面净额</th><th>结果</th></tr></thead><tbody>
        <tr v-for="item in reconciliations.items" :key="item.id"><td data-label="营业日">{{ item.business_day }}</td><td data-label="渠道"><code>{{ item.merchant_id.slice(0, 12) }}</code></td><td data-label="渠道净额">{{ money(item.reported_minor, item.currency) }}</td><td data-label="账面净额">{{ money(item.booked_minor, item.currency) }}</td><td data-label="结果"><span class="tag" :class="item.state === 'matched' ? 'matched' : 'discrepancy'">{{ item.state === 'matched' ? '一致' : '有差异' }}</span></td></tr>
      </tbody></table>
    </RecordsPanel>
    <RecordsPanel :list="refunds" title="退款审批与执行" name="退款">
      <template #notice><label class="inline-field">复核说明<input v-model.trim="reason" maxlength="253" :disabled="busy"/></label></template>
      <table><thead><tr><th>退款</th><th>订单与金额</th><th>原因</th><th>状态</th><th>操作</th></tr></thead><tbody>
        <tr v-for="refund in refunds.items" :key="refund.id">
          <td data-label="退款"><code>{{ refund.id.slice(0, 12) }}</code><small>{{ localTime(refund.created_at) }}</small></td>
          <td data-label="订单与金额"><code>{{ refund.order_id.slice(0, 12) }}</code><small>{{ money(refund.amount_minor, refund.currency) }}</small></td>
          <td data-label="原因">{{ refund.reason }}</td>
          <td data-label="状态"><span class="tag">{{ stateNames[refund.state] ?? refund.state }}</span><small v-if="refund.channel_ref">{{ refund.channel_ref }}</small></td>
          <td data-label="操作" class="actions"><button v-if="refund.state === 'requested'" type="button" :disabled="busy" @click="review(refund, 'approve')">批准</button><button v-if="refund.state === 'requested'" class="quiet danger" type="button" :disabled="busy" @click="review(refund, 'reject')">拒绝</button><button v-if="['approved','submitted','review'].includes(refund.state)" type="button" :disabled="busy" @click="submit(refund)">{{ refund.state === 'approved' ? '提交退款' : '重试退款' }}</button></td>
        </tr>
      </tbody></table>
    </RecordsPanel>
  </div>
</template>

<style scoped>
.finance-admin { margin-top: 28px; }.finance-admin > .panel, .finance-admin > .records { margin-top: 20px; }.form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(190px, 100%), 1fr)); gap: 14px; align-items: end; padding: 18px; }.form-grid button { justify-self: start; }
.inline-field { display: flex; gap: 10px; align-items: center; margin-bottom: 10px; color: var(--muted); }.inline-field input { max-width: 320px; }.actions { display: flex; gap: 6px; flex-wrap: wrap; }.danger { color: var(--danger); } td small { display: block; color: var(--muted); margin-top: 3px; }
.matched { color: var(--success); background: var(--success-bg); }.discrepancy { color: var(--danger); background: var(--danger-bg); }
@media (max-width: 560px) { .form-grid button { width: 100%; }.inline-field { flex-direction: column; align-items: stretch; }.inline-field input { max-width: none; } }
</style>
