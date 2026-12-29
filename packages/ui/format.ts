export type Order = {
  id: string
  project_id: string
  state: string
  payment_pending: boolean
  amount_minor: string
  currency: string
}

// The API uses decimal strings for money. Keep the integer part exact above 2^53.
export function money(amountMinor: string, currency: string): string {
  const formatter = new Intl.NumberFormat('zh-CN', { style: 'currency', currency })
  const scale = formatter.resolvedOptions().maximumFractionDigits ?? 2
  const amount = BigInt(amountMinor)
  const factor = 10n ** BigInt(scale)
  const fraction = ((amount < 0n ? -amount : amount) % factor).toString().padStart(scale, '0')
  const units = amount / factor
  // BigInt has no signed zero. Keep the sign for negatives smaller than one unit.
  return formatter.formatToParts(amount < 0n && units === 0n ? -0 : units)
    .map(part => part.type === 'fraction' ? fraction : part.value)
    .join('')
}

const states: Record<string, string> = {
  pending: '待付款', paid: '已支付', fulfilling: '开通中', partial: '部分开通',
  completed: '已完成', cancelled: '已取消', expired: '已过期', credited: '已折抵',
  refunding: '退款中', refunded: '已退款', partial_refund: '部分退款', review: '核对中',
  active: '生效中', booked: '已入账', suspended: '已暂停', revoked: '已撤销', terminated: '已终止'
}

export const stateName = (state: string) => states[state] ?? state

export function localTime(value: string | null): string {
  if (!value) return '—'
  const time = new Date(value)
  return Number.isNaN(time.getTime()) ? '—' : time.toLocaleString('zh-CN', { hour12: false })
}
