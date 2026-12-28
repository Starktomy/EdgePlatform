export type Order = {
  id: string
  project_id: string
  state: string
  amount_minor: string
  currency: string
}

// The API uses decimal strings for money. Keep the integer part exact above 2^53.
export function money(amountMinor: string, currency: string): string {
  const formatter = new Intl.NumberFormat('zh-CN', { style: 'currency', currency })
  const scale = formatter.resolvedOptions().maximumFractionDigits ?? 2
  const amount = BigInt(amountMinor)
  const factor = 10n ** BigInt(scale)
  const fraction = (amount % factor).toString().padStart(scale, '0')
  return formatter.formatToParts(amount / factor)
    .map(part => part.type === 'fraction' ? fraction : part.value)
    .join('')
}

const states: Record<string, string> = {
  pending: '待付款', paid: '已支付', fulfilling: '开通中', partial: '部分开通',
  completed: '已完成', cancelled: '已取消', expired: '已过期', credited: '已折抵',
  refunding: '退款中', refunded: '已退款', partial_refund: '部分退款', review: '核对中'
}

export const stateName = (state: string) => states[state] ?? state
