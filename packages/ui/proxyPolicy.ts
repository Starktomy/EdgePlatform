export type AccountAccessPolicy = {
  id?: string
  revision: string
  max_connections: number
  max_devices: number
  rate_bps: string
  sources: string[]
}

export function policySummary(policy: AccountAccessPolicy): string {
  const items: string[] = []
  if (policy.max_connections > 0) items.push(`${policy.max_connections} 条连接`)
  if (policy.max_devices > 0) items.push(`${policy.max_devices} 个来源设备`)
  const bits = BigInt(policy.rate_bps)
  if (bits > 0n) {
    const whole = bits / 1_000_000n
    const fraction = (bits % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '')
    items.push(`${whole}${fraction ? '.' + fraction : ''} Mbps`)
  }
  if (policy.sources.length) items.push(`${policy.sources.length} 个来源网段`)
  return items.length ? items.join(' · ') : '未设置额外限制'
}

export function bitsToMegabits(value: string): string {
  const bits = BigInt(value)
  if (bits === 0n) return ''
  const whole = bits / 1_000_000n
  const fraction = (bits % 1_000_000n).toString().padStart(6, '0').replace(/0+$/, '')
  return whole + (fraction ? '.' + fraction : '')
}

export function megabitsToBits(value: string): string | undefined {
  if (!value) return '0'
  const match = /^(0|[1-9][0-9]{0,9})(?:\.([0-9]{1,6}))?$/.exec(value)
  if (!match) return undefined
  const bits = BigInt(match[1]) * 1_000_000n + BigInt((match[2] ?? '').padEnd(6, '0'))
  return bits <= 18446744073709551615n ? bits.toString() : undefined
}
