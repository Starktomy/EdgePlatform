export type TrendSource = {
  now: number
  trend: { hour: number; kind: string; total: number }[]
}

// Use the server's hour, including hours without observations.
export function hourlyTrend(source?: TrendSource) {
  const now = Math.floor((source?.now ?? 0) / 3600)
  const hours = Array.from({ length: 24 }, (_, i) => ({
    h: now - 23 + i, waf: 0, ssh: 0, ports: 0, total: 0
  }))
  for (const row of source?.trend ?? []) {
    const item = hours[row.hour - now + 23]
    if (!item) continue
    const count = Number(row.total)
    if (row.kind === 'waf') item.waf += count
    else if (row.kind === 'ssh_failure') item.ssh += count
    else if (row.kind === 'port_probe') item.ports += count
    else continue
    item.total += count
  }
  return hours
}
