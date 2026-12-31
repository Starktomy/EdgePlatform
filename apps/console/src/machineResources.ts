export type Impact = {
  sites: number
  at_risk_sites: number
  proxy_nodes: number
  proxy_entries: number
  at_risk_nodes: number
  forward_active: boolean
  leased_slots: number
  peers: number
  addresses: number
  tunnels: number
  prefixes: number
  pending: number
  confirmation?: string
}

type Socket = { address: string; transport: string; port: number }
type Link = { name: string; up?: boolean; mtu?: number; addresses?: string[]; rx_bytes?: number; tx_bytes?: number }
type Network = { incomplete?: boolean; interfaces?: Link[]; sockets?: Socket[] }
export type Resources = {
  revision: string
  configured: boolean
  policy: { routing: boolean; cdn: boolean; proxy: boolean; region: string; facility: string; capacity_mbps: number; cdn_mbps: number; proxy_mbps: number }
  addresses: { address: string; mode: string; device?: string; mask_bits?: number }[]
  network_revision?: string
  network?: Network
  fresh: boolean
  observed_at?: string
  listeners: { ip: string; transport: string; port: number; v6_only: boolean; module: string; status: string; revision: string }[]
  clusters: { name: string; region: string; enabled: boolean; draining: boolean; sites: number; weight: number }[]
  impact: Impact
}

export function maintenanceSummary(v: Impact) {
  return [
    v.sites + ' 个 CDN 站点' + (v.at_risk_sites ? '，其中 ' + v.at_risk_sites + ' 个低于最低副本或故障域要求' : ''),
    v.proxy_nodes + ' 个代理部署，' + v.proxy_entries + ' 个入口' + (v.at_risk_nodes ? '，其中 ' + v.at_risk_nodes + ' 个部署缺少备机' : ''),
    ...(v.forward_active ? ['正向代理已启用'] : []),
    v.leased_slots + ' 个连接租约槽位',
    v.peers + ' 个 BGP 邻居，' + v.prefixes + ' 个起源前缀，' + v.tunnels + ' 条隧道，' + v.addresses + ' 个业务地址',
    ...(v.pending ? [v.pending + ' 项部署未同步'] : [])
  ]
}
