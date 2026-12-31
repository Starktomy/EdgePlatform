import { onScopeDispose, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'

export type Domain = { id: string; domain: string; verified: boolean; expires_at: string; verified_at?: string }
export type Origin = { scheme: 'http' | 'https' | 'h3'; host: string; port: number; weight: number; tls_name?: string; host_header?: string }
export type Site = {
  id: string; domain: string; label?: string; state: string; revision: string
  entitlement_id?: string; project_id?: string; enabled: boolean; domains?: Domain[]; origins?: Origin[]
}
export type Certificate = {
  id: string; sha256: string; label?: string; not_before: string; not_after: string
  expires_at: string; hosts: string[]; material_available?: boolean
}
export const cdnBase = '/api/v1/admin/cdn'
export const siteURL = (site: Site) => cdnBase + '/sites/' + encodeURIComponent(site.id)

export function siteActions(site: Site, csrf: string, expired: () => void) {
  const base = siteURL(site)
  const controller = new AbortController()
  const { signal } = controller
  const busy = ref(false)
  const error = ref('')
  const retries = new Map<string, string>()
  onScopeDispose(() => controller.abort())

  function failure(err: unknown) {
    if (signal.aborted) return
    if (err instanceof RequestError && err.status === 401) expired()
    else if (err instanceof RequestError && err.status === 412) error.value = '站点已被修改，请刷新站点并重新核对配置。'
    else error.value = message(err)
  }

  async function write<T>(path: string, method: 'PATCH' | 'PUT' | 'POST', body: object, ifMatch?: string) {
    if (busy.value) return
    busy.value = true
    error.value = ''
    const signature = JSON.stringify([path, method, body, ifMatch])
    const key = retries.get(signature) ?? crypto.randomUUID()
    retries.set(signature, key)
    try {
      const result = await request<T>(base + path, { method, csrf, key, signal, ifMatch, body })
      retries.delete(signature)
      if (!signal.aborted) return result
    } catch (err) {
      if (err instanceof RequestError && err.status < 500) retries.delete(signature)
      failure(err)
    } finally { busy.value = false }
  }
  return { base, busy, error, signal, failure, write }
}

export type Challenge = { claim_id: string; domain: string; record_name: string; value?: string; expires_at: string }

export type ClusterMember = {
  machine_id: string; listeners: string[]; weight: number; priority: number
  site_limit: number; enabled: boolean; drain: boolean
}
export type Cluster = {
  id: string; name: string; region: string; revision: string; site_count: number; members: ClusterMember[]
}
export type DistributionInput = {
  pools: string[]; certificate_sha256: string; public_cache_ttl_seconds: number; denied_paths: string[]
  min_ready: number; min_domains: number; auto_fill: boolean; adopt: string[]
}
export type DistributionTarget = {
  machine_id: string; name: string; fault_domain: string; action: string; detail?: string
  manual: boolean; sources: string[]; listeners: string[] | null; ready: boolean
}
export type Distribution = {
  revision: string; phase: string; detail: string; input: DistributionInput; targets: DistributionTarget[]
  await_machine?: string; await_revision?: number
}
export type DistributionPlan = {
  targets: DistributionTarget[]; digest: string; replicas: number; fault_domains: number
  blockers: string[]; site_revision: string; hosts: string[]
}
