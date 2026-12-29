import { computed, onScopeDispose, ref, shallowRef, watch } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'

export type Machine = { id: string; name: string; routing_enabled: boolean; lifecycle: string; fault_domain: string }
export type PreviewProps = { machines: Machine[]; csrf: string }

// Inventory changes and edits both invalidate the current simulation, even if
// its response arrives after a new request has started.
export function useNetworkPreview<T>(kind: 'topology' | 'anycast', props: PreviewProps, expired: () => void) {
  const candidates = computed(() => props.machines.filter(m => !['revoked', 'retired', 'draining'].includes(m.lifecycle)))
  const pending = ref(false)
  const failure = ref('')
  const result = shallowRef<T>()
  let active: AbortController | undefined
  function clearPreview() {
    active?.abort()
    active = undefined
    pending.value = false
    result.value = undefined
    failure.value = ''
  }
  watch(candidates, clearPreview, { deep: true })
  onScopeDispose(clearPreview)

  async function simulate(body: unknown) {
    clearPreview()
    const controller = active = new AbortController()
    pending.value = true
    try {
      const value = await request<T>('/api/v1/admin/bgp/' + kind + '/preview', {
        method: 'POST', csrf: props.csrf, body, signal: controller.signal
      })
      if (!controller.signal.aborted) result.value = value
    } catch (err) {
      if (controller.signal.aborted) return
      if (err instanceof RequestError && err.status === 401) expired()
      else failure.value = message(err)
    } finally {
      if (active === controller) {
        active = undefined
        pending.value = false
      }
    }
  }
  return { candidates, pending, failure, result, clearPreview, simulate }
}
