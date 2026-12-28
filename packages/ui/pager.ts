import { computed, onScopeDispose, ref, shallowRef } from 'vue'
import { message, RequestError, type Page } from './http'

// Only committed pages advance the cursor. A stale response never replaces a new scope.
export function pager<T>(fetchPage: (cursor: string, signal: AbortSignal) => Promise<Page<T>>, expired: () => void) {
  const items = shallowRef<T[]>([])
  const loading = ref(false)
  const error = ref('')
  const stack = ref([''])
  const cursor = ref('')
  const hasNext = computed(() => !!cursor.value && !stack.value.includes(cursor.value))
  const hasPrevious = computed(() => stack.value.length > 1)
  const page = computed(() => stack.value.length)
  let pending: AbortController | undefined
  onScopeDispose(() => pending?.abort())

  async function load(target: string[]) {
    pending?.abort()
    const controller = new AbortController()
    pending = controller
    loading.value = true
    error.value = ''
    try {
      const result = await fetchPage(target[target.length - 1], controller.signal)
      if (!controller.signal.aborted) {
        items.value = result.items ?? []
        stack.value = target
        cursor.value = result.next_cursor ?? ''
      }
    } catch (err) {
      if (controller.signal.aborted) return
      if (err instanceof RequestError && err.status === 401) expired()
      else error.value = message(err)
    } finally {
      if (!controller.signal.aborted) loading.value = false
    }
  }

  function resetPage() {
    pending?.abort()
    items.value = []
    loading.value = false
    error.value = cursor.value = ''
    stack.value = ['']
  }

  return {
    resetPage, items, loading, error, hasNext, hasPrevious, page,
    refresh: () => load(['']),
    next: () => hasNext.value && load([...stack.value, cursor.value]),
    previous: () => hasPrevious.value && load(stack.value.slice(0, -1))
  }
}
