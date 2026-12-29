import { computed, onScopeDispose, ref, shallowRef, proxyRefs, watch } from 'vue'
import { request, message, RequestError, type Page } from './http'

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

  async function load(target: string[], background = false) {
    if (background && pending) return
    pending?.abort()
    const controller = new AbortController()
    pending = controller
    loading.value = !background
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
      if (pending === controller) {
        pending = undefined
        loading.value = false
      }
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
    reload: () => load(stack.value),
    poll: () => load(stack.value, true),
    next: () => hasNext.value && load([...stack.value, cursor.value]),
    previous: () => hasPrevious.value && load(stack.value.slice(0, -1))
  }
}

// The app supplies a complete, same-origin collection path. An empty path
// disables reads when there is no selection or the user has no permission.
export function collection<T>(path: () => string, expired: () => void) {
  const list = pager<T>((cursor, signal) => {
    const url = path()
    const separator = url.includes('?') ? '&' : '?'
    return request<Page<T>>(url + (cursor ? separator + 'cursor=' + encodeURIComponent(cursor) : ''), { signal })
  }, expired)
  watch(path, url => {
    list.resetPage()
    if (url) void list.refresh()
  }, { immediate: true })
  return proxyRefs(list)
}

export type Collection<T> = ReturnType<typeof collection<T>>
