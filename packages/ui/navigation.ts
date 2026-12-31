import { computed, onScopeDispose, ref, watch } from 'vue'
import type { IconName } from './icons'

export type Section = {
  label: string
  icon: IconName
  group: string
  pages: readonly { key: string; label: string; keywords?: string }[]
}

// Only static, permitted page names enter history. Never put a tenant or resource ID in the URL.
export function useNavigation(available: () => Section[], ready: () => boolean) {
  const fragment = ref(location.hash.slice(1))
  const keys = computed(() => available().flatMap(section => section.pages.map(p => p.key)))
  const current = computed(() => {
    if (!ready()) return ''
    if (fragment.value === 'account' || keys.value.includes(fragment.value)) return fragment.value
    return keys.value[0] ?? 'account'
  })
  function navigate(key: string) {
    if (!ready() || (key !== 'account' && !keys.value.includes(key))) return
    if (location.hash !== '#' + key) history.pushState(null, '', '#' + key)
    fragment.value = key
  }
  function restore() { fragment.value = location.hash.slice(1) }
  function clear() {
    fragment.value = ''
    history.replaceState(null, '', location.pathname + location.search)
  }
  window.addEventListener('hashchange', restore)
  onScopeDispose(() => window.removeEventListener('hashchange', restore))
  watch([current, fragment], ([key]) => {
    if (key && fragment.value && key !== fragment.value) {
      history.replaceState(null, '', '#' + key)
      fragment.value = key
    }
  }, { immediate: true })
  return { current, navigate, clear }
}
