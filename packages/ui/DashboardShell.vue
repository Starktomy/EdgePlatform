<script setup lang="ts">
import { computed, nextTick, onMounted, onScopeDispose, ref, watch } from 'vue'
import Brand from './Brand.vue'
import Icon from './Icon.vue'
import ThemeSwitch from './ThemeSwitch.vue'
import type { Section } from './navigation'

const props = defineProps<{
  sections: Section[]
  active: string
  workspace: string
  email: string
  role: string
  busy?: boolean
}>()
const emit = defineEmits<{ navigate: [key: string]; logout: [] }>()
const selected = computed(() => props.sections.find(s => s.pages.some(page => page.key === props.active)))
const label = computed(() => props.active === 'account' ? '账户安全' : selected.value?.label)
const viewport = window.matchMedia('(max-width: 920px)')
const mobile = ref(viewport.matches)
const compact = ref(false)
const drawer = ref<HTMLDialogElement>()
const search = ref<HTMLDialogElement>()
const content = ref<HTMLElement>()
const query = ref('')
const index = ref(0)
const shortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ K' : 'Ctrl K'
const results = computed(() => {
  const pages = props.sections.flatMap(s => s.pages.map(p => ({ ...p, icon: s.icon, parent: s.label })))
  pages.push({ key: 'account', label: '账户安全', parent: '个人设置', icon: 'account' })
  const words = query.value.trim().toLowerCase().split(/\s+/)
  return pages.filter(p => words.every(w => [p.parent, p.label, p.key, p.keywords].join(' ').toLowerCase().includes(w)))
})

function closeDrawer() {
  if (drawer.value instanceof HTMLDialogElement) drawer.value.close()
}
function navigate(key: string) {
  if (props.busy) return
  closeDrawer()
  search.value?.close()
  emit('navigate', key)
}

function updateViewport() {
  mobile.value = viewport.matches
  closeDrawer()
}
function showSearch() {
  if (props.busy) return
  closeDrawer()
  index.value = 0
  query.value = ''
  search.value?.showModal()
  search.value?.querySelector('input')?.focus()
}
function closeSearch(e: KeyboardEvent) {
  if (e.isComposing) return
  // Escape on a nonempty search input would otherwise only clear its value.
  e.preventDefault()
  search.value?.close()
}
function shortcutKey(e: KeyboardEvent) {
  if (e.isComposing || e.altKey || e.defaultPrevented || document.querySelector('dialog[open]')) return
  const editing = e.target instanceof HTMLElement && (e.target.isContentEditable || e.target.matches('input, select, textarea'))
  if (((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') || (!editing && e.key === '/')) {
    e.preventDefault()
    showSearch()
  }
}
function move(delta: number) {
  const length = results.value.length
  if (!length) return
  index.value = (index.value + length + delta) % length
  document.getElementById('match-' + index.value)?.scrollIntoView({ block: 'nearest' })
}
watch(results, () => {
  index.value = 0
  search.value?.querySelector('#matches')?.scrollTo(0, 0)
})
watch(() => props.active, async () => {
  closeDrawer()
  search.value?.close()
  await nextTick()
  window.scrollTo(0, 0)
  content.value?.focus({ preventScroll: true })
})
const initialTitle = document.title
watch(label, current => { document.title = current ? current + ' · ' + initialTitle : initialTitle }, { immediate: true })
onMounted(() => {
  viewport.addEventListener('change', updateViewport)
  window.addEventListener('keydown', shortcutKey)
})
onScopeDispose(() => {
  document.title = initialTitle
  viewport.removeEventListener('change', updateViewport)
  window.removeEventListener('keydown', shortcutKey)
})
</script>

<template>
  <div class="shell" :class="{ compact: compact && !mobile }">
    <a class="skip" href="#page-body" @click.prevent="content?.focus()">跳到主要内容</a>
    <component :is="mobile ? 'dialog' : 'div'" ref="drawer" id="nav-drawer"
      :aria-label="mobile ? '功能导航' : undefined" @click.self="closeDrawer">
      <aside class="sidebar">
        <div class="logo-row">
          <Brand/>
          <button v-if="mobile" type="button" class="icon-button" aria-label="关闭导航" @click="drawer?.close()"><Icon name="close"/></button>
        </div>
        <nav :aria-label="workspace === '运营控制台' ? '运营功能' : '工作台功能'">
          <template v-for="(section, pos) in sections" :key="section.label">
            <div v-if="section.group && section.group !== sections[pos - 1]?.group" class="group">{{ section.group }}</div>
            <button type="button" :title="section.label" :aria-label="section.label" :disabled="busy"
              :aria-current="section === selected ? (section.pages.length > 1 ? 'true' : 'page') : undefined"
              @click="navigate(section === selected ? active : section.pages[0].key)">
              <Icon :name="section.icon"/>
              <span>{{ section.label }}</span>
              <Icon v-if="section.pages.length > 1" name="right" :size="14"/>
            </button>
          </template>
        </nav>
        <div class="user">
          <span class="avatar">{{ email[0]?.toUpperCase() }}</span>
          <div :title="email"><strong>{{ email }}</strong><small>{{ role }}</small></div>
        </div>
      </aside>
    </component>
    <div class="page">
      <header class="toolbar">
        <button v-if="mobile" type="button" class="icon-button" aria-label="打开导航" aria-controls="nav-drawer"
          @click="drawer?.showModal()"><Icon name="menu" :size="21"/></button>
        <button v-else type="button" class="icon-button" :aria-label="compact ? '展开侧栏' : '折叠侧栏'"
          :title="compact ? '展开侧栏' : '折叠侧栏'" @click="compact = !compact"><Icon name="panel"/></button>
        <div class="crumbs"><span>{{ workspace }}</span><Icon name="right" :size="13"/><b>{{ label }}</b></div>
        <button type="button" class="find" aria-label="搜索功能" :disabled="busy" @click="showSearch">
          <Icon name="search" :size="17"/><span>搜索功能</span><kbd>{{ shortcut }}</kbd>
        </button>
        <ThemeSwitch/>
        <span class="divider"></span>
        <button type="button" class="icon-button" title="账户安全" aria-label="账户安全" :disabled="busy"
          :aria-current="active === 'account' ? 'page' : undefined" @click="navigate('account')">
          <Icon name="account"/><span>账户安全</span>
        </button>
        <button type="button" class="icon-button" aria-label="退出登录" title="退出登录" :disabled="busy" @click="emit('logout')">
          <Icon name="logout"/>
        </button>
      </header>
      <main ref="content" class="dashboard" id="page-body" tabindex="-1">
        <slot name="context"/>
        <nav v-if="selected && selected.pages.length > 1" class="tabs" :aria-label="selected.label">
          <button v-for="page in selected.pages" :key="page.key" type="button" :disabled="busy"
            :aria-current="page.key === active ? 'page' : undefined" @click="navigate(page.key)">{{ page.label }}</button>
        </nav>
        <slot/>
      </main>
    </div>
    <dialog ref="search" class="palette" aria-label="搜索功能" @click.self="search?.close()" @keydown.esc="closeSearch">
      <form @submit.prevent="results[index] && navigate(results[index].key)">
        <div class="row">
          <Icon name="search" :size="20"/>
          <input v-model="query" type="search" placeholder="搜索功能或页面" aria-label="搜索功能或页面" maxlength="80"
            role="combobox" aria-autocomplete="list" aria-controls="matches" aria-expanded="true" autocomplete="off"
            :aria-activedescendant="results.length ? 'match-' + index : undefined"
            @keydown.down.prevent="move(1)" @keydown.up.prevent="move(-1)"/>
          <button type="button" class="icon-button" aria-label="关闭搜索" @click="search?.close()"><Icon name="close"/></button>
        </div>
        <div id="matches" role="listbox" aria-label="搜索结果">
          <button v-for="(item, i) in results" :key="item.key" :id="'match-' + i" type="button" role="option" tabindex="-1"
            :aria-selected="index === i" @mousemove="index = i" @click="navigate(item.key)">
            <Icon :name="item.icon"/>{{ item.label }}<small v-if="item.parent !== item.label">{{ item.parent }}</small>
          </button>
        </div>
        <p v-if="!results.length" class="empty" role="status">没有找到匹配的功能</p>
        <footer>↑ ↓ 选择　 Enter 打开　 Esc 关闭</footer>
      </form>
    </dialog>
  </div>
</template>

<style scoped>
.shell { --rail: 228px; display: grid; grid-template-columns: var(--rail) minmax(0, 1fr); min-height: 100dvh; }
.compact { --rail: 68px; }
.skip { position: fixed; left: 12px; top: -5rem; padding: 8px; z-index: 15; background: var(--surface); }
.skip:focus { top: 10px; }
.sidebar { height: 100dvh; position: sticky; top: 0; display: flex; flex-direction: column; background: var(--sidebar); border-right: 1px solid var(--rule); }
.logo-row, .toolbar { display: flex; align-items: center; min-height: 60px; border-bottom: 1px solid var(--rule); }
.logo-row { justify-content: space-between; padding-inline: 21px; }
.sidebar nav { overflow-y: auto; padding: 16px 12px; flex: 1; }
.group { padding: 20px 12px 7px; font-size: 12px; font-weight: 500; color: var(--muted); }
.group:first-child { padding-top: 2px; }
.sidebar nav button, .palette [role=option] { display: flex; justify-content: flex-start; width: 100%; gap: 12px; min-height: 38px; margin-block: 2px; padding-inline: 12px; background: transparent; color: var(--ink); font-weight: 450; }
.sidebar nav button .icon { color: var(--muted); }
.sidebar button .icon:last-child, .palette small { margin-left: auto; }
.sidebar nav button:hover, .find:hover { background: var(--surface-2); }
.sidebar nav [aria-current], .sidebar nav [aria-current]:hover, .palette [aria-selected=true] { background: var(--wash); color: var(--accent); font-weight: 600; }
.sidebar nav [aria-current] .icon { color: currentColor; }
.user { display: flex; align-items: center; gap: 10px; border-top: 1px solid var(--rule); padding: 17px 18px; }
.avatar { display: grid; place-items: center; flex-shrink: 0; border-radius: 50%; width: 32px; height: 32px; background: var(--warm); color: var(--orange); font-weight: 650; }
.user div, .page { min-width: 0; }
.user strong, .user small { display: block; font-size: 13px; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.user small, .palette small { font-size: 12px; font-weight: 400; color: var(--muted); }
.compact .logo-row { padding: 0; justify-content: center; }
.compact :deep(.brand strong), .compact .sidebar nav span, .compact .sidebar nav .icon:last-child, .compact .user div { display: none; }
.compact .group { font-size: 0; border-top: 1px solid var(--rule); margin: 10px 6px; padding: 0; }
.compact .group:first-child { display: none; }
.toolbar { position: sticky; top: 0; z-index: 8; background: var(--surface); gap: 6px; padding-inline: clamp(16px, 2.35vw, 40px); }
.crumbs { display: flex; align-items: center; gap: 9px; margin-left: 6px; color: var(--muted); font-size: 13px; }
.crumbs b { font-weight: 500; color: var(--ink); }
.find { border: 1px solid var(--rule); background: var(--sidebar); color: var(--muted); min-height: 33px; padding: 4px 8px; width: clamp(170px, 18vw, 260px); margin: 0 10px 0 auto; font-size: 13px; font-weight: 400; }
kbd { margin-left: auto; font: 11px/1.5 system-ui; padding: 1px 5px; border-radius: 4px; border: 1px solid var(--rule); background: var(--surface); }
.divider { height: 18px; border-right: 1px solid var(--rule); margin-inline: 5px; }
.dashboard { width: 100%; margin-inline: auto; padding: 28px clamp(24px, 3vw, 52px) 60px; max-width: 1536px; min-width: 0; }
.dashboard:focus { outline: none; }
.tabs { display: flex; flex-wrap: wrap; gap: 0 24px; margin: -6px 0 22px; border-bottom: 1px solid var(--rule); }
.tabs button { color: var(--muted); background: transparent; border: 0; border-radius: 0; padding: 8px 2px 11px; margin-bottom: -1px; border-bottom: 2px solid transparent; }
.tabs button:hover, .tabs [aria-current] { color: var(--accent); border-color: currentColor; }
div#nav-drawer { display: contents; }
dialog#nav-drawer { margin: 0; padding: 0; inset: 0 auto 0 0; max-height: none; height: 100dvh; width: min(286px, 87vw); border: 0; border-radius: 0; }
.palette { padding: 0; width: min(500px, 92vw); margin-top: min(14dvh, 130px); }
.palette form > .row { padding: 9px 12px 9px 18px; color: var(--muted); border-bottom: 1px solid var(--rule); }
.palette input { box-shadow: none; outline: none; border: 0; padding-inline: 0; font-size: 16px; }
.palette [role=listbox] { max-height: 50dvh; overflow-y: auto; padding: 8px; }
.palette footer { border-top: 1px solid var(--rule); color: var(--muted); font-size: 12px; padding: 12px 20px; }
@media (max-width: 920px) {
  .shell { display: block; }
  .toolbar { padding-inline: 14px; min-height: 54px; gap: 3px; }
  .sidebar { border: 0; }
  .dashboard { padding: 22px 18px 40px; }
}
@media (max-width: 700px) {
  .crumbs span, .crumbs .icon, .toolbar button span, kbd, .divider { display: none; }
  .crumbs b { font-size: 15px; font-weight: 600; }
  .find { width: 36px; background: none; border: none; margin-right: 0; }
  .tabs { gap: 0 12px; }
  .tabs button { font-size: 13px; }
}
</style>
