<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef } from 'vue'
import Icon from '../../../packages/ui/Icon.vue'
import NetworkGlobe from '../../../packages/ui/NetworkGlobe.vue'
import { fetchPage, request, RequestError, type Page } from '../../../packages/ui/http'
import TrendChart from './TrendChart.vue'
import { hourlyTrend, type TrendSource } from './securityTrend'

type Node = { lifecycle: string; fault_domain: string }
type Site = { enabled: boolean }
type Service = { protocol: string }

defineProps<{ generated: boolean }>()
const emit = defineEmits<{ navigate: [key: string]; expired: [] }>()
const base = '/api/v1/admin/'
const nodes = shallowRef<Page<Node>>()
const sites = shallowRef<Page<Site>>()
const services = shallowRef<Page<Service>>()
const security = shallowRef<TrendSource>()
const loading = ref(false)
const updated = ref('')
const controller = new AbortController()
const { signal } = controller
onScopeDispose(() => controller.abort())

async function read<T>(promise: Promise<T>) {
  try { return await promise }
  catch (err) {
    if (!signal.aborted && err instanceof RequestError && err.status === 401) emit('expired')
  }
}

async function load() {
  if (loading.value) return
  loading.value = true
  // Bound the overview to one page per resource. A cursor means the count is a lower bound.
  const [machines, cdn, proxy, protection] = await Promise.all([
    read(fetchPage<Node>(base + 'machines', '', signal)),
    read(fetchPage<Site>(base + 'cdn/sites', '', signal)),
    read(fetchPage<Service>(base + 'proxy/services', '', signal)),
    read(request<TrendSource>(base + 'security', { signal }))
  ])
  if (signal.aborted) return
  nodes.value = machines
  sites.value = cdn
  services.value = proxy
  security.value = protection
  updated.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
  loading.value = false
}
void load()

function size(page?: Page<unknown>) {
  return page ? String(page.items?.length ?? 0) + (page.next_cursor ? '+' : '') : '—'
}
const machines = computed(() => nodes.value?.items ?? [])
const domains = computed(() => {
  const total = new Map<string, number>()
  for (const m of machines.value) total.set(m.fault_domain, (total.get(m.fault_domain) ?? 0) + 1)
  return [...total].sort((a, b) => b[1] - a[1])
})
const online = computed(() => machines.value.filter(m => m.lifecycle === 'online').length)
const hours = computed(() => hourlyTrend(security.value))
const total = computed(() => hours.value.reduce((sum, v) => sum + v.total, 0))
const metrics = computed(() => [
  { title: '边缘节点', key: 'machine', icon: 'server', value: size(nodes.value), note: nodes.value &&
    (nodes.value.next_cursor ? '前 100 个中' : '') + online.value + ' 个在线' },
  { title: 'CDN 站点', key: 'cdn', icon: 'globe', value: size(sites.value), note: sites.value &&
    (sites.value.next_cursor ? '前 100 个中' : '') + (sites.value.items ?? []).filter(s => s.enabled).length + ' 个已启用' },
  { title: '代理服务', key: 'proxyLines', icon: 'proxy', value: size(services.value), note: services.value &&
    (services.value.next_cursor ? '前 100 个中' : '') + new Set((services.value.items ?? []).map(s => s.protocol)).size + ' 种协议' },
  { title: '安全事件', key: 'security', icon: 'security', value: security.value ? total.value.toLocaleString() : '—', note: security.value && '过去 24 小时' }
] as const)
const shortcuts = [
  { key: 'machine', icon: 'server', label: '接入边缘节点' },
  { key: 'cdn', icon: 'globe', label: '管理 CDN 站点' },
  { key: 'proxyLines', icon: 'proxy', label: '配置订阅线路' },
  { key: 'catalog', icon: 'box', label: '管理商品与定价' },
  { key: 'settings', icon: 'settings', label: '配置节点控制域名' }
] as const
</script>

<template>
  <div class="overview" :aria-busy="loading">
    <header class="row between">
      <h1>平台概览</h1>
      <div class="row">
        <small v-if="updated" class="muted">更新于 {{ updated }}</small>
        <button class="quiet" :disabled="loading" @click="load"><Icon name="refresh" :size="15"/>{{ loading ? '读取中' : '刷新' }}</button>
      </div>
    </header>
    <div v-if="generated" class="initial row between">
      <span><Icon name="lock" :size="16"/>当前使用初始账号，请先修改登录密码。</span>
      <button class="link" @click="emit('navigate', 'account')">修改密码<Icon name="arrow" :size="15"/></button>
    </div>
    <div class="metrics">
      <button v-for="metric in metrics" :key="metric.key" class="panel" @click="emit('navigate', metric.key)">
        <span class="row between">{{ metric.title }}<Icon :name="metric.icon"/></span>
        <strong>{{ metric.value }}</strong>
        <small>{{ metric.note || (loading ? '正在读取…' : '读取失败，点击查看') }}</small>
      </button>
    </div>
    <div class="middle">
      <section class="panel network">
        <NetworkGlobe/>
        <div class="regions">
          <h2>节点分布</h2>
          <p v-if="!nodes" class="muted">{{ loading ? '正在读取节点…' : '无法读取节点，请刷新。' }}</p>
          <template v-else-if="domains.length">
            <p class="muted">{{ nodes.next_cursor ? '前 100 个节点' : '全部节点' }}覆盖 {{ domains.length }} 个故障域</p>
            <div v-for="[name, count] in domains.slice(0, 4)" :key="name" class="region">
              <div class="row between"><span :title="name">{{ name }}</span><b>{{ count }}</b></div>
              <progress :value="count" :max="machines.length" :aria-label="name + ' 节点占比'"/>
            </div>
          </template>
          <div v-else class="onboard">
            <strong>尚未接入边缘节点</strong>
            <p class="muted">添加节点后，可按故障域查看节点数量和分布。</p>
          </div>
          <button class="link" @click="emit('navigate', 'machine')">{{ domains.length ? '查看全部节点' : '添加首个节点' }}<Icon name="arrow" :size="15"/></button>
        </div>
      </section>
      <section class="panel quick">
        <h2>快捷操作</h2>
        <button v-for="item in shortcuts" :key="item.key" @click="emit('navigate', item.key)">
          <Icon :name="item.icon" :size="17"/>{{ item.label }}<Icon name="right" :size="15"/>
        </button>
      </section>
    </div>
    <section class="panel trend">
      <div class="row between">
        <h2>安全事件趋势</h2>
        <button class="link" @click="emit('navigate', 'security')">查看安全中心<Icon name="right" :size="14"/></button>
      </div>
      <TrendChart v-if="security" :hours/>
      <div v-else class="empty">{{ loading ? '正在读取安全事件…' : '无法读取安全事件，请刷新。' }}</div>
    </section>
  </div>
</template>

<style scoped>
.overview { display: grid; gap: 18px; grid-template-columns: minmax(0, 1fr); }
.initial { border: 1px solid color-mix(in srgb, var(--route) 32%, transparent); background: var(--warm); color: var(--orange); padding: 8px 15px; border-radius: var(--radius); font-size: 13px; }
.initial span { display: flex; align-items: center; gap: 9px; }
.initial .link { color: var(--orange); }
.metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; }
.metrics button { display: grid; align-content: start; gap: 7px; padding: 16px 18px; font-weight: 500; text-align: left; color: var(--ink); justify-content: stretch; }
.metrics button:hover { background: var(--sidebar); border-color: var(--input); }
.metrics .icon, .metrics small, .onboard p { color: var(--muted); }
.metrics strong { font: 620 28px/1.15 system-ui, sans-serif; letter-spacing: -.03em; }
.metrics small { font-weight: 400; }
.middle { display: grid; grid-template-columns: minmax(0, 1.9fr) minmax(264px, 1fr); gap: 18px; }
.network { overflow: hidden; position: relative; }
.globe { position: absolute; width: min(45%, 247px); right: 8%; top: 50%; transform: translateY(-50%); }
.regions { width: 41%; position: relative; height: 100%; display: flex; flex-direction: column; align-items: start; }
.regions .link { margin-top: auto; }
.onboard { margin-block: auto; }
.region { width: 100%; margin-block: 8px; font-size: 13px; }
.region span { white-space: nowrap; text-overflow: ellipsis; overflow: hidden; flex: 1; }
progress { display: block; width: 100%; height: 5px; margin-top: 5px; border: 0; border-radius: 5px; overflow: hidden; background: var(--surface-2); accent-color: var(--action); }
progress::-webkit-progress-bar { background: var(--surface-2); }
progress::-webkit-progress-value { background: var(--action); border-radius: 5px; }
.quick h2 { margin-bottom: 12px; }
.quick button { background: transparent; border: none; border-radius: 0; color: var(--ink); font-weight: 450; justify-content: start; gap: 11px; width: 100%; padding: 12px 0; }
.quick button + button { border-top: 1px solid var(--rule); }
.quick button .icon { color: var(--muted); }
.quick button .icon:last-child { margin-left: auto; }
.quick button:hover, .quick button:hover .icon { color: var(--accent); }
.link { min-height: 26px; padding: 0; font-size: 13px; }
@media (max-width: 1060px) {
  .metrics { gap: 10px; }
  .metrics button { padding: 14px; }
}
@media (max-width: 740px) {
  .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .metrics strong { font-size: 23px; }
  .middle { grid-template-columns: minmax(0, 1fr); gap: 14px; }
  .overview { gap: 14px; }
  .regions { min-height: 235px; width: 54%; }
  .globe { right: -16%; width: 58%; }
  .initial { gap: 3px; }
}
</style>
