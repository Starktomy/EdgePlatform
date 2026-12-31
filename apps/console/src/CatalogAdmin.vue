<script setup lang="ts">
import { ref } from 'vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { collection } from '../../../packages/ui/pager'
import { request, message, RequestError } from '../../../packages/ui/http'
import { money } from '../../../packages/ui/format'

type Product = {
  id: string; name: string; state: string; revision: string; sort_order: number
}
type Version = {
  id: string; revision: string; summary?: string; published: boolean
  products: string[]; prices: { amount_minor: string; currency: string }[]
}
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const base = '/api/v1/admin/products'
const states: Record<string, string> = { draft: '草稿', published: '已上架', hidden: '已下架', retired: '已停用' }
const kinds: Record<string, string> = { subscription: '订阅代理', forward: 'HTTP / SOCKS5', cdn: 'CDN' }
const selected = ref<Product>()
const products = collection<Product>(() => base, expired)
const versions = collection<Version>(() => selected.value ? base + '/' + selected.value.id + '/versions' : '', expired)
const name = ref('')
const sortOrder = ref(0)
const amount = ref('')
const summary = ref('')
const items = ref<string[]>([])
const confirming = ref<Version>()
const notice = ref('')
const error = ref('')
const busy = ref(false)
const stale = ref(false)
let retry: { signature: string; key: string } | undefined

function resetPlan() {
  summary.value = amount.value = ''
  items.value = []
  confirming.value = undefined
}

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) { expired(); return }
  if (err instanceof RequestError && err.status < 500) retry = undefined
  if (err instanceof RequestError && err.status === 412) stale.value = true
  error.value = message(err)
}

async function load(id: string) {
  const prior = selected.value
  selected.value = await request<Product>(base + '/' + encodeURIComponent(id))
  stale.value = false
  if (prior?.id === id) await versions.refresh()
  else resetPlan()
}

async function open(id: string) {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  confirming.value = undefined
  try { await load(id) }
  catch (err) { handle(err) }
  finally { busy.value = false }
}

async function mutate(suffix: string, body: object, result: string) {
  if (busy.value) return
  const current = suffix ? selected.value : undefined
  if (suffix && (!current || stale.value)) return
  const url = current ? base + '/' + encodeURIComponent(current.id) + suffix : base
  const signature = JSON.stringify([url, current?.revision, body])
  if (retry?.signature !== signature) retry = { signature, key: crypto.randomUUID() }
  busy.value = true
  error.value = notice.value = ''
  try {
    const response = await request<{ resource_id: string }>(url, {
      method: 'POST', csrf: props.csrf, key: retry.key, body,
      ifMatch: current ? '"' + current.revision + '"' : undefined
    })
    retry = undefined
    if (!suffix) { name.value = ''; sortOrder.value = 0 }
    if (suffix === '/versions') resetPlan()
    confirming.value = undefined
    notice.value = result
    if (current) stale.value = true
    await Promise.all([load(current?.id ?? response.resource_id), products.reload()])
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

function createVersion() {
  const value = /^(0|[1-9]\d{0,16})(?:\.(\d{1,2}))?$/.exec(amount.value)
  const minor = value ? BigInt(value[1]) * 100n + BigInt((value[2] ?? '').padEnd(2, '0')) : 0n
  if (minor <= 0n || minor > 9223372036854775807n || !items.value.length) {
    notice.value = ''
    error.value = '至少选择一项权益，月价应为正数并最多保留两位小数。'
    return
  }
  void mutate('/versions', { products: items.value, summary: summary.value, amount_minor: minor.toString() }, '已保存新版本，上架后客户即可购买。')
}

function copyVersion(version: Version) {
  const minor = version.prices[0].amount_minor.padStart(3, '0')
  amount.value = minor.slice(0, -2) + '.' + minor.slice(-2)
  items.value = [...version.products]
  summary.value = version.summary ?? ''
  error.value = ''
  notice.value = '已填入第 ' + version.revision + ' 版的价格和权益，可以编辑后保存为新版本。'
}

function publish() {
  const version = confirming.value
  if (!version) return
  const action = version.published ? 'hide' : 'publish'
  void mutate('/publications', { version_id: version.id, action }, version.published ? '商品已下架。' : '商品已上架。')
}
</script>

<template>
  <div class="eyebrow">服务目录</div>
  <h1>商品与定价</h1>
  <p class="muted">先创建商品，再设置套餐权益与月价，确认后上架。每次调整都保留历史版本。</p>
  <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
  <form class="panel create" @submit.prevent="mutate('', { name, sort_order: sortOrder }, '商品已创建，请添加套餐版本。')">
    <label>商品名称<input v-model.trim="name" maxlength="96" required placeholder="如 个人加速套餐" :disabled="busy"/></label>
    <label>展示顺序<input type="number" v-model.number="sortOrder" min="0" max="4294967295" step="1" :disabled="busy" required/></label>
    <button :disabled="busy || !name">创建商品</button>
  </form>
  <div v-if="selected" class="edition">
    <section class="panel records" aria-label="版本编辑">
      <div class="row between">
        <h2>{{ selected.name }}</h2>
        <button type="button" class="quiet" :disabled="busy" @click="open(selected.id)">刷新商品</button>
      </div>
      <p class="muted">{{ states[selected.state] }} · <code>{{ selected.id }}</code></p>
      <form @submit.prevent="createVersion">
        <fieldset :disabled="busy || stale">
          <legend>包含权益</legend>
          <div class="row">
            <label class="row" v-for="(label, key) in kinds" :key="key">
              <input type="checkbox" :value="key" v-model="items"/>{{ label }}
            </label>
          </div>
          <label>月价（元）<input type="text" inputmode="decimal" maxlength="20" required placeholder="如 29.90" v-model.trim="amount"/></label>
          <label>套餐说明<input maxlength="512" v-model.trim="summary" placeholder="展示在客户选购页"/></label>
          <button :disabled="!items.length || !amount">保存新版本</button>
        </fieldset>
      </form>
    </section>
    <RecordsPanel title="套餐版本" name="版本" :list="versions">
      <article v-for="v in versions.items" :key="v.id">
        <div class="row between">
          <strong>第 {{ v.revision }} 版 · {{ money(v.prices[0].amount_minor, v.prices[0].currency) }} / 月</strong>
          <span v-if="v.published" class="category">在售</span>
        </div>
        <p>{{ v.products.map(k => kinds[k]).join(' · ') }}</p>
        <p v-if="v.summary" class="muted">{{ v.summary }}</p>
        <div class="row actions">
          <button type="button" class="quiet" :disabled="busy || stale" @click="copyVersion(v)">复制为新版</button>
          <button type="button" :disabled="busy || stale" :class="{ quiet: v.published }" @click="confirming = v">{{ v.published ? '下架' : '上架' }}</button>
        </div>
      </article>
      <template #notice>
        <section v-if="confirming" class="review" aria-label="确认上下架">
          <strong>{{ confirming.published ? '下架' : '上架' }} {{ selected.name }} · 第 {{ confirming.revision }} 版</strong>
          <p>{{ money(confirming.prices[0].amount_minor, 'CNY') }} / 月 · {{ confirming.products.map(k => kinds[k]).join(' · ') }}</p>
          <p v-if="confirming.summary">{{ confirming.summary }}</p>
          <p class="muted">{{ confirming.published ? '停止新购。' : '立即替换当前在售版本。' }} 已有合同仍按原版本续费。</p>
          <div class="row between actions">
            <button type="button" class="quiet" :disabled="busy" @click="confirming = undefined">取消</button>
            <button type="button" :disabled="busy || stale" @click="publish">确认{{ confirming.published ? '下架' : '上架' }}</button>
          </div>
        </section>
      </template>
    </RecordsPanel>
  </div>
  <RecordsPanel title="商品目录" name="目录" :list="products">
    <table>
      <thead><tr><th>商品名称</th><th>展示顺序</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>
        <tr v-for="p in products.items" :key="p.id">
          <td data-label="商品名称">{{ p.name }}</td><td data-label="展示顺序">{{ p.sort_order }}</td>
          <td data-label="状态">{{ states[p.state] }}</td>
          <td data-label="操作"><button type="button" class="quiet" :disabled="busy" @click="open(p.id)">管理版本</button></td>
        </tr>
      </tbody>
    </table>
  </RecordsPanel>
</template>

<style scoped>
.create, .edition { display: grid; gap: 16px; align-items: start; grid-template-columns: repeat(2, minmax(0, 1fr)); }
.create { margin-top: 24px; align-items: end; grid-template-columns: 1fr 8rem auto; }
.create input { width: 100%; }
fieldset { border: none; padding: 0; margin: 18px 0 0; min-width: 0; display: grid; gap: 16px; }
legend { padding: 0 0 4px; font-weight: 600; font-size: 14px; }
.row { flex-wrap: wrap; }
label.row { gap: 5px; }
input[type=checkbox] { width: 17px; min-height: 17px; height: 17px; margin: 0; accent-color: var(--accent); }
article { padding-top: 16px; margin-top: 16px; border-top: 1px solid var(--rule); }
.actions { margin-top: 14px; }
.review { margin-top: 16px; background: var(--wash); padding: 14px; border-radius: var(--radius); }
h2, strong, td { overflow-wrap: anywhere; }
@media (max-width: 780px) { .create, .edition { grid-template-columns: minmax(0, 1fr); gap: 12px; } }
</style>
