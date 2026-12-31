<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef } from 'vue'
import { pages, message, RequestError } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import CDNCertificateForm from './CDNCertificateForm.vue'
import DirectoryPage from './DirectoryPage.vue'
import { cdnBase, type Certificate } from './cdn'

defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const states = { valid: '有效', soon: '30 天内到期', expired: '已过期', future: '待生效' }
const certs = shallowRef<Certificate[]>([])
const controller = new AbortController()
const error = ref('')
const notice = ref('')
const loading = ref(false)
const search = ref('')
const status = ref('')
const now = ref(Date.now())
const timer = setInterval(() => { now.value = Date.now() }, 60000)
onScopeDispose(() => { controller.abort(); clearInterval(timer) })
async function load() {
  if (loading.value) return
  error.value = ''
  loading.value = true
  try {
    certs.value = await pages<Certificate>(cdnBase + '/certificates', controller.signal)
    now.value = Date.now()
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = message(err)
  } finally { loading.value = false }
}
void load()
const rows = computed(() => certs.value.map(cert => {
  const end = Date.parse(cert.not_after)
  const state: keyof typeof states = end <= now.value ? 'expired' : Date.parse(cert.not_before) > now.value
    ? 'future' : end - now.value <= 30 * 86400000 ? 'soon' : 'valid'
  return { cert, end, state }
}).sort((a, b) => a.end - b.end))
const matches = computed(() => rows.value.filter(({ cert, state }) => (!status.value || status.value === state)
  && [cert.label, cert.sha256, ...cert.hosts].join(' ').toLowerCase().includes(search.value.toLowerCase())))
function created(cert: Certificate) {
  notice.value = '已登记证书 ' + (cert.label || cert.sha256) + '。'
  status.value = ''
  search.value = cert.sha256
  void load()
}
</script>

<template>
  <div class="row between"><h1>证书管理</h1><button class="quiet" :disabled="loading" @click="load">刷新证书</button></div>
  <p class="muted">平台预置证书按到期时间排序。请先将证书和私钥放到节点私有目录，此处仅登记公开指纹和有效期。</p>
  <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
  <div v-if="!error && !loading" class="ops-metrics">
    <div v-for="(label, key) in states" :key><span>{{ label }}</span>
      <b :class="{warn: key === 'soon' || key === 'expired', good: key === 'valid'}">{{ rows.filter(row => row.state === key).length }}</b>
    </div>
  </div>
  <details class="panel records"><summary>登记预置证书</summary>
    <CDNCertificateForm :csrf :disabled="loading" @expired="emit('expired')" @created="created"/>
  </details>
  <section class="panel records" aria-label="证书列表">
    <h2>预置证书</h2>
    <div class="ops-filter">
      <label>查找证书<input type="search" v-model.trim="search" placeholder="标签、指纹或已关联域名"/></label>
      <label>有效状态<select v-model="status"><option value="">全部状态</option>
        <option v-for="(label, key) in states" :key :value="key">{{ label }}</option></select></label>
      <button class="quiet" @click="status = search = ''">重置</button>
    </div>
    <p v-if="loading" class="empty">正在加载…</p>
    <DirectoryPage v-else-if="!error" :items="matches" :reset="search + '/' + status" v-slot="{ rows: page }">
      <table class="ops-table">
        <thead><tr><th>标签与 SHA-256 指纹</th><th>关联域名</th><th>有效期</th><th>状态</th></tr></thead>
        <tbody><tr v-for="{ cert, state } in page" :key="cert.id">
          <td data-label="证书"><div><b>{{ cert.label || '未命名证书' }}</b><small><code>{{ cert.sha256 }}</code></small></div></td>
          <td data-label="关联域名">{{ cert.hosts.join('、') || '未关联' }}</td>
          <td data-label="有效期"><div>{{ localTime(cert.not_before) }}<small>至 {{ localTime(cert.not_after) }}</small></div></td>
          <td data-label="状态"><span :class="['tag', state === 'valid' ? 'active' : state === 'expired' ? 'failed' : 'pending']">{{ states[state] }}</span></td>
        </tr></tbody>
      </table>
    </DirectoryPage>
  </section>
</template>

<style scoped>
summary { color: var(--accent); font-size: 14px; font-weight: 550; }
code { user-select: all; }
@media(min-width: 781px) { th:first-child { width: 38%; } }
</style>
