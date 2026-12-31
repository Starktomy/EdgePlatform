<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { siteActions, type Site } from './cdn'
import { localTime } from '../../../packages/ui/format'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { collection } from '../../../packages/ui/pager'

type Replica = { machine_id: string; name: string; fault_domain: string; revision: string; state: string }
type Job = { id: string; action: 'purge' | 'prefetch'; state: string; generation: string; deadline: string; paths: string[]
  targets: number; completed: number; failed: number; replicas: Replica[] }
const props = defineProps<{ site: Site; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const expired = () => emit('expired')
const { base, busy, error, write } = siteActions(props.site, props.csrf, expired)
const jobs = collection<Job>(() => base + '/cache-jobs?limit=10', expired)
const actions = { purge: '缓存清理', prefetch: '缓存预热' }
const states: Record<string, string> = { queued: '已排队', running: '等待回执', completed: '已完成', failed: '失败或超时', cancelled: '已取消' }
const replicaStates: Record<string, string> = { running: '未确认', completed: '已完成', failed: '失败', timeout: '超时' }
const action = ref<keyof typeof actions>('purge')
const paths = ref('')
const items = computed(() => [...new Set(paths.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean))])
const all = computed(() => items.value.includes('/*'))
const invalid = computed(() => {
  const purge = action.value === 'purge'
  if (items.value.length > (purge ? 256 : 512)) return '本次路径数量超过上限。'
  if (all.value && items.value.length > 1) return '清理全站时只需填写 /*。'
  const encoder = new TextEncoder()
  if (encoder.encode(JSON.stringify({ paths: items.value })).length > 65536) return '请求超过 64 KiB，请拆成多批提交。'
  for (const value of items.value) {
    const path = purge && value.endsWith('*') ? value.slice(0, -1) : value
    if (!path.startsWith('/') || path.includes('//') || /[?%#;*\\\s]/.test(path) ||
      path.split('/').some(part => part === '.' || part === '..') || encoder.encode(value).length > (purge ? 1024 : 2048)) {
      return '请检查路径 ' + value
    }
  }
  return ''
})
const confirm = ref<HTMLDialogElement>()
const notice = ref('')
const timer = window.setInterval(() => {
  if (!document.hidden && !busy.value && jobs.items.some(job => ['running', 'queued'].includes(job.state))) void jobs.poll()
}, 5000)
onScopeDispose(() => clearInterval(timer))
async function submit() {
  if (busy.value || invalid.value || !items.value.length) return
  const job = await write<Job>(action.value === 'purge' ? '/purges' : '/prefetches', 'POST', { paths: items.value })
  if (!job) return
  confirm.value?.close()
  notice.value = actions[action.value] + '任务已提交，编号 ' + job.id + '。'
  paths.value = ''
  await jobs.refresh()
}
</script>

<template>
  <section class="panel records" aria-label="缓存任务">
    <h2>清理与预热</h2>
    <p class="muted">作用于此站点当前已发布的所有副本。每行一个以 / 开头的路径，不含域名、参数或片段。</p>
    <form @submit.prevent="error = notice = ''; confirm?.showModal()">
      <label>操作类型<select v-model="action"><option value="purge">缓存清理</option><option value="prefetch">缓存预热</option></select></label>
      <label>资源路径<textarea v-model="paths" rows="4" required :placeholder="action === 'purge' ? '/assets/*' : '/assets/app.js'"/></label>
      <p class="muted">{{ action === 'purge' ? '最多 256 条，可在末尾加 * 匹配前缀。/* 会清理全站。' : '当前配置需已启用且全部副本已确认。最多 512 条精确路径，不支持通配符。' }}</p>
      <p v-if="invalid" class="error">{{ invalid }}</p>
      <div class="row between">
        <span class="muted">去重后 {{ items.length }} 条</span>
        <button :disabled="busy || !!invalid || !items.length">检查任务</button>
      </div>
    </form>
    <p v-if="notice" role="status" class="notice">{{ notice }}</p>
    <dialog ref="confirm" class="ops-dialog" @cancel.prevent="!busy && confirm?.close()" aria-labelledby="cache-confirm">
      <h2 id="cache-confirm">{{ actions[action] }} · {{ site.domain || site.id }}</h2>
      <p v-if="all" class="error">此操作会清理全站缓存，可能使回源流量骤增。</p>
      <p>共 {{ items.length }} 条路径，所有已发布副本都会收到任务。</p>
      <pre>{{ items.join('\n') }}</pre>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between">
        <button class="quiet" :disabled="busy" @click="confirm?.close()">取消</button>
        <button :disabled="busy" @click="submit">确认{{ actions[action] }}</button>
      </div>
    </dialog>
  </section>
  <RecordsPanel :list="jobs" title="任务记录" name="任务">
    <template #notice><p class="muted">有未完成的任务时每 5 秒刷新本页。完成数以节点回执为准。</p></template>
    <table class="ops-table">
      <thead><tr><th>任务</th><th>路径</th><th>已完成 / 总副本</th><th>状态</th><th>截止时间</th></tr></thead>
      <tbody><tr v-for="job in jobs.items" :key="job.id">
        <td data-label="任务"><div>{{ actions[job.action] }} #{{ job.generation }}<small>{{ job.id }}</small></div></td>
        <td data-label="路径"><details><summary>{{ job.paths.length }} 条路径</summary><p v-for="path in job.paths" :key="path"><code>{{ path }}</code></p></details></td>
        <td data-label="副本"><details>
          <summary>{{ job.completed }} / {{ job.targets }} <span v-if="job.failed"> · 失败 {{ job.failed }}</span></summary>
          <div class="replica" v-for="r in job.replicas" :key="r.machine_id">
            <b>{{ r.name }}</b> · {{ replicaStates[r.state] ?? r.state }}
            <small>{{ r.fault_domain }} · 要求版本 ≥ v{{ r.revision }}</small>
          </div>
        </details></td>
        <td data-label="状态"><span :class="['tag', job.state]">{{ states[job.state] ?? job.state }}</span></td>
        <td data-label="截止时间">{{ localTime(job.deadline) }}</td>
      </tr></tbody>
    </table>
  </RecordsPanel>
</template>

<style scoped>
label, form .row { margin-top: 14px; }
select { max-width: 250px; }
pre { max-height: 30vh; white-space: pre-wrap; overflow-wrap: anywhere; }
details[open] { max-height: 220px; overflow-y: auto; }
summary { color: var(--accent); }
summary span { color: var(--danger); }
.replica { margin-top: 8px; }
</style>
