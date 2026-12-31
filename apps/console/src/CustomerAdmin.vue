<script setup lang="ts">
import { ref } from 'vue'
import { localTime, stateName } from '../../../packages/ui/format'
import { message, request, RequestError } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import ProfileEditor from '../../../packages/ui/ProfileEditor.vue'

type Event = { actor: string; action: string; reason?: string; occurred_at: string; until?: string }
type Customer = {
  id: string; name: string; email: string; revision: string; state: string
  locale: string; created_at: string; active_sessions: number; suspended_until?: string
  recent_actions?: Event[]
}
const labels: Record<string, string> = { profile: '修改资料', revoke_sessions: '撤销会话', suspend: '暂停登录', resume: '恢复登录' }
const operations = { suspensions: '暂停登录', resumptions: '恢复登录', 'session-revocations': '撤销所有会话' }
type Operation = keyof typeof operations
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/customers'
const query = ref('')
const filter = ref('')
const customers = collection<Customer>(() => base + (filter.value ? '?search=' + encodeURIComponent(filter.value) : ''), () => emit('expired'))
const selected = ref<Customer>()
const action = ref<Operation>()
const reason = ref('')
const until = ref('')
const loading = ref(false)
const error = ref('')
const success = ref('')
let retry: { signature: string; key: string } | undefined

function search(value: string) {
  selected.value = action.value = undefined
  query.value = value
  error.value = success.value = ''
  if (filter.value === value) void customers.refresh()
  else filter.value = value
}

function problem(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

async function detail(id: string, notice = '') {
  loading.value = true
  action.value = undefined
  error.value = success.value = ''
  try {
    selected.value = await request<Customer>(base + '/' + id)
    success.value = notice
    if (notice) await customers.reload()
  } catch (err) {
    selected.value = undefined
    problem(err)
  } finally { loading.value = false }
}

function prepare(op?: Operation) {
  action.value = op
  reason.value = until.value = error.value = success.value = ''
  retry = undefined
}

async function apply() {
  const item = selected.value
  const op = action.value
  if (!item || !op || loading.value) return
  error.value = ''
  const expires = until.value ? new Date(until.value) : undefined
  if (expires && !(expires.getTime() > Date.now())) { error.value = '恢复时间必须晚于当前时间。'; return }
  const body = { reason: reason.value, until: expires?.toISOString() }
  const signature = JSON.stringify([item.id, item.revision, op, body])
  if (retry?.signature !== signature) retry = { signature, key: crypto.randomUUID() }
  loading.value = true
  try {
    await request(base + '/' + item.id + '/' + op, {
      method: 'POST', csrf: props.csrf, ifMatch: '"' + item.revision + '"', key: retry.key, body
    })
    await detail(item.id, operations[op] + '操作已完成。')
  } catch (err) { problem(err) }
  finally { loading.value = false }
}
</script>

<template>
  <div class="eyebrow">账户与访问</div>
  <h1>客户管理</h1>
  <p class="muted">按注册邮箱或客户编号查找账户。暂停登录会撤销网站会话，组织合同和已发布的服务继续运行。</p>
  <form class="row search" @submit.prevent="search(query)">
    <input type="search" v-model.trim="query" aria-label="查找客户" placeholder="完整邮箱或 32 位客户编号" maxlength="254" :disabled="loading"/>
    <button :disabled="loading">查找</button>
    <button class="quiet" type="button" @click="search('')" :disabled="loading">全部</button>
  </form>
  <p v-if="!selected && error" class="error" role="alert">{{ error }}</p>
  <section v-if="selected" class="panel records" aria-label="账户详情">
    <div class="row between">
      <h2>{{ selected.email }}</h2>
      <div class="row">
        <button class="quiet" :disabled="loading" @click="detail(selected.id)">刷新详情</button>
        <button class="quiet" :disabled="loading" @click="selected = undefined">收起</button>
      </div>
    </div>
    <p><code>{{ selected.id }}</code></p>
    <p class="muted">注册于 {{ localTime(selected.created_at) }} · {{ stateName(selected.state) }} · {{ selected.active_sessions }} 个活跃会话</p>
    <p v-if="selected.state === 'suspended'">{{ selected.suspended_until ? '计划恢复时间 ' + localTime(selected.suspended_until) : '需手动恢复登录' }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="success" class="notice" role="status">{{ success }}</p>
    <ProfileEditor :key="selected.id" :profile="selected" :path="base + '/' + selected.id" :csrf="csrf" :disabled="loading || !!action"
      @expired="emit('expired')" @saved="detail(selected.id, '资料已更新。')" @refresh="detail(selected.id)"/>
    <div class="row actions" v-if="!action">
      <button v-if="selected.state === 'active'" class="quiet" @click="prepare('suspensions')" :disabled="loading">暂停登录</button>
      <button v-if="selected.state === 'suspended'" class="quiet" @click="prepare('resumptions')" :disabled="loading">恢复登录</button>
      <button class="quiet" @click="prepare('session-revocations')" :disabled="loading">撤销所有会话</button>
    </div>
    <form v-else class="confirm" @submit.prevent="apply">
      <strong>{{ operations[action] }} · {{ selected.email }}</strong>
      <label>操作原因<input required v-model.trim="reason" maxlength="256" :disabled="loading" placeholder="将记录在操作历史中"/></label>
      <label v-if="action === 'suspensions'">恢复时间（本地时间，留空则需手动恢复）
        <input type="datetime-local" v-model="until" :disabled="loading"/>
      </label>
      <div class="row between">
        <button type="button" class="quiet" :disabled="loading" @click="prepare()">取消</button>
        <button :disabled="loading || !reason">确认{{ operations[action] }}</button>
      </div>
    </form>
    <details v-if="selected.recent_actions?.length">
      <summary>最近操作</summary>
      <p v-for="(event, index) in selected.recent_actions" :key="index">
        {{ localTime(event.occurred_at) }} · {{ labels[event.action] }} · {{ event.actor === selected.id ? '客户本人' : '员工 ' + event.actor }}
        <span v-if="event.until"> · 至 {{ localTime(event.until) }}</span>
        <span v-if="event.reason"> · {{ event.reason }}</span>
      </p>
    </details>
  </section>
  <RecordsPanel title="客户账户" name="客户" :list="customers">
    <table>
      <thead><tr><th>邮箱</th><th>显示名称</th><th>状态</th><th>活跃会话</th><th>注册时间</th><th>操作</th></tr></thead>
      <tbody><tr v-for="row in customers.items" :key="row.id">
        <td data-label="邮箱">{{ row.email }}</td><td data-label="显示名称">{{ row.name }}</td>
        <td data-label="状态">{{ stateName(row.state) }}</td><td data-label="活跃会话">{{ row.active_sessions }}</td>
        <td data-label="注册时间">{{ localTime(row.created_at) }}</td>
        <td data-label="操作"><button class="quiet" :disabled="loading" @click="detail(row.id)">管理账户</button></td>
      </tr></tbody>
    </table>
  </RecordsPanel>
</template>

<style scoped>
.search, .actions, details, .confirm { margin-top: 20px; }
.search { max-width: 660px; gap: 8px; }
.actions { flex-wrap: wrap; }
.confirm { display: grid; gap: 12px; background: var(--wash); border-radius: var(--radius); padding: 16px; grid-template-columns: minmax(0, 1fr); }
h2, strong, td { overflow-wrap: anywhere; }
summary { cursor: pointer; font-weight: 600; }
details p { font-size: 14px; color: var(--muted); }
td { max-width: 270px; }
@media (max-width: 780px) { td { max-width: 100%; } }
</style>
