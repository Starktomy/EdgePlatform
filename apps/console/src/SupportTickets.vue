<script setup lang="ts">
import { onMounted, onScopeDispose, ref } from 'vue'
import { localTime } from '../../../packages/ui/format'
import { message, pages, request, RequestError } from '../../../packages/ui/http'

type Ticket = {
  id: string
  project_id: string
  subject: string
  priority: number
  state: string
  assigned_to?: string
  created_at: string
}
type Message = {
  id: string
  ticket_id: string
  sender_id: string
  audience: 'customer' | 'staff'
  content: string
  sent_at: string
}
type TicketDetail = Ticket & { messages: Message[] }

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = '/api/v1/admin/tickets'
const tickets = ref<Ticket[]>([])
const selected = ref<TicketDetail>()
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const reply = ref('')
const controller = new AbortController()
const stateNames: Record<string, string> = {
  open: '待受理', waiting_staff: '等待客服', waiting_customer: '等待客户回复', closed: '已关闭'
}

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

async function refresh() {
  loading.value = true
  error.value = ''
  try { tickets.value = await pages<Ticket>(base, controller.signal) }
  catch (err) { if (!controller.signal.aborted) handle(err) }
  finally { if (!controller.signal.aborted) loading.value = false }
}

async function openTicket(id: string) {
  error.value = notice.value = ''
  try { selected.value = await request<TicketDetail>(base + '/' + encodeURIComponent(id), { signal: controller.signal }) }
  catch (err) { if (!controller.signal.aborted) handle(err) }
}

async function sendReply() {
  if (busy.value || !selected.value || !reply.value.trim()) return
  busy.value = true
  error.value = notice.value = ''
  try {
    selected.value = await request<TicketDetail>(base + '/' + encodeURIComponent(selected.value.id) + '/messages', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, body: { message: reply.value.trim() }
    })
    reply.value = ''
    notice.value = '回复已发送给客户。'
    await refresh()
  } catch (err) { if (!controller.signal.aborted) handle(err) }
  finally { busy.value = false }
}

async function closeTicket() {
  if (busy.value || !selected.value) return
  busy.value = true
  error.value = notice.value = ''
  try {
    selected.value = await request<TicketDetail>(base + '/' + encodeURIComponent(selected.value.id) + '/closures', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, body: {}
    })
    notice.value = '工单已关闭。'
    await refresh()
  } catch (err) { if (!controller.signal.aborted) handle(err) }
  finally { busy.value = false }
}

onMounted(refresh)
onScopeDispose(() => controller.abort())
</script>

<template>
  <div class="support-admin">
    <div class="row between">
      <div><div class="eyebrow">客户支持</div><h1>工单队列</h1><p class="muted">查看项目工单，回复客户或结束已处理的问题。</p></div>
      <button class="quiet" type="button" :disabled="loading" @click="refresh">刷新</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <div class="grid">
      <section class="panel">
        <p v-if="loading" class="muted" role="status">正在读取工单…</p>
        <p v-else-if="!tickets.length" class="muted">当前没有项目工单。</p>
        <div v-else class="ticket-list">
          <button v-for="ticket in tickets" :key="ticket.id" type="button" class="ticket-row"
            :class="{ active: selected?.id === ticket.id }" @click="openTicket(ticket.id)">
            <span><strong>{{ ticket.subject }}</strong><small>项目 {{ ticket.project_id.slice(0, 8) }} · P{{ ticket.priority }} · {{ localTime(ticket.created_at) }}</small></span>
            <span class="tag">{{ stateNames[ticket.state] ?? ticket.state }}</span>
          </button>
        </div>
      </section>
      <form class="panel" @submit.prevent="sendReply">
        <p v-if="!selected" class="muted">从左侧选择一个工单查看完整对话。</p>
        <template v-else>
          <div class="row between"><div><h2>{{ selected.subject }}</h2><small class="muted">项目 {{ selected.project_id }}</small></div><span class="tag">{{ stateNames[selected.state] ?? selected.state }}</span></div>
          <div class="messages">
            <article v-for="item in selected.messages" :key="item.id" class="message" :class="item.audience">
              <strong>{{ item.audience === 'staff' ? '客服' : '客户' }}</strong>
              <p class="muted" v-if="item.audience === 'customer'">客户编号 <code>{{ item.sender_id }}</code></p>
              <p>{{ item.content }}</p><small>{{ localTime(item.sent_at) }}</small>
            </article>
          </div>
          <label v-if="selected.state !== 'closed'">回复客户
            <textarea v-model="reply" required maxlength="400" rows="4" :disabled="busy"></textarea>
          </label>
          <div class="row">
            <button v-if="selected.state !== 'closed'" type="submit" :disabled="busy || !reply.trim()">发送回复</button>
            <button v-if="selected.state !== 'closed'" class="quiet danger" type="button" :disabled="busy" @click="closeTicket">关闭工单</button>
          </div>
        </template>
      </form>
    </div>
  </div>
</template>

<style scoped>
.support-admin { margin-top: 22px; }.grid { display: grid; grid-template-columns: minmax(280px, .9fr) minmax(0, 1.35fr); gap: 18px; margin-top: 18px; }.ticket-list { display: grid; gap: 7px; }.ticket-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; text-align: left; padding: 12px; background: transparent; border: 1px solid var(--rule); }.ticket-row.active { background: var(--wash); border-color: var(--accent); }.ticket-row span:first-child { display: grid; gap: 4px; }.ticket-row small, .message small { color: var(--muted); }.messages { display: grid; gap: 10px; max-height: 420px; overflow: auto; margin: 18px 0; }.message { padding: 12px; border-left: 3px solid var(--rule); background: var(--wash); }.message.staff { border-color: var(--accent); }.message p { margin: 6px 0; white-space: pre-wrap; overflow-wrap: anywhere; }.row { flex-wrap: wrap; margin-top: 12px; }.danger { color: #a62a20; } @media (max-width: 760px) { .grid { grid-template-columns: 1fr; } }
</style>
