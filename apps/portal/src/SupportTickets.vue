<script setup lang="ts">
import { onScopeDispose, ref, watch } from 'vue'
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

const props = defineProps<{ project: string; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = () => '/api/v1/projects/' + encodeURIComponent(props.project) + '/tickets'
const tickets = ref<Ticket[]>([])
const selected = ref<TicketDetail>()
const selectedID = ref('')
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const subject = ref('')
const priority = ref(2)
const openingMessage = ref('')
const reply = ref('')
let requestController: AbortController | undefined

const stateNames: Record<string, string> = {
  open: '待受理', waiting_staff: '等待客服', waiting_customer: '等待您回复', closed: '已关闭'
}

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

async function load(signal: AbortSignal) {
  loading.value = true
  error.value = ''
  try {
    tickets.value = await pages<Ticket>(base(), signal)
    if (selectedID.value && !tickets.value.some(item => item.id === selectedID.value)) {
      selectedID.value = ''
      selected.value = undefined
    }
  } catch (err) {
    if (!signal.aborted) handle(err)
  } finally {
    if (!signal.aborted) loading.value = false
  }
}

function reload() {
  const controller = new AbortController()
  requestController?.abort()
  requestController = controller
  void load(controller.signal)
}

watch(() => props.project, (_, __, cleanup) => {
  const controller = new AbortController()
  requestController?.abort()
  requestController = controller
  cleanup(() => controller.abort())
  tickets.value = []
  selected.value = undefined
  selectedID.value = error.value = notice.value = ''
  void load(controller.signal)
}, { immediate: true })
onScopeDispose(() => requestController?.abort())

async function openTicket(id: string) {
  selectedID.value = id
  error.value = notice.value = ''
  const signal = requestController?.signal
  try {
    selected.value = await request<TicketDetail>(base() + '/' + encodeURIComponent(id), { signal })
  } catch (err) { if (!signal?.aborted) handle(err) }
}

async function createTicket() {
  if (busy.value || !subject.value.trim() || !openingMessage.value.trim()) return
  busy.value = true
  error.value = notice.value = ''
  const signal = requestController?.signal
  try {
    selected.value = await request<TicketDetail>(base(), {
      method: 'POST', csrf: props.csrf, signal, body: {
        subject: subject.value.trim(), priority: priority.value, message: openingMessage.value.trim()
      }
    })
    selectedID.value = selected.value.id
    subject.value = openingMessage.value = ''
    if (signal && !signal.aborted) {
      tickets.value = await pages<Ticket>(base(), signal)
      notice.value = '工单已创建，客服回复会显示在这里。'
    }
  } catch (err) { if (!signal?.aborted) handle(err) }
  finally { busy.value = false }
}

async function sendReply() {
  if (busy.value || !selected.value || !reply.value.trim()) return
  busy.value = true
  error.value = notice.value = ''
  const signal = requestController?.signal
  try {
    selected.value = await request<TicketDetail>(base() + '/' + encodeURIComponent(selected.value.id) + '/messages', {
      method: 'POST', csrf: props.csrf, signal, body: { message: reply.value.trim() }
    })
    reply.value = ''
    await refreshList()
  } catch (err) { if (!signal?.aborted) handle(err) }
  finally { busy.value = false }
}

async function closeTicket() {
  if (busy.value || !selected.value) return
  busy.value = true
  error.value = notice.value = ''
  const signal = requestController?.signal
  try {
    selected.value = await request<TicketDetail>(base() + '/' + encodeURIComponent(selected.value.id) + '/closures', {
      method: 'POST', csrf: props.csrf, signal, body: {}
    })
    notice.value = '工单已关闭。'
    await refreshList()
  } catch (err) { if (!signal?.aborted) handle(err) }
  finally { busy.value = false }
}

async function refreshList() {
  const signal = requestController?.signal
  if (signal && !signal.aborted) {
    tickets.value = await pages<Ticket>(base(), signal)
  }
}
</script>

<template>
  <section class="support" aria-labelledby="support-title">
    <div class="row between">
      <div><div class="eyebrow">技术支持</div><h2 id="support-title">项目工单</h2></div>
      <button class="quiet" type="button" :disabled="loading" @click="reload">刷新</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <div class="grid">
      <div class="panel">
        <h3>我的工单</h3>
        <p v-if="loading" class="muted" role="status">正在读取工单…</p>
        <p v-else-if="!tickets.length" class="muted">还没有工单。</p>
        <div v-else class="ticket-list">
          <button v-for="ticket in tickets" :key="ticket.id" type="button" class="ticket-row"
            :class="{ active: selected?.id === ticket.id }" @click="openTicket(ticket.id)">
            <span><strong>{{ ticket.subject }}</strong><small>{{ localTime(ticket.created_at) }}</small></span>
            <span class="tag">{{ stateNames[ticket.state] ?? ticket.state }}</span>
          </button>
        </div>
      </div>
      <form class="panel" @submit.prevent="selected ? sendReply() : createTicket()">
        <template v-if="selected">
          <div class="row between"><h3>{{ selected.subject }}</h3><span class="tag">{{ stateNames[selected.state] ?? selected.state }}</span></div>
          <div class="messages">
            <article v-for="item in selected.messages" :key="item.id" class="message" :class="item.audience">
              <strong>{{ item.audience === 'staff' ? '客服' : '我' }}</strong>
              <p>{{ item.content }}</p><small>{{ localTime(item.sent_at) }}</small>
            </article>
          </div>
          <label v-if="selected.state !== 'closed'">补充说明
            <textarea v-model="reply" required maxlength="400" rows="3" :disabled="busy"></textarea>
          </label>
          <div class="row">
            <button v-if="selected.state !== 'closed'" type="submit" :disabled="busy || !reply.trim()">发送回复</button>
            <button v-if="selected.state !== 'closed'" class="quiet" type="button" :disabled="busy" @click="closeTicket">关闭工单</button>
          </div>
        </template>
        <template v-else>
          <h3>创建工单</h3>
          <div class="fields">
            <label>主题<input v-model.trim="subject" required maxlength="200" :disabled="busy" placeholder="简要说明遇到的问题"></label>
            <label>优先级<select v-model.number="priority" :disabled="busy"><option :value="1">紧急</option><option :value="2">普通</option><option :value="3">较低</option><option :value="4">仅咨询</option></select></label>
          </div>
          <label>问题详情<textarea v-model="openingMessage" required maxlength="400" rows="5" :disabled="busy" placeholder="包含发生时间、现象和已经尝试的操作"></textarea></label>
          <button type="submit" :disabled="busy || !project || !subject.trim() || !openingMessage.trim()">提交工单</button>
        </template>
      </form>
    </div>
  </section>
</template>

<style scoped>
.support { margin-top: 32px; padding-top: 26px; border-top: 1px solid var(--rule); }.grid { display: grid; grid-template-columns: minmax(230px, .8fr) minmax(0, 1.4fr); gap: 18px; margin-top: 16px; }.ticket-list { display: grid; gap: 7px; }.ticket-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; text-align: left; padding: 11px; background: transparent; border: 1px solid var(--rule); }.ticket-row.active { background: var(--wash); border-color: var(--accent); }.ticket-row span:first-child { display: grid; gap: 3px; }.ticket-row small, .message small { color: var(--muted); }.messages { display: grid; gap: 10px; max-height: 360px; overflow: auto; margin: 16px 0; }.message { padding: 12px; border-left: 3px solid var(--rule); background: var(--wash); }.message.staff { border-color: var(--accent); }.message p { margin: 6px 0; white-space: pre-wrap; overflow-wrap: anywhere; }.fields { display: grid; grid-template-columns: 1fr 120px; gap: 10px; }.row { flex-wrap: wrap; margin-top: 12px; } @media (max-width: 720px) { .grid { grid-template-columns: 1fr; } } @media (max-width: 480px) { .fields { grid-template-columns: 1fr; } }
</style>
