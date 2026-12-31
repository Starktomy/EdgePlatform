<script setup lang="ts">
import { localTime } from '../../../packages/ui/format'
import { ticketQueue } from '../../../packages/ui/tickets'
import { ref, watch } from 'vue'
const props = defineProps<{ project: string; csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const base = () => '/api/v1/projects/' + encodeURIComponent(props.project) + '/tickets'
const stateNames: Record<string, string> = {
  open: '待受理', waiting_staff: '等待客服', waiting_customer: '等待您回复', closed: '已关闭'
}

const { list, selected, busy, opening, error, notice, reply, openTicket, sendReply, closeTicket, newTicket, create } =
  ticketQueue(base, () => props.csrf, () => emit('expired'))

const subject = ref('')
const priority = ref(2)
const openingMessage = ref('')
watch(() => props.project, () => { subject.value = openingMessage.value = ''; priority.value = 2 })
async function createTicket() {
  if (!subject.value.trim() || !openingMessage.value.trim()) return
  if (await create({ subject: subject.value.trim(), priority: priority.value, message: openingMessage.value.trim() })) {
    subject.value = openingMessage.value = ''
  }
}
</script>

<template>
  <section class="support" aria-labelledby="support-title">
    <div class="row between">
      <div><div class="eyebrow">技术支持</div><h2 id="support-title">项目工单</h2></div>
      <button class="quiet" type="button" :disabled="list.loading || busy" @click="list.refresh">刷新</button>
    </div>
    <p v-if="error || list.error" class="error" role="alert">{{ error || list.error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <div class="grid">
      <div class="panel">
        <div class="row between"><h3>我的工单</h3><button type="button" :disabled="busy" @click="newTicket">新建工单</button></div>
        <p v-if="list.loading && !list.items.length" class="muted" role="status">正在读取工单…</p>
        <p v-else-if="!list.items.length" class="muted">还没有工单。</p>
        <div v-else class="ticket-list">
          <button v-for="ticket in list.items" :key="ticket.id" type="button" class="ticket-row" :disabled="busy"
            :class="{ active: selected?.id === ticket.id }" @click="openTicket(ticket.id)">
            <span><strong>{{ ticket.subject }}</strong><small>{{ localTime(ticket.created_at) }}</small></span>
            <span class="tag">{{ stateNames[ticket.state] ?? ticket.state }}</span>
          </button>
          <button v-if="list.hasNext" type="button" class="quiet" :disabled="list.loading || busy" @click="list.more">加载更多工单</button>
        </div>
      </div>
      <form class="panel" @submit.prevent="selected ? sendReply() : createTicket()">
        <p v-if="opening" role="status">正在读取对话…</p>
        <template v-else-if="selected">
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
