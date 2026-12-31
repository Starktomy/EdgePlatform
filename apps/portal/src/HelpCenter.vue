<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { collection } from '../../../packages/ui/pager'
import { message, request, RequestError } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import type { Article } from '../../../packages/ui/publications'

const props = defineProps<{ csrf?: string }>()
const emit = defineEmits<{ expired: [] }>()
const search = ref('')
const filter = ref('')
const error = ref('')
const saving = ref(false)
const ticketReplies = ref<boolean>()
const prefs = '/api/v1/me/notification-preferences'
const notices = '/api/v1/me/notices'
const inbox = collection<Article>(() => props.csrf ? notices : '', () => emit('expired'))
const articles = collection<Article>(() => '/api/v1/public/knowledge' +
  (filter.value ? '?search=' + encodeURIComponent(filter.value) : ''), () => emit('expired'))
const labels: Record<string, string> = { notification: '站内信', ticket_reply: '工单提醒', notice: '公告' }

function failed(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

onMounted(async () => {
  if (!props.csrf) return
  try { ticketReplies.value = (await request<{ ticket_reply: boolean }>(prefs)).ticket_reply }
  catch (err) { failed(err) }
})

async function toggleReplies() {
  if (saving.value || ticketReplies.value === undefined) return
  saving.value = true
  error.value = ''
  try {
    const enabled = !ticketReplies.value
    await request(prefs, { method: 'POST', csrf: props.csrf, body: { ticket_reply: enabled } })
    ticketReplies.value = enabled
  } catch (err) { failed(err) }
  finally { saving.value = false }
}

async function read(id: string) {
  if (saving.value) return
  saving.value = true
  error.value = ''
  try {
    await request(notices + '/' + id + '/reads', { method: 'POST', csrf: props.csrf, body: {} })
    await inbox.reload()
  } catch (err) {
    if (err instanceof RequestError && err.status === 404) await inbox.reload()
    else failed(err)
  } finally { saving.value = false }
}

function find(value: string) {
  search.value = value
  if (value === filter.value) void articles.refresh()
  else filter.value = value
}
</script>

<template>
  <component :is="csrf ? 'section' : 'main'" :class="{ wrap: !csrf }">
    <h1>{{ csrf ? '消息与帮助' : '知识库' }}</h1>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <template v-if="csrf">
      <div class="row between preference">
        <span class="muted">公告面向所有客户，站内信和工单提醒仅你可见。</span>
        <button v-if="ticketReplies !== undefined" type="button" class="quiet" :aria-pressed="ticketReplies"
          :disabled="saving" @click="toggleReplies">工单回复提醒{{ ticketReplies ? '已开启' : '已关闭' }}</button>
      </div>
      <RecordsPanel title="消息中心" name="消息" :list="inbox">
        <article v-for="item in inbox.items" :key="item.id">
          <div class="row between">
            <span class="category">{{ labels[item.kind] }} · {{ item.read_at ? '已读' : '未读' }}</span>
            <time class="muted">{{ localTime(item.published_at) }}</time>
          </div>
          <h3>{{ item.title }}</h3>
          <p>{{ item.text }}</p>
          <button v-if="!item.read_at" class="link" :disabled="saving" @click="read(item.id)">标为已读</button>
        </article>
      </RecordsPanel>
    </template>
    <RecordsPanel title="知识库" name="文章" :list="articles">
      <template #notice>
        <form class="row" @submit.prevent="find(search)">
          <input v-model.trim="search" type="search" aria-label="搜索知识库" placeholder="搜索标题、分类或正文" maxlength="96"/>
          <button>搜索</button>
          <button type="button" v-if="filter" class="quiet" @click="find('')">清除</button>
        </form>
      </template>
      <details v-for="item in articles.items" :key="item.id">
        <summary><span class="category">{{ item.category }}</span>{{ item.title }}</summary>
        <p class="muted">{{ localTime(item.published_at) }} · {{ item.locale }} · 第 {{ item.revision }} 版</p>
        <p>{{ item.text }}</p>
      </details>
    </RecordsPanel>
  </component>
</template>

<style scoped>
form, .preference { margin-top: 18px; }
form { gap: 8px; max-width: 670px; }
article, details { padding: 18px 0 4px; margin-top: 16px; border-top: 1px solid var(--rule); }
h3 { margin: 6px 0 0; }
p { white-space: pre-wrap; }
summary, h3 { overflow-wrap: anywhere; }
summary { cursor: pointer; font-weight: 600; }
summary span { margin-right: 12px; }
.link { padding-left: 0; margin-top: 6px; }
</style>
