<script setup lang="ts">
import { computed, ref } from 'vue'
import { collection } from '../../../packages/ui/pager'
import { request, message, RequestError } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import type { Article } from '../../../packages/ui/publications'

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const audiences = {
  notices: { label: '公告', scope: '所有登录客户' },
  knowledge: { label: '知识库', scope: '公开可见，访客无需登录' },
  notifications: { label: '站内信', scope: '仅指定客户可见' }
}
type Kind = keyof typeof audiences
const kind = ref<Kind>('notices')
const path = computed(() => '/api/v1/admin/' + kind.value)
const list = collection<Article>(() => path.value, () => emit('expired'))
const scope = computed(() => audiences[kind.value])
const title = ref('')
const text = ref('')
const category = ref('')
const locale = ref('zh-CN')
const recipient = ref('')
const start = ref('')
const end = ref('')
const previous = ref('')
const reviewing = ref(false)
const withdrawing = ref('')
const busy = ref(false)
const error = ref('')
const feedback = ref('')
const editor = ref<HTMLFormElement>()
let retry: { body: string; key: string } | undefined

function clear() {
  error.value = feedback.value = previous.value = withdrawing.value = ''
  title.value = text.value = category.value = recipient.value = start.value = end.value = ''
  locale.value = 'zh-CN'
  reviewing.value = false
  retry = undefined
}

function switchKind(next: Kind) {
  if (next === kind.value || busy.value) return
  clear()
  kind.value = next
}

function failed(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

function edit(item: Article) {
  clear()
  previous.value = item.id
  title.value = item.title
  text.value = item.text
  category.value = item.category ?? ''
  locale.value = item.locale
  if (item.expires_at) {
    const expiry = new Date(item.expires_at)
    end.value = new Date(expiry.getTime() - expiry.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
  }
  editor.value?.scrollIntoView({ block: 'start' })
}

function status(item: Article) {
  if (item.withdrawn_at) return '已撤回'
  if (item.expires_at && Date.parse(item.expires_at) <= Date.now()) return '已过期'
  return Date.parse(item.published_at) > Date.now() ? '待发布' : '已发布'
}

function review() {
  error.value = feedback.value = withdrawing.value = ''
  const scheduled = start.value ? Date.parse(start.value) : Date.now()
  if (start.value && !(scheduled > Date.now())) { error.value = '定时发布请选择未来的时间。'; return }
  if (end.value && !(Date.parse(end.value) > scheduled)) { error.value = '截止时间应晚于发布时间。'; return }
  if (!text.value || !title.value || (kind.value === 'knowledge' && !category.value)) {
    error.value = '请填写完整内容。'
    return
  }
  reviewing.value = true
}

async function publish() {
  if (!reviewing.value || busy.value) return
  busy.value = true
  error.value = ''
  const body = {
    title: title.value, text: text.value, locale: locale.value,
    category: kind.value === 'knowledge' ? category.value : undefined,
    customer_id: kind.value === 'notifications' ? recipient.value : undefined,
    replaces: previous.value || undefined,
    publish_at: start.value ? new Date(start.value).toISOString() : undefined,
    expires_at: end.value ? new Date(end.value).toISOString() : undefined
  }
  const signature = JSON.stringify(body)
  if (retry?.body !== signature) retry = { body: signature, key: crypto.randomUUID() }
  try {
    await request(path.value, { method: 'POST', csrf: props.csrf, key: retry.key, body })
    clear()
    feedback.value = body.publish_at ? '已安排定时发布。' : '内容已发布。'
    await list.refresh()
  } catch (err) { failed(err) }
  finally { busy.value = false }
}

async function withdraw(id: string) {
  if (busy.value || id !== withdrawing.value) return
  error.value = feedback.value = ''
  busy.value = true
  try {
    await request(path.value + '/' + id, { method: 'DELETE', csrf: props.csrf })
    if (previous.value === id) clear()
    withdrawing.value = ''
    feedback.value = '内容已撤回。'
    await list.reload()
  } catch (err) { failed(err) }
  finally { busy.value = false }
}
</script>

<template>
  <div class="eyebrow">客户支持</div>
  <h1>内容与消息</h1>
  <nav aria-label="内容类型" class="row">
    <button v-for="(option, key) in audiences" :key="key" type="button" :class="{ quiet: kind !== key }"
      :aria-pressed="kind === key" :disabled="busy" @click="switchKind(key)">{{ option.label }}</button>
  </nav>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
  <p v-if="feedback" class="notice" role="status">{{ feedback }}</p>
  <form v-show="!reviewing" class="panel editor" ref="editor" @submit.prevent="review">
    <div class="row between"><h2>{{ previous ? '修订' : '新建' }}{{ kind === 'knowledge' ? '知识库文章' : scope.label }}</h2><span class="category">{{ scope.scope }}</span></div>
    <p class="muted" v-if="previous">发布修订会立即替换原文并保留旧版记录。</p>
    <fieldset :disabled="busy">
      <label v-if="kind === 'notifications'">收件人客户编号
        <input required pattern="[0-9a-f]{32}" maxlength="32" placeholder="32 位客户编号" v-model.trim="recipient"/>
      </label>
      <label v-if="kind === 'knowledge'">分类<input required maxlength="96" v-model.trim="category"/></label>
      <label>语言<select v-model="locale"><option value="zh-CN">简体中文</option><option value="en">English</option></select></label>
      <label class="wide">标题<input required maxlength="256" v-model.trim="title"/></label>
      <label class="wide">正文<textarea required rows="5" maxlength="8192" placeholder="纯文本，保留换行" v-model.trim="text"></textarea></label>
      <label v-if="!previous">发布时间（本地时间，留空立即发布）<input type="datetime-local" v-model="start"/></label>
      <label>截止时间（本地时间，留空长期有效）<input type="datetime-local" v-model="end"/></label>
    </fieldset>
    <div class="row between"><button type="button" class="quiet" @click="clear" :disabled="busy">{{ previous ? '取消修订' : '清空' }}</button><button :disabled="busy">预览内容</button></div>
  </form>
  <section v-if="reviewing" class="panel editor" aria-label="发布预览">
    <span class="category">{{ scope.label }} · {{ scope.scope }}</span>
    <p v-if="recipient">收件人 <code>{{ recipient }}</code></p>
    <p class="muted">{{ category }} {{ locale }} · {{ start ? localTime(start) : '立即发布' }} · {{ end ? '截止 ' + localTime(end) : '长期有效' }}</p>
    <h3>{{ title }}</h3><p class="body">{{ text }}</p>
    <div class="row between">
      <button type="button" class="quiet" @click="reviewing = false" :disabled="busy">继续编辑</button>
      <button type="button" @click="publish" :disabled="busy">确认发布</button>
    </div>
  </section>
  <RecordsPanel title="发布记录" name="记录" :list="list">
    <article v-for="item in list.items" :key="item.id">
      <div class="row between">
        <strong>{{ item.title }}</strong>
        <span class="category">{{ status(item) }} · 第 {{ item.revision }} 版</span>
      </div>
      <p class="muted">{{ item.category }} {{ item.locale }} · {{ localTime(item.published_at) }}{{ item.expires_at ? ' 至 ' + localTime(item.expires_at) : '' }}</p>
      <p v-if="item.customer_id">收件人 <code>{{ item.customer_id }}</code></p>
      <details><summary>查看原文</summary><p class="body">{{ item.text }}</p><p class="muted">发布人 {{ item.author_id }}</p></details>
      <div v-if="!item.withdrawn_at && !reviewing" class="row">
        <template v-if="withdrawing === item.id">
          <button class="quiet" :disabled="busy" @click="withdrawing = ''">取消</button>
          <button :disabled="busy" @click="withdraw(item.id)">确认撤回</button>
        </template>
        <template v-else>
          <button v-if="kind !== 'notifications'" class="quiet" :disabled="busy" @click="edit(item)">修订</button>
          <button class="quiet" :disabled="busy" @click="withdrawing = item.id">撤回</button>
        </template>
      </div>
    </article>
  </RecordsPanel>
</template>

<style scoped>
.row { flex-wrap: wrap; }
nav, .editor { margin-top: 18px; }
nav button { padding-inline: 14px; }
.editor .row:last-child { margin-top: 18px; }
fieldset { display: grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap: 16px; margin: 16px 0 0; padding: 0; border: 0; min-width: 0; }
label, input { min-width: 0; }
textarea { resize: vertical; width: 100%; min-width: 0; font: inherit; font-weight: normal; border: 1px solid var(--input); border-radius: 8px; padding: 10px 13px; }
.wide { grid-column: 1/-1; }
h3, strong { overflow-wrap: anywhere; }
.body { white-space: pre-wrap; }
article { margin-top: 16px; padding-top: 18px; border-top: 1px solid var(--rule); }
details { margin: 12px 0; }
summary { cursor: pointer; }
@media (max-width: 650px) { fieldset { grid-template-columns: minmax(0,1fr); } }
</style>
