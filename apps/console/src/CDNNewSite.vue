<script setup lang="ts">
import { onScopeDispose, ref } from 'vue'
import { request, RequestError, message } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import { collection } from '../../../packages/ui/pager'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import CDNChallenge from './CDNChallenge.vue'
import { cdnBase, type Challenge, type Site } from './cdn'

type Grant = { id: string; project_id: string; project_name: string; product: string; valid_until: string }
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: []; created: [site: Site] }>()
const controller = new AbortController()
onScopeDispose(() => controller.abort())
const dialog = ref<HTMLDialogElement>()
const search = ref('')
const term = ref('')
const open = ref(false)
const grants = collection<Grant>(() => !open.value ? '' : cdnBase + '/entitlements' + (term.value ? '?search=' + encodeURIComponent(term.value) : ''), () => emit('expired'))
const grant = ref<Grant>()
const domain = ref('')
const scheme = ref('https')
const host = ref('')
const header = ref('')
const tlsName = ref('')
const port = ref(443)
const busy = ref(false)
const error = ref('')
const created = ref<{ site: Site; challenge?: Challenge }>()
let retry: { body: string; key: string } | undefined
function show() {
  error.value = search.value = term.value = host.value = header.value = domain.value = tlsName.value = ''
  grant.value = created.value = undefined
  scheme.value = 'https'
  port.value = 443
  open.value = true
  dialog.value?.showModal()
}
function close() {
  if (busy.value) return
  dialog.value?.close()
  if (created.value) emit('created', created.value.site)
  created.value = undefined
  open.value = false
}
async function save() {
  if (!grant.value || busy.value) return
  error.value = ''
  busy.value = true
  const body = { entitlement_id: grant.value.id, domain: domain.value, origins: [{
    scheme: scheme.value, host: host.value, host_header: header.value, port: port.value, weight: 1,
    tls_name: scheme.value === 'http' ? undefined : tlsName.value
  }] }
  const signature = JSON.stringify(body)
  if (retry?.body !== signature) retry = { body: signature, key: crypto.randomUUID() }
  try {
    created.value = await request(cdnBase + '/sites', {
      method: 'POST', csrf: props.csrf, signal: controller.signal, key: retry.key, body
    })
    retry = undefined
  } catch (err) {
    if (err instanceof RequestError && err.status < 500) retry = undefined
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = message(err)
  } finally { busy.value = false }
}
</script>

<template>
  <button @click="show">添加站点</button>
  <dialog ref="dialog" class="ops-dialog new-site" aria-labelledby="new-site-title" @cancel.prevent="close">
    <div class="row between"><h2 id="new-site-title">{{ created ? '站点已创建' : '添加 CDN 站点' }}</h2>
      <button class="quiet" :disabled="busy" @click="close">{{ created ? '进入站点' : '取消' }}</button></div>
    <template v-if="created">
      <p>{{ created.site.domain }} · {{ grant?.project_name }}</p>
      <CDNChallenge v-if="created.challenge" :challenge="created.challenge"/>
      <p class="muted">请在站点详情验证域名。未验证的域名无法接入。</p>
    </template>
    <template v-else-if="!grant">
      <form class="ops-filter" @submit.prevent="term = search">
        <label>选择归属项目<input type="search" v-model.trim="search" maxlength="96" placeholder="输入项目名称、项目或权益编号"/></label>
        <button>查询权益</button>
      </form>
      <RecordsPanel :list="grants" title="有效的 CDN 权益" name="权益">
        <table class="ops-table">
          <thead><tr><th>项目</th><th>商品与权益</th><th>操作</th></tr></thead>
          <tbody><tr v-for="g in grants.items" :key="g.id">
            <td data-label="项目"><div>{{ g.project_name }}<small>{{ g.project_id }}</small></div></td>
            <td data-label="商品与权益"><div>{{ g.product }}<small>{{ g.id }}</small><small>至 {{ localTime(g.valid_until) }}</small></div></td>
            <td data-label="操作"><button class="quiet" @click="grant = g">选择权益</button></td>
          </tr></tbody>
        </table>
      </RecordsPanel>
    </template>
    <form v-else @submit.prevent="save">
      <p><b>{{ grant.project_name }} · {{ grant.product }}</b></p>
      <p class="muted">项目 {{ grant.project_id }} · 权益 {{ grant.id }}</p>
      <label>加速域名<input v-model.trim="domain" placeholder="www.example.com" required maxlength="253" :disabled="busy"/></label>
      <div class="ops-fields">
        <label>回源协议<select v-model="scheme" :disabled="busy" @change="port = scheme === 'http' ? 80 : 443">
          <option value="http">HTTP</option><option value="https">HTTPS</option><option value="h3">HTTP/3</option>
        </select></label>
        <label>公网 IP<input v-model.trim="host" required maxlength="45" :disabled="busy"/></label>
        <label>回源端口<input type="number" v-model.number="port" min="1" max="65535" required :disabled="busy"/></label>
        <label>回源 Host<input v-model.trim="header" required maxlength="253" :disabled="busy"/></label>
        <label v-if="scheme !== 'http'">TLS 域名<input v-model.trim="tlsName" required maxlength="253" :disabled="busy"/></label>
      </div>
      <p class="muted">创建后将生成 DNS 验证记录。可在站点详情补充更多源站。</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between">
        <button type="button" class="quiet" :disabled="busy" @click="grant = undefined; error = ''">更换权益</button>
        <button :disabled="busy">创建站点</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.new-site { width: min(740px, 94vw); }
.new-site > .row { margin: 0; }
</style>
