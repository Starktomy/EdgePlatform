<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'

type SubscriptionDelivery = {
  domains: string[]
  path_template: string
  rotation: 'round_robin' | 'primary'
  disable_portal_path: boolean
  silent_errors: boolean
  revision: number
  updated_at?: string
}

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const endpoint = '/api/v1/admin/settings/subscription-delivery'

const data = ref<SubscriptionDelivery>()
const domainsText = ref('')
const pathTemplate = ref('/s/{token}')
const rotation = ref<'round_robin' | 'primary'>('round_robin')
const disablePortalPath = ref(false)
const silentErrors = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const copiedConf = ref(false)

const parsedDomains = computed(() =>
  domainsText.value
    .split(/[\s,]+/)
    .map(item => item.trim().toLowerCase())
    .filter(Boolean)
)

const previewLinks = computed(() => {
  const sampleToken = 'SampleToken43CharsBase64Url_0123456789abcdef'
  const tpl = (pathTemplate.value || '/s/{token}').trim()
  const path = tpl.includes('{token}') ? tpl.replace('{token}', sampleToken) : '/s/' + sampleToken
  if (!parsedDomains.value.length) return [window.location.origin + path]
  return parsedDomains.value.map(d => `https://${d}${path}`)
})

const openrestySnippet = computed(() => {
  const serverName = parsedDomains.value.length ? parsedDomains.value.join(' ') : 'sub1.example.com sub2.example.net'
  const tpl = (pathTemplate.value || '/s/{token}').trim()
  const escaped = tpl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace('\\{token\\}', '[A-Za-z0-9_-]{43}')
  return [
    `# 独立订阅站点（在 1Panel 中单独新建网站，server_name 填写：${serverName}）`,
    `location ~ ^${escaped}$ {`,
    '    access_log off;',
    '    error_log /dev/null;',
    '    proxy_no_cache 1;',
    '    add_header Cache-Control "private, no-store" always;',
    '    add_header Referrer-Policy "no-referrer" always;',
    '    proxy_pass http://127.0.0.1:8080;',
    '    proxy_http_version 1.1;',
    '    proxy_set_header Host $http_host;',
    '    proxy_set_header X-Forwarded-For $remote_addr;',
    '    proxy_set_header X-Forwarded-Proto https;',
    '    proxy_set_header Connection "";',
    '    proxy_cache off;',
    '    proxy_redirect off;',
    '}',
    '',
    '# 其余所有路径（包括 /、/s/、/api/）伪装回落为普通 404 或静态伪装站',
    'location ^~ /s/ { return 404; }',
    'location ^~ /api/ { return 404; }',
    'location / { return 404; }'
  ].join('\n')
})

function fail(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

function populate(value: SubscriptionDelivery) {
  data.value = value
  domainsText.value = value.domains.join('\n')
  pathTemplate.value = value.path_template || '/s/{token}'
  rotation.value = value.rotation || 'round_robin'
  disablePortalPath.value = value.disable_portal_path
  silentErrors.value = value.silent_errors
}

async function load() {
  busy.value = true
  error.value = notice.value = ''
  try {
    populate(await request<SubscriptionDelivery>(endpoint))
  } catch (err) {
    fail(err)
  } finally {
    busy.value = false
  }
}

async function save() {
  if (busy.value || !data.value) return
  busy.value = true
  error.value = notice.value = ''
  const body = {
    domains: parsedDomains.value,
    path_template: pathTemplate.value.trim() || '/s/{token}',
    rotation: rotation.value,
    disable_portal_path: disablePortalPath.value,
    silent_errors: silentErrors.value
  }
  try {
    populate(await request<SubscriptionDelivery>(endpoint, {
      method: 'PUT',
      csrf: props.csrf,
      ifMatch: '"' + data.value.revision + '"',
      body
    }))
    notice.value = '订阅交付设置已保存，将在 5 秒内生效于全部副本。'
  } catch (err) {
    if (err instanceof RequestError && err.status === 412) {
      await load()
      if (!error.value) error.value = '其他管理员已修改订阅交付设置。已载入最新配置，请核对后再保存。'
    } else {
      fail(err)
    }
  } finally {
    busy.value = false
  }
}

async function copySnippet() {
  try {
    await navigator.clipboard.writeText(openrestySnippet.value)
    copiedConf.value = true
    window.setTimeout(() => { copiedConf.value = false }, 2000)
  } catch {
    error.value = '无法写入剪贴板，请手动复制下方配置。'
  }
}

onMounted(load)
</script>

<template>
  <section class="sub-delivery">
    <header class="row between">
      <h1>订阅交付与防探测</h1>
      <button class="quiet" type="button" :disabled="busy" @click="load">刷新</button>
    </header>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <form v-if="data" class="panel" @submit.prevent="save">
      <fieldset :disabled="busy">
        <legend>独立订阅域名与路径模板</legend>
        <label class="wide">独立订阅域名列表（每行一个，留空则沿用客户站主域名）
          <textarea v-model="domainsText" rows="3" placeholder="sub1.example.com&#10;sub2.example.net" spellcheck="false"/>
        </label>
        <label>路径模板（必须包含一次 {token}）
          <input v-model.trim="pathTemplate" required maxlength="128" placeholder="/assets/v2/{token}.json" spellcheck="false">
        </label>
        <label>多域名轮转策略
          <select v-model="rotation">
            <option value="round_robin">轮询分配主链接（同时返回全部备用域名）</option>
            <option value="primary">固定首个域名为主链接（其余作为备用）</option>
          </select>
        </label>
        <div class="wide row presets">
          <span class="muted">常用模板：</span>
          <button type="button" class="quiet" @click="pathTemplate = '/assets/v2/{token}.json'">/assets/v2/{token}.json</button>
          <button type="button" class="quiet" @click="pathTemplate = '/static/feed/cfg-{token}-r1.json'">/static/feed/cfg-{token}-r1.json</button>
          <button type="button" class="quiet" @click="pathTemplate = '/s/{token}'">/s/{token}</button>
        </div>
        <label class="check wide">
          <input v-model="disablePortalPath" type="checkbox" :disabled="!parsedDomains.length">
          <span>停用客户站主域名上的 /s/ 订阅入口（需先配置至少一个独立订阅域名）</span>
        </label>
        <label class="check wide">
          <input v-model="silentErrors" type="checkbox">
          <span>抗主动探测静音（无效、过期或限流时统一返回普通纯文本 404，不输出 JSON 错误特征与 X-Request-ID）</span>
        </label>
      </fieldset>
      <div class="preview">
        <strong class="muted">生成链接预览</strong>
        <code v-for="link in previewLinks" :key="link">{{ link }}</code>
      </div>
      <div class="snippet">
        <div class="row between">
          <strong class="muted">配套 OpenResty 独立订阅站配置</strong>
          <button type="button" class="quiet" @click="copySnippet">{{ copiedConf ? '已复制' : '复制配置' }}</button>
        </div>
        <pre><code>{{ openrestySnippet }}</code></pre>
      </div>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between">
        <span class="muted">{{ data.updated_at ? '版本 ' + data.revision + ' · ' + new Date(data.updated_at).toLocaleString() : '默认配置' }}</span>
        <button type="submit" :disabled="busy">{{ busy ? '正在保存…' : '保存订阅交付设置' }}</button>
      </div>
    </form>
    <p v-else-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else-if="busy" class="muted" role="status">正在读取订阅交付设置…</p>
  </section>
</template>

<style scoped>
.sub-delivery, form { display: grid; gap: 20px; }
fieldset { display: grid; gap: 16px; grid-template-columns: repeat(2, minmax(0, 1fr)); margin: 0; padding: 0; border: 0; min-width: 0; }
legend { padding: 0 0 12px; font-size: 18px; font-weight: 600; }
.wide { grid-column: 1 / -1; }
.presets { flex-wrap: wrap; gap: 8px; align-items: center; }
.check { display: flex; gap: 10px; align-items: center; flex-direction: row; }
.check input { width: auto; }
.preview, .snippet { display: grid; gap: 8px; }
.preview code, pre { padding: 10px 12px; border-radius: 6px; background: var(--surface-2, rgba(127, 127, 127, 0.08)); overflow-x: auto; margin: 0; }
p { margin: 0; }
@media (max-width: 640px) {
  fieldset { grid-template-columns: minmax(0, 1fr); }
  button[type=submit] { width: 100%; }
}
</style>
