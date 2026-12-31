<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'

type Control = {
  managed: boolean
  domain: string
  previous_domain: string
  revision: number
  endpoints: string[]
  control_version?: string
  node_installer?: string
  alpine_installer?: string
}

const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const settings = ref<Control>()
const domain = ref(''), error = ref(''), notice = ref('')
const busy = ref(false), confirmRetire = ref(false)
const changed = computed(() => domain.value.toLowerCase() !== settings.value?.domain)
const publicInstallerUrl = computed(() => window.location.origin + '/api/v1/public/node-installer')
const endpoint = '/api/v1/admin/settings/control'

function apply(value: Control) {
  settings.value = value
  domain.value = value.domain
  confirmRetire.value = false
}

async function update(action: 'load' | 'save' | 'retire') {
  if (busy.value) return
  busy.value = true
  notice.value = error.value = ''
  try {
    if (action === 'load') {
      apply(await request<Control>(endpoint))
    } else if (settings.value?.managed) {
      const retire = action === 'retire'
      apply(await request<Control>(endpoint, {
        method: 'PUT', csrf: props.csrf, ifMatch: '"' + settings.value.revision + '"',
        body: { domain: retire ? settings.value.domain : domain.value, retire_previous: retire }
      }))
      notice.value = retire ? '旧域名已停用。' : '控制域名已保存，其他控制副本将在约 5 秒内同步。'
    }
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else if (err instanceof RequestError && err.status === 412) {
      error.value = '当前版本已过期，请刷新后核对最新控制地址。'
    } else error.value = message(err)
  } finally { busy.value = false }
}

function download(kind: 'node' | 'alpine') {
  const content = kind === 'node' ? (settings.value?.node_installer || settings.value?.alpine_installer) : settings.value?.alpine_installer
  if (!content) return
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = kind === 'node' ? 'install-node.sh' : 'install-node-alpine.sh'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

async function copyInstallerUrl() {
  try {
    await navigator.clipboard.writeText(publicInstallerUrl.value)
    notice.value = '已复制公开安装脚本地址。'
  } catch {
    error.value = '浏览器未授权剪贴板，请手动复制地址。'
  }
}

onMounted(() => void update('load'))
</script>

<template>
  <section class="control" aria-label="节点控制">
    <header class="row between">
      <div>
        <h1>节点控制</h1>
      </div>
      <button class="quiet" type="button" :disabled="busy" @click="update('load')">刷新</button>
    </header>
    <form v-if="settings?.managed" class="panel" @submit.prevent="update('save')">
      <label>控制域名
        <input v-model.trim="domain" name="control-domain" required maxlength="253" placeholder="control.example.net"
          autocapitalize="none" autocomplete="off" spellcheck="false" :disabled="busy || confirmRetire"/>
      </label>
      <p class="muted">请将域名解析到控制机并放行 TCP 7443。只填域名，保存后自动签发节点控制证书。</p>
      <div class="row between">
        <span v-if="settings.domain" class="address">当前地址 <code>{{ settings.endpoints[0] }}</code></span>
        <span v-else class="muted">设置后即可签发节点注册令牌。</span>
        <button type="submit" :disabled="busy || !domain || !changed || confirmRetire">保存控制域名</button>
      </div>
      <p v-if="settings.domain && changed" class="muted">更改后请保留 {{ settings.domain }} 的 DNS 解析，供已有节点重连。<template v-if="settings.previous_domain">此次保存将停用 {{ settings.previous_domain }}。</template></p>
      <div v-if="settings.previous_domain" class="transition">
        <p>过渡域名 <code>{{ settings.previous_domain }}</code></p>
        <p class="muted">节点在重连或续签时获取新地址。请确认所有节点都能使用新地址后再停用旧域名。</p>
        <div v-if="confirmRetire" class="row">
          <button type="button" :disabled="busy" @click="update('retire')">确认停用旧域名</button>
          <button type="button" class="quiet" :disabled="busy" @click="confirmRetire = false">取消</button>
        </div>
        <button v-else type="button" class="quiet" :disabled="busy || changed" @click="confirmRetire = true">停用旧域名</button>
      </div>
      <div v-if="settings.node_installer || settings.alpine_installer" class="download-box">
        <div class="row between">
          <span class="muted">包含当前控制地址和设备 CA 公共证书，不含令牌或私钥。</span>
          <div class="row">
            <button v-if="settings.node_installer" type="button" class="quiet" :disabled="busy || changed" @click="download('node')">下载通用 Linux/Alpine 脚本</button>
            <button v-if="settings.alpine_installer" type="button" class="quiet" :disabled="busy || changed" @click="download('alpine')">仅下载 Alpine 脚本</button>
          </div>
        </div>
        <div v-if="settings.domain" class="row between installer-url">
          <code>{{ publicInstallerUrl }}</code>
          <button type="button" class="quiet" :disabled="busy || changed" @click="copyInstallerUrl">复制链接</button>
        </div>
      </div>
    </form>
    <div v-else-if="settings" class="panel">
      <p>当前部署使用配置文件中的控制地址。</p>
      <p v-for="addr in settings.endpoints" :key="addr"><code>{{ addr }}</code></p>
    </div>
    <p v-else-if="busy" class="muted" role="status">正在读取控制地址…</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
  </section>
</template>

<style scoped>
.control { display: grid; gap: 20px; min-width: 0; }
form.panel { display: grid; gap: 14px; min-width: 0; margin: 0; }
p { margin: 0; }
.address { min-width: 0; overflow-wrap: anywhere; }
.download, .download-box, .transition { padding-top: 14px; border-top: 1px solid var(--rule); }
.download-box { display: grid; gap: 10px; }
.download-box .row, .transition .row { flex-wrap: wrap; }
.installer-url code { overflow-wrap: anywhere; font-size: 13px; }
.transition { display: grid; justify-items: start; gap: 10px; }
@media (max-width: 640px) {
  form button { width: 100%; }
}
</style>
