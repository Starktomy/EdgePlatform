<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import ControlSettings from './ControlSettings.vue'
import SubscriptionDeliverySettings from './SubscriptionDeliverySettings.vue'
import { message, request, RequestError } from '../../../packages/ui/http'

type SMTP = { address?: string; from?: string; username?: string; revision: number; configured: boolean; updated_at?: string }
const props = defineProps<{ page: 'settings' | 'delivery' | 'smtp'; csrf: string; generated: boolean }>()
const emit = defineEmits<{ expired: []; security: [] }>()
const data = ref<SMTP>()
const address = ref(''), from = ref(''), username = ref(''), password = ref('')
const busy = ref(false), error = ref(''), notice = ref('')
const needsPassword = computed(() => !!username.value &&
  (address.value !== data.value?.address || username.value !== data.value?.username))
const endpoint = '/api/v1/admin/settings/smtp'

function fail(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

function populate(value: SMTP) {
  data.value = value
  address.value = value.address ?? ''
  from.value = value.from ?? ''
  username.value = value.username ?? ''
  password.value = ''
}

async function load() {
  busy.value = true
  error.value = notice.value = ''
  try { populate(await request<SMTP>(endpoint)) }
  catch (err) { fail(err) }
  finally { busy.value = false }
}

async function save() {
  if (busy.value) return
  busy.value = true
  error.value = notice.value = ''
  const smtp = { address: address.value, from: from.value, username: username.value, password: password.value }
  try {
    if (data.value) {
      populate(await request<SMTP>(endpoint, {
        method: 'PUT', csrf: props.csrf, ifMatch: '"' + data.value.revision + '"', body: smtp
      }))
      notice.value = 'SMTP 已保存。请确认收到测试邮件，再到「账户安全」按需开启邮箱二次验证。'
    }
  } catch (err) {
    if (err instanceof RequestError && err.status === 412) {
      await load()
      if (!error.value) error.value = '其他管理员已修改设置。已载入最新配置，请核对后再保存。'
    } else fail(err)
  } finally { busy.value = false }
}

onMounted(() => { if (props.page === 'smtp') void load() })
</script>

<template>
  <section class="settings">
    <div v-if="generated" class="panel row between">
      <span>当前使用初始账号，建议先修改登录密码。</span>
      <button type="button" class="quiet" @click="emit('security')">修改密码</button>
    </div>
    <ControlSettings v-if="page === 'settings'" :csrf @expired="emit('expired')"/>
    <SubscriptionDeliverySettings v-else-if="page === 'delivery'" :csrf @expired="emit('expired')"/>
    <template v-else>
      <header class="row between">
        <h1>邮件与通知</h1>
        <button class="quiet" :disabled="busy" @click="load">刷新</button>
      </header>
      <p v-if="notice" class="notice" role="status">{{ notice }}</p>
      <form v-if="data" class="panel" @submit.prevent="save">
        <fieldset :disabled="busy">
          <legend>SMTP 服务器</legend>
          <label>服务器地址与端口
            <input v-model.trim="address" name="smtp-address" required maxlength="512" placeholder="smtp.example.net:465" spellcheck="false">
          </label>
          <label>发件邮箱
            <input v-model.trim="from" name="smtp-from" required maxlength="254" type="email" placeholder="accounts@example.net">
          </label>
          <label>SMTP 用户名
            <input v-model.trim="username" name="smtp-username" maxlength="254" autocomplete="off" placeholder="免认证时留空">
          </label>
          <label>SMTP 密码或授权码
            <input v-model="password" name="smtp-password" type="password" maxlength="512" autocomplete="new-password"
              :required="needsPassword" :placeholder="needsPassword ? '请输入密码或授权码' : username ? '留空保留原密码' : '免认证时留空'">
          </label>
          <p class="wide muted">使用隐式 TLS，通常为 465 端口。凭据加密保存，密码不会回显。更换服务器地址或用户名时，请重新输入密码。清空用户名和密码可关闭认证。</p>
        </fieldset>
        <p class="muted">测试邮件将发往{{ generated ? '上方填写的发件邮箱' : '你的登录邮箱' }}。中继接受邮件后保存配置，登录二次验证需单独开启。</p>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <div class="row between">
          <span class="muted">{{ data.updated_at ? '版本 ' + data.revision + ' · ' + new Date(data.updated_at).toLocaleString() : '未配置' }}</span>
          <button type="submit" :disabled="busy">{{ busy ? '正在测试…' : '发送测试邮件并保存' }}</button>
        </div>
      </form>
      <p v-else-if="error" class="error" role="alert">{{ error }}</p>
      <p v-else-if="busy" class="muted" role="status">正在读取设置…</p>
    </template>
  </section>
</template>

<style scoped>
.settings, form { display: grid; gap: 20px; }
.settings { grid-template-columns: minmax(0, 1fr); max-width: 980px; }
fieldset { display: grid; gap: 16px; grid-template-columns: repeat(2, minmax(0, 1fr)); margin: 0; padding: 0; border: 0; min-width: 0; }
fieldset + fieldset { border-top: 1px solid var(--rule); }
legend { padding: 0 0 12px; font-size: 18px; font-weight: 600; }
.wide { grid-column: 1 / -1; }
p { margin: 0; }
a { color: var(--accent); }
@media (max-width: 640px) {
  fieldset { grid-template-columns: minmax(0, 1fr); }
  button[type=submit] { width: 100%; }
}
</style>
