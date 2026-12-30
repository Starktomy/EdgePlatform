<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import ControlSettings from './ControlSettings.vue'
import { message, request, RequestError } from '../../../packages/ui/http'

type SMTP = { address: string; from: string; username: string; revision: number; updated_at: string }
const props = defineProps<{ csrf?: string; bootstrap?: boolean }>()
const emit = defineEmits<{ expired: [] }>()
const data = ref<SMTP>()
const email = ref(''), adminPassword = ref(''), code = ref('')
const address = ref(''), from = ref(''), username = ref(''), password = ref('')
const busy = ref(false), error = ref(''), notice = ref('')
const needsPassword = computed(() => !!username.value &&
  (address.value !== data.value?.address || username.value !== data.value?.username))
const endpoint = '/api/v1/admin/settings/smtp'

function fail(err: unknown) {
  if (err instanceof RequestError && err.status === 401 && !props.bootstrap) emit('expired')
  else if (err instanceof RequestError && err.status === 403 && props.bootstrap) {
    error.value = '无法进行首次配置。若已设置 SMTP，请登录后进入平台设置。'
  } else error.value = message(err)
}

function populate(value: SMTP) {
  data.value = value
  address.value = value.address
  from.value = value.from
  username.value = value.username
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
    if (props.bootstrap) {
      await request('/api/v1/admin/auth/smtp-setup', {
        method: 'POST', body: { email: email.value, password: adminPassword.value, code: code.value, smtp }
      })
      code.value = adminPassword.value = password.value = ''
      notice.value = 'SMTP 已配置。请确认收到测试邮件，随后用员工账号登录并完成邮箱二次验证。'
    } else if (data.value && props.csrf) {
      populate(await request<SMTP>(endpoint, {
        method: 'PUT', csrf: props.csrf, ifMatch: '"' + data.value.revision + '"', body: smtp
      }))
      notice.value = 'SMTP 设置已保存。请检查收件箱，其他控制副本将在约 5 秒内自动更新。'
    }
  } catch (err) {
    if (err instanceof RequestError && err.status === 412 && !props.bootstrap) {
      await load()
      if (!error.value) error.value = '其他管理员已修改设置。已载入最新配置，请核对后再保存。'
    } else fail(err)
  } finally { busy.value = false }
}

onMounted(() => { if (!props.bootstrap) void load() })
</script>

<template>
  <section class="settings">
    <ControlSettings v-if="!bootstrap && csrf" :csrf="csrf" @expired="emit('expired')"/>
    <header class="row between">
      <div>
        <div v-if="bootstrap" class="eyebrow">平台设置</div>
        <h1>{{ bootstrap ? '首次配置邮件' : '邮件与通知' }}</h1>
      </div>
      <a v-if="bootstrap" href="/">返回登录</a>
      <button v-else class="quiet" :disabled="busy" @click="load">刷新</button>
    </header>
    <p v-if="bootstrap && !notice" class="muted">使用超级管理员账号和控制机生成的 10 分钟授权码完成首次配置。授权码仅能设置邮件服务，不能用于登录。</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <form v-if="bootstrap ? !notice : data" class="panel" @submit.prevent="save">
      <fieldset v-if="bootstrap" :disabled="busy">
        <legend>验证管理员身份</legend>
        <label>超级管理员邮箱
          <input v-model.trim="email" name="email" type="email" maxlength="254" required autocomplete="username">
        </label>
        <label>管理员密码
          <input v-model="adminPassword" name="admin-password" type="password" required autocomplete="current-password">
        </label>
        <label class="wide">首次配置授权码
          <input v-model.trim="code" name="setup-code" type="password" required maxlength="128" autocomplete="one-time-code">
        </label>
      </fieldset>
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
      <p class="muted">测试邮件会发到你的管理员邮箱。中继接受邮件后，新设置才会生效。</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between">
        <span class="muted">{{ data ? '版本 ' + data.revision + ' · ' + new Date(data.updated_at).toLocaleString() : '' }}</span>
        <button type="submit" :disabled="busy">{{ busy ? '正在测试…' : '发送测试邮件并保存' }}</button>
      </div>
    </form>
    <p v-else-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else-if="busy" class="muted" role="status">正在读取设置…</p>
  </section>
</template>

<style scoped>
.settings, form { display: grid; gap: 20px; }
.settings { grid-template-columns: minmax(0, 1fr); max-width: 780px; margin-inline: auto; }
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
