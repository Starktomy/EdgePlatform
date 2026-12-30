<script setup lang="ts">
import { computed, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'
import { passwordProblem } from '../../../packages/ui/password'

const props = defineProps<{ profile: { csrf_token: string; email: string; email_mfa: boolean; roles: string[] } }>()
const emit = defineEmits<{ expired: []; settings: []; changed: [login: string, result: string] }>()
const base = '/api/v1/admin/me'
const current = ref(''), replacement = ref(''), confirm = ref('')
const password = ref(''), email = ref(''), code = ref(''), challenge = ref('')
const busy = ref(false), editing = ref(false), error = ref(''), passwordError = ref('')
const generated = computed(() => props.profile.email.endsWith('@edge.invalid'))
const enabled = computed(() => props.profile.email_mfa)
const address = computed(() => generated.value ? email.value : props.profile.email)

function failure(err: unknown) {
  if (err instanceof RequestError && err.code === 'unauthenticated') emit('expired')
  return message(err)
}

async function changePassword() {
  if (busy.value) return
  passwordError.value = passwordProblem(replacement.value)
  if (passwordError.value) return
  if (replacement.value !== confirm.value) { passwordError.value = '两次输入的新密码不一致。'; return }
  if (replacement.value === current.value) { passwordError.value = '新密码应与当前密码不同。'; return }
  busy.value = true
  try {
    await request(base + '/password-changes', {
      method: 'POST', csrf: props.profile.csrf_token,
      body: { old_password: current.value, new_password: replacement.value }
    })
    emit('changed', props.profile.email, '密码已修改')
  } catch (err) { passwordError.value = failure(err) }
  finally { current.value = ''; busy.value = false }
}

function configure(open: boolean) {
  editing.value = open
  error.value = password.value = challenge.value = code.value = ''
}

async function factor() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  const action = enabled.value ? 'disable' : 'enable'
  const target = generated.value ? { email: email.value } : {}
  try {
    if (!challenge.value) {
      const res = await request<{ resource_id: string }>(base + '/mfa/challenges', {
        method: 'POST', csrf: props.profile.csrf_token, body: { action, ...target, password: password.value }
      })
      challenge.value = res.resource_id
      return
    }
    await request(base + '/mfa', {
      method: 'POST', csrf: props.profile.csrf_token,
      body: { action, ...target, challenge_id: challenge.value, code: code.value }
    })
    emit('changed', address.value, enabled.value ? '二次验证已关闭' : '二次验证已开启')
  } catch (err) { error.value = failure(err) }
  finally { password.value = ''; busy.value = false }
}
</script>

<template>
  <section class="staff-security">
    <header>
      <h1>账户安全</h1>
      <p class="muted">修改密码或二次验证设置后，所有设备都需要重新登录。</p>
    </header>
    <form class="panel" @submit.prevent="changePassword">
      <h2>修改密码</h2>
      <label>当前密码<input type="password" name="old-password" autocomplete="current-password" required v-model="current" :disabled="busy"></label>
      <label>新密码<input type="password" name="new-password" autocomplete="new-password" required v-model="replacement" :disabled="busy"></label>
      <p class="muted">至少 12 个字符，UTF-8 编码后最多 72 字节。</p>
      <label>确认新密码<input type="password" name="confirm-password" autocomplete="new-password" required v-model="confirm" :disabled="busy"></label>
      <p v-if="passwordError" class="error" role="alert">{{ passwordError }}</p>
      <div><button :disabled="busy">保存新密码</button></div>
    </form>
    <section class="panel">
      <div class="row between">
        <h2>邮箱二次验证</h2>
        <span class="category">{{ enabled ? '已开启' : '未开启' }}</span>
      </div>
      <p v-if="!enabled" class="muted">开启后，登录需要密码和邮箱验证码。请先确认平台已配置 SMTP。</p>
      <p v-if="generated" class="muted">验证成功后，真实邮箱将替换初始账号，用于后续登录。</p>
      <div v-if="!editing" class="row">
        <button type="button" :disabled="busy" @click="configure(true)">{{ enabled ? '关闭二次验证' : '开启二次验证' }}</button>
        <button v-if="!enabled && profile.roles.includes('superadmin')" class="quiet" type="button"
          :disabled="busy" @click="emit('settings')">邮件设置</button>
      </div>
      <form v-else @submit.prevent="factor">
        <template v-if="!challenge">
          <label v-if="generated">登录邮箱<input type="email" name="factor-email" v-model.trim="email" required maxlength="254" :disabled="busy" autocomplete="email"></label>
          <label>验证当前密码<input type="password" name="factor-password" v-model="password" required :disabled="busy" autocomplete="current-password"></label>
        </template>
        <template v-else>
          <p class="muted">验证码已发送至 {{ address }}，5 分钟内有效。</p>
          <label>邮箱验证码<input name="factor-code" v-model.trim="code" required :disabled="busy" pattern="[0-9]{6}" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></label>
        </template>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <div class="row">
          <button :disabled="busy">{{ challenge ? (enabled ? '确认关闭并退出' : '确认开启并退出') : '发送验证码' }}</button>
          <button type="button" class="quiet" :disabled="busy" @click="configure(false)">取消</button>
        </div>
      </form>
    </section>
  </section>
</template>

<style scoped>
.staff-security { max-width: 660px; margin: auto; display: grid; gap: 20px; overflow-wrap: anywhere; }
.panel, form { display: grid; gap: 16px; min-width: 0; }
h2, p { margin: 0; }
</style>
