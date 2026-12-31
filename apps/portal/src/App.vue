<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import AuthPanel from '../../../packages/ui/AuthPanel.vue'
import PasswordInput from '../../../packages/ui/PasswordInput.vue'
import Brand from '../../../packages/ui/Brand.vue'
import { request, message, RequestError } from '../../../packages/ui/http'
import HelpCenter from './HelpCenter.vue'
import AccountSecurity from './AccountSecurity.vue'
import { passwordProblem } from '../../../packages/ui/password'
import Workspace from './Workspace.vue'

type Profile = { email_mfa: boolean; name: string; locale: string; revision: string; email: string; csrf_token: string; session_id: string }
const profile = ref<Profile>()
const booting = ref(true)
const mode = ref<'login' | 'register' | 'recover' | 'verify'>('login')
const guestHelp = ref(false)
const prompts = {
  login: { title: '登录工作台', hint: '管理项目、订阅服务和账单。', action: '登录' },
  register: { title: '创建账户', hint: '验证邮箱后自动创建个人组织和默认项目。', action: '注册并登录' },
  verify: { title: '验证登录', hint: '请输入发送到注册邮箱的六位登录验证码，5 分钟内有效。', action: '验证并登录' },
  recover: { title: '找回密码', hint: '使用注册邮箱接收验证码。重置密码后，所有设备都需要重新登录。', action: '重置密码' }
}
const email = ref('')
const password = ref('')
const code = ref('')
const challenge = ref('')
const error = ref('')
const notice = ref('')
const busy = ref(false)
const emailInput = ref<HTMLInputElement>()

watch([mode, email], () => {
  challenge.value = code.value = notice.value = error.value = ''
}, { flush: 'sync' })
watch(mode, () => { password.value = '' }, { flush: 'sync' })

function clearSession() {
  profile.value = undefined
  history.replaceState(null, '', location.pathname + location.search)
}

function changed(kind: 'password' | 'factor' = 'password') {
  clearSession()
  mode.value = 'login'
  error.value = password.value = ''
  notice.value = kind === 'factor' ? '登录二次验证设置已更新，请重新登录。' : '密码已更新，请使用新密码重新登录。'
}

function expired() {
  clearSession()
  notice.value = ''
  error.value = '登录已失效，请重新登录。'
}

async function me() {
  profile.value = await request<Profile>('/api/v1/me')
}

async function refreshProfile() {
  error.value = ''
  try { await me() }
  catch (err) {
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  }
}

onMounted(async () => {
  try { await me() }
  catch (err) {
    if (!(err instanceof RequestError && err.status === 401)) error.value = message(err)
  } finally { booting.value = false }
})

async function send() {
  if (!emailInput.value?.reportValidity() || busy.value) return
  busy.value = true
  notice.value = error.value = ''
  try {
    const result = await request<{ resource_id: string }>('/api/v1/auth/email-challenges', {
      method: 'POST', body: { email: email.value, purpose: mode.value }
    })
    challenge.value = result.resource_id
    code.value = ''
    notice.value = mode.value === 'recover'
      ? '如果该邮箱对应有效账户，你将收到一封邮件。验证码 5 分钟内有效。'
      : '验证码已发送，请查收邮件。'
  } catch (err) { error.value = message(err) }
  finally { busy.value = false }
}

async function submit() {
  if (busy.value) return
  error.value = notice.value = ''
  const credentials = { email: email.value, password: password.value }
  let created = false
  busy.value = true
  try {
    if (mode.value === 'verify') {
      await request('/api/v1/auth/mfa', {
        method: 'POST', body: { challenge_id: challenge.value, code: code.value }
      })
      mode.value = 'login'
      await me()
      return
    }
    if (mode.value !== 'login') {
      error.value = passwordProblem(password.value)
      if (error.value) return
      if (!challenge.value) {
        error.value = '请先获取邮箱验证码。'
        return
      }
      if (mode.value === 'recover') {
        await request('/api/v1/auth/recoveries', {
          method: 'POST', body: { new_password: password.value, challenge_id: challenge.value, code: code.value }
        })
        changed()
        return
      }
      await request('/api/v1/auth/registrations', {
        method: 'POST', body: { ...credentials, challenge_id: challenge.value, code: code.value }
      })
      created = true
      mode.value = 'login'
    }
    const result = await request<{ status: string; challenge_id?: string }>('/api/v1/auth/sessions', {
      method: 'POST', body: credentials
    })
    password.value = ''
    if (result.status === 'mfa_required' && result.challenge_id) {
      mode.value = 'verify'
      challenge.value = result.challenge_id
      return
    }
    await me()
  } catch (err) {
    error.value = created ? '注册成功，请使用新账户登录。' : message(err)
  } finally { busy.value = false }
}

async function logout() {
  if (!profile.value || busy.value) return
  busy.value = true
  error.value = ''
  try {
    await request('/api/v1/me/sessions/' + profile.value.session_id, {
      method: 'DELETE', csrf: profile.value.csrf_token
    })
    clearSession()
    email.value = ''
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  } finally { busy.value = false }
}
</script>

<template>
  <main class="empty" v-if="booting">正在恢复会话…</main>
  <template v-else-if="!profile && guestHelp">
    <header class="mast"><div class="wrap row between">
      <Brand>客户工作台</Brand>
      <button class="quiet" @click="guestHelp = false">返回登录</button>
    </div></header>
    <HelpCenter/>
  </template>
  <AuthPanel v-else-if="!profile" brand="客户工作台" :title="prompts[mode].title" :hint="prompts[mode].hint">
    <form @submit.prevent="submit">
      <p v-if="mode === 'verify'" class="muted">{{ email }}</p>
      <label v-else>邮箱地址
        <input v-model.trim="email" ref="emailInput" type="email" name="email" required
          autocomplete="username" placeholder="name@example.com" :disabled="busy"/>
      </label>
      <div v-if="mode !== 'verify'">
        <label for="login-password">{{ mode === 'recover' ? '新密码' : '密码' }}</label>
        <PasswordInput :key="mode" id="login-password" name="password" required v-model="password" :disabled="busy"
          :placeholder="mode !== 'login' ? '至少 12 个字符，最多 72 字节' : '输入登录密码'" :autocomplete="mode !== 'login' ? 'new-password' : 'current-password'"/>
      </div>
      <div v-if="mode !== 'login'">
        <label for="code">邮箱验证码</label>
        <div class="row">
          <input id="code" v-model.trim="code" type="text" inputmode="numeric" autocomplete="one-time-code"
            required pattern="[0-9]{6}" maxlength="6" placeholder="6 位数字" :disabled="busy"/>
          <button v-if="mode !== 'verify'" type="button" class="quiet" @click="send" :disabled="busy">{{ challenge ? '重新发送' : '获取验证码' }}</button>
        </div>
      </div>
      <p v-if="notice" role="status" class="notice">{{ notice }}</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <button type="submit" :disabled="busy">{{ busy ? '处理中…' : prompts[mode].action }}</button>
      <div v-if="mode === 'login'" class="row between">
        <button type="button" class="link" @click="mode = 'register'" :disabled="busy">注册新账户</button>
        <button type="button" class="link" @click="password = ''; guestHelp = true" :disabled="busy">知识库</button>
        <button type="button" class="link" @click="mode = 'recover'" :disabled="busy">忘记密码</button>
      </div>
      <button v-else type="button" class="link" @click="mode = 'login'" :disabled="busy">返回登录</button>
    </form>
  </AuthPanel>
  <Workspace v-else :csrf="profile.csrf_token" :email="profile.email" :busy :error @logout="logout" @expired="expired">
    <template #account>
      <AccountSecurity :csrf="profile.csrf_token" :profile="profile" @refresh="refreshProfile" @expired="expired" @changed="changed"/>
    </template>
    <template #help>
      <HelpCenter :csrf="profile.csrf_token" @expired="expired"/>
    </template>
  </Workspace>
</template>
