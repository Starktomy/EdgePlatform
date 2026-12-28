<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import AuthPanel from '../../../packages/ui/AuthPanel.vue'
import Brand from '../../../packages/ui/Brand.vue'
import { request, message, RequestError } from '../../../packages/ui/http'
import Workspace from './Workspace.vue'

type Profile = { email: string; csrf_token: string; session_id: string }
const profile = ref<Profile>()
const booting = ref(true)
const register = ref(false)
const email = ref('')
const password = ref('')
const code = ref('')
const challenge = ref('')
const error = ref('')
const notice = ref('')
const busy = ref(false)
const emailInput = ref<HTMLInputElement>()

watch([register, email], () => {
  challenge.value = code.value = notice.value = error.value = ''
})
watch(register, () => { password.value = '' })

function expired() {
  profile.value = undefined
  register.value = false
  notice.value = ''
  error.value = '登录已失效，请重新登录。'
}

async function me() {
  profile.value = await request<Profile>('/api/v1/me')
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
  notice.value = error.value = code.value = challenge.value = ''
  try {
    const result = await request<{ resource_id: string }>('/api/v1/auth/email-challenges', {
      method: 'POST', body: { email: email.value, purpose: 'register' }
    })
    challenge.value = result.resource_id
    notice.value = '验证码已发送，请查收邮件。'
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
    if (register.value) {
      const length = new TextEncoder().encode(password.value).byteLength
      if (Array.from(password.value).length < 12 || length > 72) {
        error.value = '密码至少 12 个字符，UTF-8 编码后最多 72 字节。'
        return
      }
      if (!challenge.value) {
        error.value = '请先获取邮箱验证码。'
        return
      }
      await request('/api/v1/auth/registrations', {
        method: 'POST', body: { ...credentials, challenge_id: challenge.value, code: code.value }
      })
      created = true
      register.value = false
    }
    await request('/api/v1/auth/sessions', { method: 'POST', body: credentials })
    password.value = ''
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
    profile.value = undefined
    email.value = ''
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  } finally { busy.value = false }
}
</script>

<template>
  <main class="empty" v-if="booting">正在恢复会话…</main>
  <AuthPanel v-else-if="!profile" brand="客户工作台" :title="register ? '创建账户' : '登录工作台'"
    :hint="register ? '验证邮箱后自动创建个人组织和默认项目。' : '为项目选购服务，查看报价与订单。'">
    <form @submit.prevent="submit">
      <label>邮箱地址
        <input v-model.trim="email" ref="emailInput" type="email" name="email" required
          autocomplete="username" placeholder="name@example.com" :disabled="busy"/>
      </label>
      <label>密码
        <input type="password" name="password" required v-model="password" :disabled="busy"
          :placeholder="register ? '至少 12 个字符，最多 72 字节' : '输入登录密码'" :autocomplete="register ? 'new-password' : 'current-password'"/>
      </label>
      <div v-if="register">
        <label for="code">邮箱验证码</label>
        <div class="row">
          <input id="code" v-model.trim="code" type="text" inputmode="numeric" autocomplete="one-time-code"
            required pattern="[0-9]{6}" maxlength="6" placeholder="6 位数字" :disabled="busy"/>
          <button type="button" class="quiet" @click="send" :disabled="busy">{{ challenge ? '重新发送' : '获取验证码' }}</button>
        </div>
      </div>
      <p v-if="notice" role="status" class="notice">{{ notice }}</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <button type="submit" :disabled="busy">{{ busy ? '处理中…' : register ? '注册并登录' : '登录' }}</button>
      <button type="button" class="link" @click="register = !register" :disabled="busy">{{ register ? '已有账户，返回登录' : '注册新账户' }}</button>
    </form>
  </AuthPanel>
  <template v-else>
    <header class="mast"><div class="wrap between row">
      <Brand>客户工作台</Brand>
      <div class="row account">
        <span>{{ profile.email }}</span>
        <button class="quiet" :disabled="busy" @click="logout">退出登录</button>
      </div>
    </div></header>
    <p v-if="error" class="error wrap" role="alert">{{ error }}</p>
    <Workspace :csrf="profile.csrf_token" @expired="expired"/>
  </template>
</template>
