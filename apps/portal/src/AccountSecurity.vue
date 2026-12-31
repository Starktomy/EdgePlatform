<script setup lang="ts">
import { ref } from 'vue'
import { request, RequestError, message } from '../../../packages/ui/http'
import { collection } from '../../../packages/ui/pager'
import { localTime } from '../../../packages/ui/format'
import ProfileEditor from '../../../packages/ui/ProfileEditor.vue'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { passwordProblem } from '../../../packages/ui/password'

type Session = { id: string; last_seen_at: string; expires_at: string }
const props = defineProps<{ csrf: string; profile: { email_mfa: boolean; name: string; locale: string; revision: string; session_id: string } }>()
const emit = defineEmits<{ expired: []; changed: [kind: 'factor' | 'password']; refresh: [] }>()
const sessions = collection<Session>(() => '/api/v1/me/sessions', () => emit('expired'))
const currentPassword = ref('')
const nextPassword = ref('')
const confirmation = ref('')
const busy = ref(false)
const configuring = ref(false)
const factorPassword = ref('')
const factorCode = ref('')
const challenge = ref('')
const error = ref('')
const feedback = ref('')

function saved() {
  error.value = ''
  feedback.value = '账户资料已保存。'
  emit('refresh')
}

function failed(err: unknown) {
  if (err instanceof RequestError && err.status === 401 && err.code === 'unauthenticated') emit('expired')
  else error.value = !challenge.value && err instanceof RequestError && err.code === 'invalid_credentials'
    ? '当前密码不正确，请重新输入。' : message(err)
}

function configure(open: boolean) {
  configuring.value = open
  challenge.value = factorCode.value = factorPassword.value = error.value = feedback.value = ''
}

async function factor() {
  if (busy.value) return
  busy.value = true
  error.value = feedback.value = ''
  const action = props.profile.email_mfa ? 'disable' : 'enable'
  try {
    if (!challenge.value) {
      const result = await request<{ resource_id: string }>('/api/v1/me/mfa/challenges', {
        method: 'POST', csrf: props.csrf, body: { action, password: factorPassword.value }
      })
      challenge.value = result.resource_id
      return
    }
    await request('/api/v1/me/mfa', {
      method: 'POST', csrf: props.csrf, body: { action, challenge_id: challenge.value, code: factorCode.value }
    })
    emit('changed', 'factor')
  } catch (err) { failed(err) }
  finally {
    factorPassword.value = ''
    busy.value = false
  }
}

async function change() {
  if (busy.value) return
  feedback.value = ''
  error.value = passwordProblem(nextPassword.value)
  if (error.value) return
  if (nextPassword.value !== confirmation.value) { error.value = '两次输入的新密码不一致。'; return }
  if (nextPassword.value === currentPassword.value) { error.value = '新密码应与当前密码不同。'; return }
  busy.value = true
  try {
    await request('/api/v1/me/password-changes', {
      method: 'POST', csrf: props.csrf,
      body: { old_password: currentPassword.value, new_password: nextPassword.value }
    })
    emit('changed', 'password')
  } catch (err) { failed(err) }
  finally {
    currentPassword.value = ''
    busy.value = false
  }
}

async function revoke(id: string) {
  if (busy.value || id === props.profile.session_id) return
  busy.value = true
  error.value = feedback.value = ''
  try {
    await request('/api/v1/me/sessions/' + id, { method: 'DELETE', csrf: props.csrf })
    feedback.value = '已撤销该会话。'
    await sessions.refresh()
  } catch (err) { failed(err) }
  finally { busy.value = false }
}
</script>

<template>
  <section class="account-security">
    <h1>账户安全</h1>
    <p class="muted">修改密码后，所有设备都需要重新登录。我们会向你的邮箱发送安全提醒。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="feedback" class="notice" role="status">{{ feedback }}</p>
    <section class="panel records">
      <h2>账户资料</h2>
      <ProfileEditor path="/api/v1/me" :profile="profile" :csrf="csrf" :disabled="busy"
        @saved="saved" @refresh="emit('refresh')" @expired="emit('expired')"/>
    </section>
    <section class="panel records" aria-label="登录二次验证">
      <div class="row between">
        <h2>邮箱二次验证</h2>
        <span class="category">{{ profile.email_mfa ? '已开启' : '未开启' }}</span>
      </div>
      <p class="muted">开启后，登录需要密码和邮箱验证码。更改此设置会退出所有会话。</p>
      <button v-if="!configuring" type="button" class="quiet" :disabled="busy" @click="configure(true)">
        {{ profile.email_mfa ? '关闭二次验证' : '开启二次验证' }}
      </button>
      <form v-else @submit.prevent="factor">
        <label v-if="!challenge">验证账户密码<input type="password" v-model="factorPassword" required autocomplete="current-password" :disabled="busy"/></label>
        <label v-else>邮箱验证码<input v-model.trim="factorCode" pattern="[0-9]{6}" maxlength="6" inputmode="numeric"
          autocomplete="one-time-code" required :disabled="busy" placeholder="请输入邮件中的六位验证码"/></label>
        <div class="row between">
          <button class="quiet" type="button" :disabled="busy" @click="configure(false)">取消</button>
          <button :disabled="busy">{{ challenge ? (profile.email_mfa ? '确认关闭并退出' : '确认开启并退出') : '发送验证码' }}</button>
        </div>
      </form>
    </section>
    <form class="panel records" @submit.prevent="change">
      <h2>修改密码</h2>
      <label>当前密码<input type="password" v-model="currentPassword" autocomplete="current-password" required :disabled="busy"/></label>
      <label>新密码<input type="password" v-model="nextPassword" autocomplete="new-password" placeholder="至少 12 个字符，最多 72 字节" required :disabled="busy"/></label>
      <label>确认新密码<input type="password" v-model="confirmation" autocomplete="new-password" required :disabled="busy"/></label>
      <button type="submit" :disabled="busy">修改密码并退出</button>
    </form>
    <RecordsPanel title="登录会话" name="会话" :list="sessions">
      <table>
        <thead><tr><th>会话标识</th><th>最近活跃</th><th>到期时间</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="row in sessions.items" :key="row.id">
            <td data-label="会话标识"><code>{{ row.id.slice(0, 10) }}</code></td>
            <td data-label="最近活跃">{{ localTime(row.last_seen_at) }}</td>
            <td data-label="到期时间">{{ localTime(row.expires_at) }}</td>
            <td data-label="操作">
              <strong v-if="row.id === profile.session_id" class="category">当前会话</strong>
              <button v-else class="quiet" :disabled="busy" @click="revoke(row.id)">撤销会话</button>
            </td>
          </tr>
        </tbody>
      </table>
    </RecordsPanel>
  </section>
</template>

<style scoped>
form.records { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 225px), 1fr)); align-items: end; gap: 18px; }
section > form, section > button { margin-top: 14px; }
section > form { display: grid; gap: 14px; max-width: 420px; }
form h2 { grid-column: 1 / -1; }
</style>
