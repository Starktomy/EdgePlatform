<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import AuthPanel from '../../../packages/ui/AuthPanel.vue'
import Brand from '../../../packages/ui/Brand.vue'
import OrderTable from '../../../packages/ui/OrderTable.vue'
import { request, message, RequestError, type Page } from '../../../packages/ui/http'
import { type Order } from '../../../packages/ui/format'
import { pager } from '../../../packages/ui/pager'

type Profile = { email: string; csrf_token: string; session_id: string; roles: string[] }
const profile = ref<Profile>()
const canReadOrders = computed(() => profile.value?.roles.includes('finance'))
const booting = ref(true)
const email = ref('')
const password = ref('')
const code = ref('')
const challenge = ref('')
const error = ref('')
const busy = ref(false)
const base = '/api/v1/admin'
const { resetPage, items, loading, error: loadError, hasPrevious, hasNext, page, refresh, next, previous } =
  pager<Order>((cursor, signal) => request<Page<Order>>(base + '/orders' +
    (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''), { signal }), expired)

function expired() {
  profile.value = undefined
  resetPage()
  error.value = '登录已失效，请重新登录。'
}

async function restore() {
  profile.value = await request<Profile>(base + '/me')
  if (canReadOrders.value) await refresh()
}

onMounted(async () => {
  try { await restore() }
  catch (err) {
    if (!(err instanceof RequestError && err.status === 401)) error.value = message(err)
  } finally { booting.value = false }
})

function reset() {
  code.value = challenge.value = password.value = error.value = ''
}

async function submit() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (!challenge.value) {
      const login = await request<{ status: string; challenge_id?: string }>(base + '/auth/sessions', {
        method: 'POST', body: { email: email.value, password: password.value }
      })
      if (login.status !== 'mfa_required' || !login.challenge_id) {
        error.value = '未获得二次验证请求，请重新登录。'
        return
      }
      password.value = ''
      challenge.value = login.challenge_id
      return
    }
    await request(base + '/auth/mfa', {
      method: 'POST', body: { challenge_id: challenge.value, code: code.value }
    })
    reset()
    await restore()
  } catch (err) { error.value = message(err) }
  finally { busy.value = false }
}

async function logout() {
  if (!profile.value || busy.value) return
  busy.value = true
  error.value = ''
  try {
    await request(base + '/auth/sessions/' + profile.value.session_id, {
      method: 'DELETE', csrf: profile.value.csrf_token
    })
    profile.value = undefined
    email.value = ''
    resetPage()
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  } finally { busy.value = false }
}
</script>

<template>
  <main class="empty" v-if="booting">正在恢复会话…</main>
  <AuthPanel v-else-if="!profile" brand="运营控制台" :title="challenge ? '验证登录' : '员工登录'"
    :hint="challenge ? '请输入发送至 ' + email + ' 的验证码。' : '使用员工账户登录，随后完成邮箱二次验证。'">
    <form @submit.prevent="submit">
      <template v-if="!challenge">
        <label>员工邮箱
          <input type="email" name="email" v-model.trim="email" required :disabled="busy"
            autocomplete="username" placeholder="name@example.com"/>
        </label>
        <label>密码
          <input type="password" name="password" v-model="password" required :disabled="busy"
            autocomplete="current-password" placeholder="输入登录密码"/>
        </label>
      </template>
      <label v-else>邮箱验证码
        <input v-model.trim="code" name="code" inputmode="numeric" autocomplete="one-time-code"
          required pattern="[0-9]{6}" maxlength="6" placeholder="6 位数字" :disabled="busy"/>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button type="submit" :disabled="busy">{{ busy ? '处理中…' : challenge ? '验证并登录' : '登录' }}</button>
      <button v-if="challenge" type="button" class="link" @click="reset" :disabled="busy">返回登录</button>
    </form>
  </AuthPanel>
  <template v-else>
    <header class="mast"><div class="wrap between row">
      <Brand>运营控制台</Brand>
      <div class="row account">
        <span>{{ profile.email }}</span>
        <button class="quiet" @click="logout" :disabled="busy || loading">退出登录</button>
      </div>
    </div></header>
    <main class="wrap dashboard">
      <template v-if="canReadOrders">
        <div class="eyebrow">财务管理</div>
        <h1>平台订单</h1>
        <p class="muted">查看各项目提交的订单、应付金额与处理状态。</p>
      </template>
      <template v-else>
        <h1>运营控制台</h1>
        <p class="muted">当前账户没有平台订单查看权限。</p>
      </template>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <OrderTable v-if="canReadOrders" :items :loading :hasPrevious :hasNext :page :error="loadError"
        @next="next" @previous="previous" @refresh="refresh"/>
    </main>
  </template>
</template>
