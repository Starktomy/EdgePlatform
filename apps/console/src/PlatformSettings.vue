<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'

type SMTP = { address: string; from: string; username: string; configured: boolean; revision: number; updated_at: string }
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const data = ref<SMTP>()
const address = ref(''), from = ref(''), username = ref(''), password = ref('')
const busy = ref(false), error = ref(''), notice = ref('')

function fail(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

async function load() {
  busy.value = true; error.value = ''
  try {
    data.value = await request<SMTP>('/api/v1/admin/settings/smtp')
    address.value = data.value.address
    from.value = data.value.from
    username.value = data.value.username
    password.value = ''
  } catch (err) { fail(err) }
  finally { busy.value = false }
}

async function save() {
  if (!data.value || busy.value) return
  busy.value = true; error.value = ''; notice.value = ''
  try {
    data.value = await request<SMTP>('/api/v1/admin/settings/smtp', {
      method: 'PUT', csrf: props.csrf, ifMatch: `"${data.value.revision}"`,
      body: { address: address.value.trim(), from: from.value.trim(), username: username.value.trim(), password: password.value }
    })
    password.value = ''
    notice.value = 'SMTP 设置已保存，所有控制副本会自动刷新。'
  } catch (err) {
    if (err instanceof RequestError && err.status === 412) await load()
    fail(err)
  } finally { busy.value = false }
}

onMounted(() => { void load() })
</script>

<template>
  <section class="settings">
    <header><div><div class="eyebrow">平台设置</div><h1>邮件与通知</h1></div>
      <button class="quiet" :disabled="busy" @click="load">刷新</button>
    </header>
    <p class="muted">SMTP 凭据由控制面加密保存，不会返回密码。修改后各 EdgeAPI 副本自动加载新配置。</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" role="status">{{ notice }}</p>
    <form v-if="data" class="panel form-grid" @submit.prevent="save">
      <label>SMTP 地址
        <input v-model.trim="address" required maxlength="512" placeholder="smtp.example.net:465" :disabled="busy">
      </label>
      <label>发件邮箱
        <input v-model.trim="from" required maxlength="254" type="email" placeholder="accounts@example.net" :disabled="busy">
      </label>
      <label>SMTP 用户名（留空表示不认证）
        <input v-model.trim="username" maxlength="254" autocomplete="off" :disabled="busy">
      </label>
      <label>SMTP 密码或授权码（地址和用户名不变时可留空）
        <input v-model="password" type="password" maxlength="512" autocomplete="new-password"
          :required="!!username && (address !== data.address || username !== data.username)" :disabled="busy">
      </label>
      <div class="buttons"><span class="muted">当前版本 {{ data.revision }} · {{ data.configured ? '已配置' : '未配置' }}</span>
        <button :disabled="busy">{{ busy ? '保存中…' : '保存 SMTP 设置' }}</button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.settings{display:grid;gap:20px;max-width:760px}.panel{background:white;border:1px solid #dae3ec;border-radius:14px;padding:20px}.form-grid{display:grid;gap:16px}.buttons{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}h1{margin:0}
</style>
