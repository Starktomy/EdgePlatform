<script setup lang="ts">
import { onScopeDispose, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'
import { cdnBase as base, type Certificate } from './cdn'

const props = defineProps<{ csrf: string; disabled?: boolean }>()
const emit = defineEmits<{ created: [cert: Certificate]; expired: [] }>()
const controller = new AbortController()
const { signal } = controller
onScopeDispose(() => controller.abort())
const busy = ref(false)
const error = ref('')
const certificateLabel = ref('')
const certificateSHA = ref('')
const certificateNotBefore = ref(localInput(new Date()))
const certificateNotAfter = ref(localInput(new Date(Date.now() + 365 * 24 * 60 * 60 * 1000)))
function localInput(date: Date) {
  const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
  return shifted.toISOString().slice(0, 16)
}
async function createCertificate() {
  if (busy.value || props.disabled) return
  error.value = ''
  const sha = certificateSHA.value.trim().toLowerCase()
  const before = new Date(certificateNotBefore.value)
  const after = new Date(certificateNotAfter.value)
  if (!/^[a-f0-9]{64}$/.test(sha)) {
    error.value = '证书指纹必须是 64 位小写十六进制 SHA-256。'
    return
  }
  if (!Number.isFinite(before.getTime()) || !Number.isFinite(after.getTime()) || before >= after || after <= new Date()) {
    error.value = '请填写正确的证书生效时间和晚于当前时间的失效时间。'
    return
  }
  busy.value = true
  try {
    const created = await request<Certificate>(base + '/certificates', {
      method: 'POST', csrf: props.csrf, signal, key: crypto.randomUUID(),
      body: { sha256: sha, label: certificateLabel.value.trim(), not_before: before.toISOString(), not_after: after.toISOString() }
    })
    if (!signal.aborted) {
      certificateSHA.value = certificateLabel.value = ''
      emit('created', created)
    }
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = message(err)
  } finally {
    if (!signal.aborted) busy.value = false
  }
}

</script>

<template>
  <form class="ops-fields" @submit.prevent="createCertificate">
    <label>SHA-256 指纹<input v-model.trim="certificateSHA" name="certificate_sha256" required maxlength="64" pattern="[a-fA-F0-9]{64}" placeholder="64 位十六进制" :disabled="disabled || busy"/></label>
    <label>标签<input v-model.trim="certificateLabel" name="certificate_label" maxlength="256" placeholder="例如 主站证书" :disabled="disabled || busy"/></label>
    <label>生效时间<input v-model="certificateNotBefore" name="certificate_not_before" type="datetime-local" required :disabled="disabled || busy"/></label>
    <label>失效时间<input v-model="certificateNotAfter" name="certificate_not_after" type="datetime-local" required :disabled="disabled || busy"/></label>
    <button type="submit" :disabled="disabled || busy || !certificateSHA">登记证书指纹</button>
  </form>
  <p v-if="error" role="alert" class="error">{{ error }}</p>
</template>
