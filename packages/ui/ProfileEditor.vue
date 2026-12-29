<script setup lang="ts">
import { ref, watch } from 'vue'
import { request, message, RequestError } from './http'

const props = defineProps<{
  path: string
  profile: { name: string; locale: string; revision: string }
  csrf: string
  disabled?: boolean
}>()
const emit = defineEmits<{ expired: []; saved: []; refresh: [] }>()
const name = ref('')
const locale = ref('')
const saving = ref(false)
const error = ref('')
const stale = ref(false)

watch(() => props.profile, current => {
  name.value = current.name
  locale.value = current.locale
  error.value = ''
  stale.value = false
}, { immediate: true })

async function save() {
  if (saving.value || stale.value || props.disabled) return
  error.value = ''
  saving.value = true
  try {
    await request(props.path, {
      method: 'PATCH', csrf: props.csrf, ifMatch: '"' + props.profile.revision + '"',
      body: { name: name.value, locale: locale.value }
    })
    emit('saved')
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else {
      stale.value = err instanceof RequestError && err.status === 412
      error.value = message(err)
    }
  } finally { saving.value = false }
}
</script>

<template>
  <form class="identity-form" @submit.prevent="save">
    <label>显示名称<input v-model.trim="name" maxlength="96" required :disabled="disabled || saving"/></label>
    <label>首选语言<select v-model="locale" :disabled="disabled || saving">
      <option value="zh-CN">简体中文</option><option value="en">English</option>
    </select></label>
    <button v-if="stale" type="button" class="quiet" @click="emit('refresh')">重新加载资料</button>
    <button v-else type="submit" :disabled="disabled || saving || !name || (name === profile.name && locale === profile.locale)">保存资料</button>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
  </form>
</template>

<style scoped>
.identity-form { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); gap: 16px; align-items: end; margin-top: 16px; }
.error { grid-column: 1 / -1; }
</style>
