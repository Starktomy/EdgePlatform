<script setup lang="ts">
import { ref, watch } from 'vue'
import Icon from './Icon.vue'

defineOptions({ inheritAttrs: false })
const props = defineProps<{ disabled?: boolean }>()
const value = defineModel<string>({ required: true })
const visible = ref(false)
watch([value, () => props.disabled], ([password, disabled]) => {
  if (!password || disabled) visible.value = false
})
</script>

<template>
  <span class="password-input">
    <input v-bind="$attrs" :disabled :type="visible ? 'text' : 'password'" v-model="value" data-sensitive/>
    <button type="button" :disabled class="icon-button" :aria-label="visible ? '隐藏密码' : '显示密码'"
      :aria-pressed="visible" @click="visible = !visible"><Icon :name="visible ? 'hide' : 'eye'"/></button>
  </span>
</template>

<style scoped>
.password-input { position: relative; display: block; }
input { padding-right: 43px; }
button { position: absolute; right: 2px; top: 50%; transform: translateY(-50%); }
</style>
