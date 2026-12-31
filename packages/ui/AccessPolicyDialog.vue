<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import { message, request, RequestError } from './http'
import { bitsToMegabits, megabitsToBits, policySummary, type AccountAccessPolicy } from './proxyPolicy'

const props = defineProps<{ csrf: string; path: string; policy: AccountAccessPolicy; label?: string }>()
const emit = defineEmits<{ saved: [policy: AccountAccessPolicy]; refresh: []; expired: [] }>()
const titleId = useId()
const dialog = ref<HTMLDialogElement>()
const connections = ref('')
const devices = ref('')
const rate = ref('')
const sources = ref('')
const busy = ref(false)
const error = ref('')
let retry: { signature: string; key: string } | undefined
let openedRevision = '0'
const restricted = computed(() => policySummary(props.policy) !== '未设置额外限制')

function open() {
  connections.value = props.policy.max_connections ? String(props.policy.max_connections) : ''
  devices.value = props.policy.max_devices ? String(props.policy.max_devices) : ''
  rate.value = bitsToMegabits(props.policy.rate_bps)
  sources.value = props.policy.sources.join('\n')
  openedRevision = props.policy.revision
  error.value = ''
  retry = undefined
  dialog.value?.showModal()
}
function close() {
  if (!busy.value) dialog.value?.close()
}
function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else if (err instanceof RequestError && err.status === 412) {
    error.value = '访问限制已被更新，请关闭后刷新账号再设置。'
    emit('refresh')
  } else error.value = message(err)
}
function limit(value: string): number | undefined {
  if (!value) return 0
  if (!/^\d{1,10}$/.test(value)) return undefined
  const parsed = Number(value)
  return parsed <= 4294967295 ? parsed : undefined
}
async function save() {
  if (busy.value) return
  const maxConnections = limit(connections.value)
  const maxDevices = limit(devices.value)
  const rateBps = megabitsToBits(rate.value)
  const list = sources.value.split(/\r?\n/).map(item => item.trim()).filter(Boolean)
  if (maxConnections === undefined || maxDevices === undefined || rateBps === undefined || list.length > 256) {
    error.value = '数量应为非负整数，限速最多保留六位小数，来源网段最多 256 个。'
    return
  }
  const body = { max_connections: maxConnections, max_devices: maxDevices, rate_bps: rateBps, sources: list }
  const signature = JSON.stringify([props.path, openedRevision, body])
  if (retry?.signature !== signature) retry = { signature, key: crypto.randomUUID() }
  busy.value = true
  error.value = ''
  try {
    const saved = await request<AccountAccessPolicy>(props.path, {
      method: 'PUT', body, csrf: props.csrf, key: retry.key,
      ifMatch: '"' + openedRevision + '"'
    })
    retry = undefined
    dialog.value?.close()
    emit('saved', saved)
    emit('refresh')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}
</script>

<template>
  <button type="button" class="quiet policy-trigger" @click="open"
    :aria-label="(label ?? '账号') + ' 访问限制'" :title="policySummary(policy)">
    {{ restricted ? '访问限制 · 已设置' : '访问限制' }}</button>
  <dialog ref="dialog" class="policy-dialog" :aria-labelledby="titleId" @cancel.prevent="close">
    <form @submit.prevent="save">
      <h2 :id="titleId">{{ label ?? '账号' }} · 访问限制</h2>
      <p class="muted">当前：{{ policySummary(policy) }}。只会在已有授权内收紧访问，留空或填 0 表示不额外限制。</p>
      <label>并发连接上限<input type="number" inputmode="numeric" min="0" max="4294967295" step="1"
        v-model.trim="connections" placeholder="不限" :disabled="busy"/></label>
      <label>活跃来源 IP 上限<input type="number" inputmode="numeric" min="0" max="4294967295" step="1"
        v-model.trim="devices" placeholder="不限" :disabled="busy"/></label>
      <label>单连接限速（Mbps）<input type="text" inputmode="decimal" maxlength="17" v-model.trim="rate"
        placeholder="不限，如 12.5" :disabled="busy"/></label>
      <label>允许的来源网段（每行一个 CIDR）<textarea rows="3" maxlength="8192" v-model="sources"
        placeholder="203.0.113.0/24" :disabled="busy"></textarea></label>
      <p class="muted">来源网段同时支持 IPv4 和 IPv6。设置后新连接需要从列出的网段接入。</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="row between actions">
        <button type="button" class="quiet" :disabled="busy" @click="close">取消</button>
        <button :disabled="busy">{{ busy ? '保存中…' : '保存访问限制' }}</button>
      </div>
    </form>
  </dialog>
</template>

<style scoped>
.policy-trigger { padding-inline: 11px; }
.policy-dialog { border: 0; padding: 24px; border-radius: var(--radius); width: min(480px, 92vw); color: var(--ink); }
.policy-dialog::backdrop { background: var(--overlay); }
.policy-dialog form { display: grid; gap: 13px; }
.policy-dialog h2 { line-height: 1.3; }
.policy-dialog p { margin: 0; }
.policy-dialog label { min-width: 0; }
.policy-dialog textarea { font: inherit; font-weight: 400; resize: vertical; min-height: 88px;
  border: 1px solid var(--input); border-radius: 8px; padding: 10px 13px; }
.policy-dialog .actions { margin-top: 8px; }
</style>
