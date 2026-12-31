<script setup lang="ts">
import { maintenanceSummary, type Impact, type Resources } from './machineResources'
import { computed, ref } from 'vue'
import { message, request, RequestError } from '../../../packages/ui/http'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { collection } from '../../../packages/ui/pager'

type Node = { id: string; name: string; lifecycle: string; fault_domain: string; revision: string }
type Deployment = { id: string; module: string; desired_revision: string; active_revision: string; state: string }
type Batch = 'drain' | 'undrain'
const props = defineProps<{ csrf: string; base: string; signal: AbortSignal; selection: Node[] }>()
const emit = defineEmits<{ expired: []; changed: [notice: string] }>()
const moduleNames: Record<string, string> = { cdn: 'CDN', proxy: '代理', routing: '路由' }
const states: Record<string, string> = { active: '已激活', failed: '失败', preparing: '准备中', degraded: '降级', draining: '排空中' }
const target = ref<Node>()
const modal = ref<HTMLDialogElement>()
const mode = ref<'edit' | 'deployments' | Batch>('edit')
const deployments = collection<Deployment>(() => mode.value === 'deployments' && target.value
  ? props.base + '/' + target.value.id + '/deployments' : '', () => emit('expired'))
const name = ref('')
const domain = ref('')
const error = ref('')
const busy = ref(false)
const batch = ref<Node[]>([])
const results = ref<{ id: string; name: string; ok: boolean; detail: string }[]>([])
const batchLabel = computed(() => mode.value === 'drain' ? '批量排空' : '批量恢复调度')
const drainable = computed(() => props.selection.filter(node => ['online', 'unknown'].includes(node.lifecycle)))
const resumable = computed(() => props.selection.filter(node => node.lifecycle === 'draining'))

const preview = ref<Record<string, Impact>>({})
const checking = ref(false)
let current = 0
async function loadImpact(nodes: Node[], epoch: number) {
  checking.value = true
  try {
    for (const node of nodes) {
      const v = await request<Resources>(props.base + '/' + node.id + '/resources', { signal: props.signal })
      if (epoch !== current) return
      preview.value[node.id] = v.impact
    }
  } catch (err) {
    if (epoch !== current || props.signal.aborted) return
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = '无法核对维护影响，' + message(err)
  } finally { if (epoch === current) checking.value = false }
}
function show(action: typeof mode.value, node?: Node) {
  mode.value = action
  target.value = node
  name.value = node?.name ?? ''
  domain.value = node?.fault_domain ?? ''
  error.value = ''
  results.value = []
  batch.value = node ? [node] : action === 'drain' ? drainable.value : resumable.value
  current++
  checking.value = false
  preview.value = {}
  if (action === 'drain') void loadImpact(batch.value, current)
  modal.value?.showModal()
}
defineExpose({ show })
async function save() {
  const node = target.value
  if (busy.value || !node) return
  busy.value = true
  error.value = ''
  try {
    await request(props.base + '/' + node.id, { method: 'PATCH', csrf: props.csrf, signal: props.signal,
      ifMatch: '"' + node.revision + '"', body: { name: name.value, fault_domain: domain.value } })
    modal.value?.close()
    emit('changed', '已更新节点 ' + name.value + '。')
  } catch (err) {
    if (err instanceof RequestError && err.status === 401) emit('expired')
    else error.value = err instanceof RequestError && err.status === 409 ? '名称重复、节点已撤销或该故障域正在用于 CDN 部署。' : message(err)
  } finally { busy.value = false }
}

async function execute() {
  if (checking.value || busy.value || error.value || results.value.length || !batch.value.length) return
  busy.value = true
  // Serialize state changes. Keep per-machine outcomes if one target changes state.
  try {
    for (const node of batch.value) {
      if (props.signal.aborted) return
      try {
        const outcome = await request<{ status: string }>(props.base + '/' + node.id + '/' + mode.value,
          { method: 'POST', csrf: props.csrf, signal: props.signal, body: mode.value === 'drain' ? { confirmation: preview.value[node.id]?.confirmation } : {} })
        const detail = mode.value === 'drain' ? '已暂停新调度' : outcome.status === 'online' ? '已恢复调度' : '等待重连'
        results.value.push({ id: node.id, name: node.name, ok: true, detail })
      } catch (err) {
        if (props.signal.aborted) return
        if (err instanceof RequestError && err.status === 401) { emit('expired'); return }
        results.value.push({ id: node.id, name: node.name, ok: false, detail: err instanceof RequestError && err.status === 412 ? '影响范围已变化，请重新预览。' : message(err) })
        if (err instanceof RequestError && err.status === 403) break
      }
    }
    const count = results.value.filter(item => item.ok).length
    emit('changed', batchLabel.value + '成功 ' + count + ' 台，共 ' + batch.value.length + ' 台。')
  } finally { busy.value = false }
}
</script>

<template>
  <button type="button" class="quiet" :disabled="!drainable.length" @click="show('drain')">批量排空 ({{ drainable.length }})</button>
  <button type="button" class="quiet" :disabled="!resumable.length" @click="show('undrain')">批量恢复 ({{ resumable.length }})</button>
  <dialog class="ops-dialog" ref="modal" @cancel.prevent="!busy && modal?.close()" @close="target = undefined" aria-labelledby="machine-action">
    <template v-if="mode === 'deployments'">
      <h2 id="machine-action">{{ target?.name }} · 部署状态</h2>
      <RecordsPanel :list="deployments" title="当前部署" name="部署">
        <table class="ops-table">
          <thead><tr><th>模块</th><th>期望 / 生效版本</th><th>状态</th></tr></thead>
          <tbody><tr v-for="d in deployments.items" :key="d.id">
            <td data-label="模块">{{ moduleNames[d.module] || d.module }}</td>
            <td data-label="期望 / 生效">{{ d.desired_revision }} / {{ d.active_revision }}</td>
            <td data-label="状态"><span :class="['tag', d.state]">{{ states[d.state] || d.state }}</span></td>
          </tr></tbody>
        </table>
      </RecordsPanel>
      <div class="row"><button class="quiet" @click="modal?.close()">关闭</button></div>
    </template>
    <form v-else-if="mode === 'edit'" @submit.prevent="save">
      <h2 id="machine-action">编辑节点</h2>
      <p><code>{{ target?.id }}</code></p>
      <label>节点名称<input name="edit_name" v-model.trim="name" maxlength="96" :disabled="busy" required/></label>
      <label>故障域<input name="edit_domain" v-model.trim="domain" maxlength="96" :disabled="busy" required/></label>
      <p class="muted">已部署 CDN 站点的节点只能修改名称。故障域变更会影响区域调度。</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <div class="row between">
        <button class="quiet" type="button" :disabled="busy" @click="modal?.close()">取消</button>
        <button :disabled="busy || !name || !domain || (name === target?.name && domain === target?.fault_domain)">保存节点</button>
      </div>
    </form>
    <template v-else>
      <h2 id="machine-action">{{ batchLabel }} · {{ batch.length }} 台</h2>
      <p class="muted">{{ mode === 'drain' ? '以下节点将停止接收新调度。' : '以下节点会退出排空，离线节点需等待重连。' }}</p>
      <p v-if="checking" class="muted" role="status">正在核对业务依赖…</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
      <ul v-if="!results.length && !busy">
        <li v-for="node in batch" :key="node.id"><b>{{ node.name }} · {{ node.fault_domain }}</b>
          <p v-if="preview[node.id]" class="muted">{{ maintenanceSummary(preview[node.id]).join(' · ') }}</p>
        </li>
      </ul>
      <div v-else aria-live="polite">
        <p>已处理 {{ results.length }} / {{ batch.length }}</p>
        <p v-for="r in results" :key="r.id" :class="r.ok ? 'notice' : 'error'">{{ r.name }} · {{ r.detail }}</p>
      </div>
      <p v-if="mode === 'drain' && !results.length && !checking && !error" class="muted">请先确认替代容量。暂停调度不会自动迁移存量连接、撤销路由或解绑地址。每台机器执行前会重新核对依赖。</p>
      <div class="row between">
        <button class="quiet" :disabled="busy" @click="modal?.close()">{{ results.length ? '关闭' : '取消' }}</button>
        <button v-if="!results.length" :disabled="busy || checking || !!error" @click="execute">确认{{ batchLabel }}</button>
      </div>
    </template>
  </dialog>
</template>
