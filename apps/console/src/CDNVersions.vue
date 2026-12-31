<script setup lang="ts">
import { computed, onScopeDispose, ref } from 'vue'
import { request } from '../../../packages/ui/http'
import { localTime } from '../../../packages/ui/format'
import RecordsPanel from '../../../packages/ui/RecordsPanel.vue'
import { collection } from '../../../packages/ui/pager'
import { siteActions, type Site } from './cdn'

type Version = { revision: string; state: string; digest: string }
type Deployment = { site_revision: string; state: string; release_revision?: string; error_code?: string; expires_at?: string }
const props = defineProps<{ site: Site; csrf: string }>()
const emit = defineEmits<{ expired: []; changed: [notice: string] }>()
const expired = () => emit('expired')
const { base, signal, busy, error, write, failure } = siteActions(props.site, props.csrf, expired)
const versions = collection<Version>(() => base + '/versions', expired)
const status = ref<Deployment>()
const checking = ref(false)
const modal = ref<HTMLDialogElement>()
const target = ref<Version>()
const reviewedRevision = ref('')
const rollback = computed(() => target.value?.revision !== reviewedRevision.value)
const states: Record<string,string> = { not_placed: '尚未部署', pending: '待发布或等待回执', verified: '已验证', expired: '已过期', failed: '部署失败', disabled: '已停用' }
const jobStates: Record<string,string> = { running: '等待回执', completed: '已完成', failed: '失败', queued: '排队中' }

async function check() {
  if (checking.value) return
  checking.value = true
  try {
    status.value = await request<Deployment>(base + '/deployment', { signal })
  } catch (err) { failure(err) }
  finally { checking.value = false }
}
void check()
const timer = window.setInterval(() => {
  if (!document.hidden && !busy.value && status.value?.state === 'pending') void check()
}, 8000)
onScopeDispose(() => clearInterval(timer))
function review(row: Version) {
  reviewedRevision.value = props.site.revision
  target.value = row
  error.value = ''
  modal.value?.showModal()
}
async function run() {
  if (!target.value || busy.value) return
  const { revision, digest } = target.value
  const reverting = rollback.value
  const result = await write<{ id: string; state: string }>(reverting ? '/rollbacks' : '/releases', 'POST',
    reverting ? { target_revision: revision } : { revision, digest }, reverting ? '"' + reviewedRevision.value + '"' : undefined)
  if (!result) return
  modal.value?.close()
  emit('changed', (reverting ? '回滚' : '发布') + '任务 ' + result.id + ' · ' + (jobStates[result.state] ?? result.state))
  await Promise.all([versions.refresh(), check()])
}
</script>

<template>
  <section class="panel records">
    <div class="row between"><h2>站点部署状态</h2>
      <button class="quiet" :disabled="checking || busy" @click="error = ''; check()">检查部署</button></div>
    <p v-if="status"><span class="tag">{{ states[status.state] ?? status.state }}</span> · 当前配置 v{{ status.site_revision }}
      <template v-if="status.release_revision"> · 节点发布 v{{ status.release_revision }}</template>
      <template v-if="status.expires_at"> · 到期于 {{ localTime(status.expires_at) }}</template></p>
    <p v-if="status?.error_code" class="error">{{ status.error_code }}</p>
    <p v-if="status?.state === 'not_placed'" class="muted">请先在“节点部署”选择节点和证书并完成首次整机发布。</p>
    <p v-if="error && !target" role="alert" class="error">{{ error }}</p>
  </section>
  <RecordsPanel :list="versions" title="配置版本" name="版本">
    <template #notice><p class="muted">发布当前版本会更新该站点的所有副本。回滚会根据历史快照生成新版本并发布。</p></template>
    <table class="ops-table">
      <thead><tr><th>版本号</th><th>配置摘要</th><th>操作</th></tr></thead>
      <tbody><tr v-for="row in versions.items" :key="row.revision">
        <td data-label="版本号"><b>v{{ row.revision }}</b> <span v-if="row.revision === site.revision" class="tag">当前配置</span></td>
        <td data-label="配置摘要"><code>{{ row.digest }}</code></td>
        <td data-label="操作"><button class="quiet" :disabled="busy || status?.state === 'not_placed' || status?.site_revision !== site.revision"
          @click="review(row)">{{ row.revision === site.revision ? '发布此版本' : '回滚至此版本' }}</button></td>
      </tr></tbody>
    </table>
  </RecordsPanel>
  <dialog ref="modal" class="ops-dialog" aria-labelledby="release-title" @cancel.prevent="!busy && modal?.close()" @close="target = undefined">
    <h2 id="release-title">{{ rollback ? '回滚并发布' : '发布当前配置' }}</h2>
    <p>{{ site.domain || site.id }} · v{{ target?.revision }}</p>
    <p v-if="rollback" class="muted">当前为 v{{ reviewedRevision }}。这会恢复历史源站、域名及防护设置，并向所有部署副本发布新版本。</p>
    <p v-else class="muted">本次发布包含已保存的源站、防护设置和启用状态。请确认变更范围。</p>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <div class="row between">
      <button class="quiet" :disabled="busy" @click="modal?.close()">取消</button>
      <button :disabled="busy" @click="run">{{ rollback ? '确认回滚并发布' : '确认发布' }}</button>
    </div>
  </dialog>
</template>
