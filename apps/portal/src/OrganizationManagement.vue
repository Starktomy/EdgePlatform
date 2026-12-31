<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { message, pages, request, RequestError } from '../../../packages/ui/http'

type Member = { id: string; email: string; role_key: string }
type Project = { id: string; name: string }
type ProjectRole = { id: string; email: string; role_key: string }
type Receipt = { resource_id: string }

const props = defineProps<{ owner: boolean; org: string; projects: Project[]; csrf: string }>()
const emit = defineEmits<{ expired: []; projectsChanged: [id: string, name: string] }>()
const base = computed(() => '/api/v1/organizations/' + encodeURIComponent(props.org))
const members = ref<Member[]>([])
const roles = ref<ProjectRole[]>([])
const selectedProject = ref('')
const newEmail = ref('')
const newRole = ref('member')
const newProject = ref('')
const roleTarget = ref('')
const roleValue = ref('reader')
const loading = ref(true)
const rolesLoading = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const controller = new AbortController()

const orgRoles = computed(() => [
  ['owner', '所有者'], ['admin', '管理员'], ['finance', '财务'], ['member', '成员']
].filter(([key]) => props.owner || key !== 'owner'))
const projectRoles = [
  ['owner', '项目所有者'], ['admin', '项目管理员'], ['developer', '开发者'], ['reader', '只读成员']
] as const
const selectedProjectName = computed(() => props.projects.find(item => item.id === selectedProject.value)?.name ?? '')
const availableRoleMembers = computed(() => members.value.filter(member => !roles.value.some(role => role.id === member.id)))

function handle(err: unknown) {
  if (err instanceof RequestError && err.status === 401) emit('expired')
  else error.value = message(err)
}

async function loadMembers() {
  if (!props.org) return
  loading.value = true
  error.value = ''
  try {
    const result = await pages<Member>(base.value + '/members', controller.signal)
    if (!controller.signal.aborted) members.value = result
  } catch (err) { if (!controller.signal.aborted) handle(err) }
  finally { if (!controller.signal.aborted) loading.value = false }
}

let roleRequest: AbortController | undefined
onScopeDispose(() => roleRequest?.abort())
async function loadRoles() {
  roleRequest?.abort()
  roleRequest = new AbortController()
  const { signal } = roleRequest
  rolesLoading.value = false
  roles.value = []
  if (!props.org || !selectedProject.value) { roles.value = []; return }
  rolesLoading.value = true
  error.value = ''
  try {
    const result = await pages<ProjectRole>(base.value + '/projects/' + selectedProject.value + '/roles', signal)
    if (!signal.aborted) roles.value = result
  } catch (err) { if (!signal.aborted) handle(err) }
  finally { if (!signal.aborted) rolesLoading.value = false }
}

watch(() => props.org, () => {
  members.value = []
  selectedProject.value = ''
  roleTarget.value = ''
  error.value = notice.value = ''
  void loadMembers()
}, { immediate: true })
watch(() => props.projects, projects => {
  if (!projects.some(item => item.id === selectedProject.value)) selectedProject.value = projects[0]?.id ?? ''
}, { immediate: true, deep: true })
watch(selectedProject, () => {
  roleTarget.value = ''
  void loadRoles()
})
onScopeDispose(() => controller.abort())

function succeed(text: string) { error.value = ''; notice.value = text }

async function addMember() {
  if (busy.value || !newEmail.value.trim()) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await request(base.value + '/members', { method: 'POST', csrf: props.csrf, body: { email: newEmail.value.trim(), role_key: newRole.value } })
    newEmail.value = ''
    await loadMembers()
    succeed('成员已加入组织。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

async function changeMemberRole(member: Member, role: string) {
  if (busy.value || role === member.role_key) return
  if (role !== 'owner' && member.role_key === 'owner' && !confirm('确定要移除这位成员的组织所有者角色吗？')) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await request(base.value + '/members/' + member.id, { method: 'PATCH', csrf: props.csrf, ifMatch: '*', body: { role_key: role } })
    await loadMembers()
    succeed('组织角色已更新。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

async function removeMember(member: Member) {
  if (busy.value || !confirm('移除 ' + member.email + ' 后，该成员将失去此组织的全部权限。')) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await request(base.value + '/members/' + member.id, { method: 'DELETE', csrf: props.csrf })
    if (roleTarget.value === member.id) roleTarget.value = ''
    await loadMembers()
    await loadRoles()
    succeed('成员已移出组织。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

async function createProject() {
  if (busy.value || !newProject.value.trim()) return
  busy.value = true
  error.value = notice.value = ''
  try {
    const name = newProject.value.trim()
    const result = await request<Receipt>(base.value + '/projects', { method: 'POST', csrf: props.csrf, body: { name } })
    newProject.value = ''
    selectedProject.value = result.resource_id
    emit('projectsChanged', result.resource_id, name)
    succeed('项目已创建，您已成为项目所有者。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

async function setRole() {
  if (busy.value || !selectedProject.value || !roleTarget.value) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await request(base.value + '/projects/' + selectedProject.value + '/roles/' + roleTarget.value, {
      method: 'PUT', csrf: props.csrf, ifMatch: '*', body: { role_key: roleValue.value }
    })
    roleTarget.value = ''
    await loadRoles()
    succeed('项目角色已保存。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

async function setExistingRole(role: ProjectRole, value: string) {
  if (busy.value || role.role_key === value) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await request(base.value + '/projects/' + selectedProject.value + '/roles/' + role.id, {
      method: 'PUT', csrf: props.csrf, ifMatch: '*', body: { role_key: value }
    })
    await loadRoles()
    succeed('项目角色已更新。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}

async function removeRole(role: ProjectRole) {
  if (busy.value || !confirm('移除 ' + role.email + ' 对该项目的访问权限？')) return
  busy.value = true
  error.value = notice.value = ''
  try {
    await request(base.value + '/projects/' + selectedProject.value + '/roles/' + role.id, { method: 'DELETE', csrf: props.csrf })
    await loadRoles()
    succeed('项目权限已移除。')
  } catch (err) { handle(err) }
  finally { busy.value = false }
}
</script>

<template>
  <section class="access panel" aria-labelledby="access-title">
    <div class="eyebrow">组织与权限</div>
    <h2 id="access-title">成员和项目</h2>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <div class="columns">
      <div>
        <h3>组织成员</h3>
        <p v-if="loading" class="muted" role="status">正在读取成员…</p>
        <p v-else-if="!members.length" class="muted">组织中还没有成员。</p>
        <div v-else class="rows">
          <div v-for="member in members" :key="member.id" class="row-item">
            <span><strong>{{ member.email }}</strong><small class="muted">已注册客户账户</small></span>
            <span v-if="!owner && member.role_key === 'owner'">所有者</span>
            <select v-else :value="member.role_key" :disabled="busy" aria-label="组织角色" @change="changeMemberRole(member, ($event.target as HTMLSelectElement).value)">
              <option v-for="[key, label] in orgRoles" :key="key" :value="key">{{ label }}</option>
            </select>
            <button v-if="owner || member.role_key !== 'owner'" class="quiet danger" type="button" :disabled="busy" @click="removeMember(member)">移除</button>
          </div>
        </div>
        <form class="add-form" @submit.prevent="addMember">
          <label>已注册账户邮箱<input v-model.trim="newEmail" type="email" required :disabled="busy" placeholder="name@example.com"></label>
          <label>组织角色<select v-model="newRole" :disabled="busy"><option v-for="[key, label] in orgRoles" :key="key" :value="key">{{ label }}</option></select></label>
          <button type="submit" :disabled="busy || !newEmail.trim()">添加成员</button>
        </form>
      </div>

      <div>
        <h3>项目</h3>
        <form class="add-form project-create" @submit.prevent="createProject">
          <label>新项目名称<input v-model.trim="newProject" required maxlength="96" :disabled="busy" placeholder="例如：生产环境"></label>
          <button type="submit" :disabled="busy || !newProject.trim()">创建项目</button>
        </form>
        <p v-if="!projects.length" class="muted">当前没有项目。</p>
        <template v-else>
          <label>管理项目<select v-model="selectedProject" :disabled="busy"><option v-for="project in projects" :key="project.id" :value="project.id">{{ project.name }}</option></select></label>
          <div class="roles-heading"><strong>{{ selectedProjectName }} 的角色</strong><small class="muted">项目角色只授予该项目，不继承到其他项目。</small></div>
          <p v-if="rolesLoading" class="muted" role="status">正在读取项目角色…</p>
          <p v-else-if="!roles.length" class="muted">尚未给成员分配项目角色。</p>
          <div v-else class="rows">
            <div v-for="role in roles" :key="role.id" class="row-item">
              <span><strong>{{ role.email }}</strong><small class="muted">项目成员</small></span>
              <select :value="role.role_key" :disabled="busy" aria-label="项目角色" @change="setExistingRole(role, ($event.target as HTMLSelectElement).value)">
                <option v-for="[key, label] in projectRoles" :key="key" :value="key">{{ label }}</option>
              </select>
              <button class="quiet danger" type="button" :disabled="busy" @click="removeRole(role)">移除</button>
            </div>
          </div>
          <form v-if="availableRoleMembers.length" class="add-form" @submit.prevent="setRole">
            <label>组织成员<select v-model="roleTarget" required :disabled="busy"><option value="" disabled>选择成员</option><option v-for="member in availableRoleMembers" :key="member.id" :value="member.id">{{ member.email }}</option></select></label>
            <label>项目角色<select v-model="roleValue" :disabled="busy"><option v-for="[key, label] in projectRoles" :key="key" :value="key">{{ label }}</option></select></label>
            <button type="submit" :disabled="busy || !roleTarget">分配项目角色</button>
          </form>
        </template>
      </div>
    </div>
  </section>
</template>

<style scoped>
.access { margin-top: 22px; }.columns { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 28px; margin-top: 18px; }.columns > div { min-width: 0; }.rows { display: grid; gap: 8px; margin: 12px 0; }.row-item { display: grid; grid-template-columns: minmax(0, 1fr) minmax(110px, 155px) auto; gap: 8px; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--rule); }.row-item span { min-width: 0; overflow-wrap: anywhere; }.row-item select { width: 100%; }.add-form { display: grid; grid-template-columns: minmax(0, 1fr) minmax(110px, 155px) auto; gap: 8px; align-items: end; margin-top: 14px; }.project-create { grid-template-columns: minmax(0, 1fr) auto; }.roles-heading { display: grid; gap: 4px; margin-top: 18px; }.danger { color: #a62a20; } @media (max-width: 880px) { .columns { grid-template-columns: 1fr; } } @media (max-width: 620px) { .row-item { grid-template-columns: 1fr 1fr; }.row-item > span { grid-column: 1 / -1; }.add-form, .project-create { grid-template-columns: 1fr; }.add-form button { width: 100%; } }
</style>
