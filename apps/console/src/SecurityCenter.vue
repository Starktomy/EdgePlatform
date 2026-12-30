<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { request, message, RequestError } from '../../../packages/ui/http'

type Health = { revision: string; firewall: string; journal: string; cdn: string; proxy: string; xdp: string; dropped: string; observed: string; lost: string }
type Machine = { id: string; name: string; state: string; seen?: number; report?: Health }
type Rule = { id: string; action: string; services: string[]; source: string; expires: number }
type Entry = { rule: Rule; machines: string[]; reason: string; actor: string; revoked: number }
type Event = { time: number; kind: string; machine: string; network: string; count: number; action: string; until: number }
type Hit = { policy: string; priority: number; action: string; hits: number; reviews: number }
type Evidence = { id: string; site: string; policy: string; machine: string; priority: number; time: number; action: string; review?: string; crs_phase: number; crs_rule_ids?: number[] }
type Overview = {
  revision: string; public_key: string; now: number; machines: Machine[]; rules: Entry[]; events: Event[]
  trend: {hour: number; kind: string; total: number}[]; hits: Hit[]; waf: Evidence[]
}
type Change = { operation: string; id?: string; source?: string; ttl?: number; services?: string[]; machines?: string[]; priority?: number }
const props = defineProps<{ csrf: string }>()
const emit = defineEmits<{ expired: [] }>()
const endpoint = '/api/v1/admin/security'
const data = ref<Overview>()
const busy = ref(false), error = ref(''), notice = ref('')
const action = ref('deny'), source = ref(''), host = ref(false), ttl = ref(600)
const services = ref(['cdn', 'proxy']), machines = ref<string[]>([])
const pending = ref<Change>(), reason = ref(''), summary = ref('')
const dialog = ref<HTMLDialogElement>()
const labels: Record<string, string> = {
  ready:'已加载', off:'未启用', pending:'待确认', error:'异常', partial:'部分覆盖', observe:'观察', uninspected:'未检查',
  cdn:'CDN', ssh:'SSH', proxy:'代理', host:'整机', deny:'拒绝', exempt:'豁免自动处置', record:'记录', limit:'限制',
  port_probe:'端口探测', ssh_failure:'SSH 认证失败', block:'拦截', rate_limit:'限频', reject_body:'拒绝正文', challenge:'验证', cleared:'验证通过',
  revoke:'撤销名单', review:'标记误报', unreview:'取消误报', waf:'WAF 请求'
}
const label = (key: string) => labels[key] || key
const stamp = (n: number) => new Date(n*1000).toLocaleString('zh-CN',{hour12:false})
const name = (id:string) => data.value?.machines.find(m=>m.id===id)?.name || id.slice(0,10)
const fresh = (m:Machine) => !!m.seen && m.state==='online' && (data.value?.now || 0)-m.seen < 45
const live = (r:Entry) => !r.revoked && r.rule.expires>(data.value?.now||0)
const trend = computed(() => {
  const items = data.value?.trend ?? []
  const hour = Math.floor((data.value?.now ?? 0)/3600)
  return Array.from({length:24},(_,i)=>{
    const h = hour+i-23
    const at = items.filter(x=>x.hour===h)
    const count = (kind:string) => at.filter(x=>x.kind===kind).reduce((n,x)=>n+Number(x.total),0)
    const waf = count('waf'), ssh = count('ssh_failure'), ports = count('port_probe')
    return { h,waf,ssh,ports, total: waf+ssh+ports }
  })
})
const peak = computed(()=>Math.max(1,...trend.value.map(h=>h.total)))
const selected = ref<number>()
const focus = computed(()=>trend.value[selected.value ?? 23])
const loading = new AbortController()
function fail(e:unknown) {
  if (loading.signal.aborted) return
  if (e instanceof RequestError && e.status===401) emit('expired')
  else error.value=message(e)
}
async function load() {
  if (busy.value || pending.value) return
  busy.value=true
  try {data.value=await request<Overview>(endpoint,{signal:loading.signal}); error.value=''}
  catch(e){fail(e)}
  finally{busy.value=false}
}
function preview(change:Change,text:string){
  if (busy.value) return
  error.value=''; notice.value=''; reason.value=''; pending.value=change; summary.value=text
  dialog.value?.showModal()
}
function coverage(m:Machine,scope:string[]) {
  const missing:string[]=[]
  if (!fresh(m) || !m.report) return '待连接'
  if ((action.value==='exempt' || scope.some(s=>s==='ssh'||s==='host')) && m.report.firewall!=='ready') missing.push('主机防火墙')
  if (action.value==='deny') {
    if (scope.includes('cdn') && m.report.cdn!=='ready') missing.push('CDN')
    if (scope.includes('proxy') && m.report.proxy!=='ready') missing.push('代理')
  }
  return missing.length ? missing.join('、')+' 未确认' : '已有执行回执'
}
function create(){
  const scope=host.value ? ['host'] : [...services.value]
  const ip=source.value.trim()
  const cidr=ip.includes('/') ? ip : ip+(ip.includes(':')?'/128':'/32')
  preview({operation:action.value,source:cidr,services:scope,machines:[...machines.value],ttl:ttl.value},
    [cidr,scope.map(label).join('、'),(data.value?.machines??[]).filter(m=>machines.value.includes(m.id)).map(m=>m.name+' ('+m.id.slice(0,8)+') '+coverage(m,scope)).join('、'),ttl.value/60+' 分钟'].join(' · '))
}
function review(event:Evidence){
  preview({operation:event.review?'unreview':'review',id:event.id,priority:event.priority},
    '站点 '+event.site+' · 优先级 '+event.priority+'。此操作只更新误报记录，保留原有防护策略。')
}
async function submit(){
  if (!pending.value || !data.value || busy.value) return
  busy.value=true
  try{
    await request(endpoint,{method:'POST',csrf:props.csrf,signal:loading.signal,ifMatch:'"'+data.value.revision+'"',body:{...pending.value,reason:reason.value.trim()}})
    notice.value='已保存，执行状态以各节点的回执为准。'
    source.value=''; machines.value=[]
  } catch(e){fail(e)}
  finally {busy.value=false;pending.value=undefined;dialog.value?.close()}
  if (!error.value) await load()
}
let timer:number
onMounted(()=>{void load();timer=window.setInterval(()=>{if (!document.hidden && !error.value) void load()},15000)})
onBeforeUnmount(()=>{window.clearInterval(timer);loading.abort()})
</script>

<template>
  <div class="security">
    <header><div><div class="eyebrow">平台防护</div><h1>安全中心</h1></div>
      <button class="quiet" :disabled="busy" @click="load">刷新状态</button>
    </header>
    <p v-if="error" role="alert" class="error">{{ error }}</p>
    <p v-if="notice" role="status">{{ notice }}</p>
    <template v-if="data">
      <div class="metrics">
        <div><small>近期在线回执</small><strong>{{ data.machines.filter(fresh).length }} / {{ data.machines.length }}</strong></div>
        <div><small>有效名单</small><strong>{{ data.rules.filter(live).length }}</strong></div>
        <div><small>24 小时 WAF 请求</small><strong>{{ trend.reduce((n,h)=>n+h.waf,0) }}</strong></div>
        <div><small>SSH 失败与探测端口</small><strong>{{ trend.reduce((n,h)=>n+h.ssh+h.ports,0) }}</strong></div>
      </div>
      <section class="panel">
        <h2>近 24 小时异常趋势</h2>
        <div class="bars" aria-label="逐小时异常统计">
          <button v-for="(h,i) in trend" :key="h.h" :aria-label="stamp(h.h*3600)+'，共 '+h.total" :class="{chosen:focus.h===h.h}"
            @focus="selected=i" @mouseenter="selected=i" @click="selected=i">
            <span :style="{height:h.waf/peak*100+'%'}"></span>
            <span :style="{height:h.ssh/peak*100+'%'}"></span>
            <span :style="{height:h.ports/peak*100+'%'}"></span>
          </button>
        </div>
        <div class="legend"><time>{{stamp(focus.h*3600)}}</time><span>WAF 请求 {{focus.waf}}</span><span>SSH 失败 {{focus.ssh}}</span><span>探测端口 {{focus.ports}}</span></div>
      </section>
      <section class="panel" aria-label="节点执行状态">
        <h2>节点执行状态</h2>
        <p class="muted">策略版本 {{ data.revision }} · {{ stamp(data.now) }} 更新。离线行保留最近回执。内核计数为当前 XDP 程序的累计值。</p>
        <div class="scroll"><table>
          <thead><tr><th>节点</th><th>同步</th><th>日志</th><th>防火墙</th><th>XDP</th><th>观察 / 丢弃</th><th>CDN</th><th>代理</th><th>采样缺口</th></tr></thead>
          <tbody><tr v-for="m in data.machines" :key="m.id"><td :title="m.id">{{ m.name }}</td>
            <td>{{!fresh(m)?'待连接':m.report?.revision===data.revision?'已同步':'待更新'}}</td>
            <template v-if="m.report"><td>{{label(m.report.journal)}}</td><td>{{label(m.report.firewall)}}</td><td>{{label(m.report.xdp)}}</td>
              <td>{{m.report.observed}} / {{m.report.dropped}}</td><td>{{label(m.report.cdn)}}</td><td>{{label(m.report.proxy)}}</td><td>{{m.report.lost}}</td></template>
            <td v-else colspan="7">尚无安全回执</td>
          </tr></tbody>
        </table></div>
        <p v-if="!data.machines.length" class="muted">尚无受管节点。</p>
        <details><summary>核对主机防护签名公钥</summary><code>{{data.public_key}}</code></details>
      </section>
      <section class="panel">
        <h2>限时名单</h2>
        <form @submit.prevent="create">
          <div class="fields">
            <label>来源 IP 或网段<input v-model="source" required maxlength="64" placeholder="192.0.2.10"></label>
            <label>动作<select v-model="action"><option value="deny">拒绝访问</option><option value="exempt">豁免自动处置</option></select></label>
            <label>有效期<select v-model.number="ttl"><option :value="600">10 分钟</option><option :value="3600">1 小时</option><option :value="86400">1 天</option><option :value="604800">7 天</option></select></label>
          </div>
          <fieldset><legend>影响范围</legend>
            <label><input type="checkbox" v-model="host">整机</label>
            <label v-for="svc in ['cdn','proxy','ssh']" :key="svc"><input type="checkbox" v-model="services" :value="svc" :disabled="host">{{label(svc)}}</label>
          </fieldset>
          <fieldset><legend>目标节点 · 已选 {{ machines.length }} / 64</legend>
            <label v-for="m in data.machines" :key="m.id"><input type="checkbox" :value="m.id" v-model="machines">{{m.name}} · {{m.id.slice(0,8)}}</label>
          </fieldset>
          <p class="muted">拒绝优先。自动豁免仅影响 SSH 自动限制和已配置的内核单来源限频，仍须通过 WAF、身份认证和总量限制。整机与 SSH 需要主机防火墙。离线节点恢复后只接收仍有效的名单。</p>
          <button :disabled="busy || !machines.length || machines.length>64 || (!host && !services.length)">预览影响</button>
        </form>
        <div class="scroll" v-if="data.rules.length"><table>
          <thead><tr><th>来源</th><th>范围</th><th>动作</th><th>目标</th><th>原因</th><th>到期</th><th>状态</th></tr></thead>
          <tbody><tr v-for="row in data.rules" :key="row.rule.id">
            <td>{{row.rule.source}}</td><td>{{row.rule.services.map(label).join('、')}}</td><td>{{label(row.rule.action)}}</td><td>{{row.machines.map(name).join('、')}}</td><td class="reason">{{row.reason}}</td><td>{{stamp(row.rule.expires)}}</td>
            <td><button v-if="live(row)" class="quiet" @click="preview({operation:'revoke',id:row.rule.id},row.rule.source+' · '+row.machines.map(name).join('、'))">撤销</button><span v-else>{{row.revoked?'已撤销':'已过期'}}</span></td>
          </tr></tbody>
        </table></div>
      </section>
      <section class="panel">
        <h2>主机事件与处置</h2>
        <p v-if="!data.events.length" class="muted">暂无主机事件。仅上报满足检测阈值的聚合记录。</p>
        <div v-else class="scroll"><table><thead><tr><th>时间</th><th>节点</th><th>来源网段</th><th>信号</th><th>次数</th><th>动作</th><th>解除</th></tr></thead>
          <tbody><tr v-for="(e,i) in data.events" :key="i"><td>{{stamp(e.time)}}</td><td>{{name(e.machine)}}</td><td>{{e.network}}</td><td>{{label(e.kind)}}</td><td>{{e.count}}</td><td>{{label(e.action)}}</td><td>{{e.until?stamp(e.until):'—'}}</td></tr></tbody>
        </table></div>
      </section>
      <section class="panel">
        <h2>WAF 规则命中与误报</h2>
        <p v-if="!data.hits.length" class="muted">近 24 小时没有收到规则命中。</p>
        <template v-else>
          <div class="scroll"><table><thead><tr><th>模板</th><th>规则优先级</th><th>动作</th><th>命中</th><th>误报</th></tr></thead>
            <tbody><tr v-for="(h,i) in data.hits" :key="i"><td>{{h.policy}}</td><td>{{h.priority}}</td><td>{{label(h.action)}}</td><td>{{h.hits}}</td><td>{{h.reviews}}</td></tr></tbody>
          </table></div>
          <h3>最近命中</h3>
          <div class="scroll"><table><thead><tr><th>时间</th><th>站点</th><th>节点</th><th>优先级</th><th>CRS 阶段与规则</th><th>动作</th><th>原因</th><th>复核</th></tr></thead>
            <tbody><tr v-for="e in data.waf" :key="e.id+e.priority"><td>{{stamp(e.time)}}</td><td :title="e.site">{{e.site.slice(0,10)}}</td><td>{{name(e.machine)}}</td><td>{{e.priority}}</td><td class="reason">{{e.crs_phase?'阶段 '+e.crs_phase+' · '+e.crs_rule_ids?.join('、'):'—'}}</td><td>{{label(e.action)}}</td><td class="reason">{{e.review||'—'}}</td><td><button class="quiet" @click="review(e)">{{e.review?'取消误报':'标记误报'}}</button></td></tr></tbody>
          </table></div>
        </template>
      </section>
    </template>
    <dialog ref="dialog" @cancel="pending=undefined">
      <form @submit.prevent="submit" v-if="pending">
        <h2>{{label(pending.operation)}}</h2>
        <p>{{summary}}</p>
        <p class="muted" v-if="pending.machines">以上为最近执行状态，提交后请核对新版本回执。未启用执行器的范围无法生效。重叠的拒绝规则继续有效。</p>
        <label>操作原因<input v-model="reason" required minlength="3" maxlength="256"></label>
        <div class="buttons"><button type="button" class="quiet" :disabled="busy" @click="dialog?.close();pending=undefined">取消</button>
        <button :disabled="busy || reason.trim().length<3">确认提交</button></div>
      </form>
    </dialog>
  </div>
</template>

<style scoped>
.scroll{position:relative;max-width:100%}.panel,fieldset{min-width:0}.scroll table{display:table}.scroll thead{position:static;clip-path:none;display:table-header-group;height:auto}.scroll tbody{display:table-row-group}.scroll tr{display:table-row}.scroll td{display:table-cell;text-align:left;padding:12px 10px}.scroll td::before{display:none}.security input[type=checkbox]{min-height:0}
.security{min-width:0;display:grid;gap:20px;grid-template-columns:minmax(0,1fr)}
header,.buttons,.legend{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
h1,h2{margin:0}h2{font-size:19px}small,details{color:var(--muted)}
.metrics,.fields{display:grid;gap:12px;grid-template-columns:repeat(4,minmax(0,1fr))}
.metrics div,.panel{background:white;border:1px solid #dae3ec;border-radius:14px;padding:20px;margin:0}
.metrics strong{display:block;font-size:28px;margin-top:5px;font-variant-numeric:tabular-nums}
.bars{margin:20px 0 10px;height:112px;display:flex;gap:4px;border-bottom:1px solid #cad8e2}
.bars button{min-width:0;flex:1;display:flex;flex-direction:column-reverse;background:#f0f5fa;border:0;border-radius:4px 4px 0 0;padding:0;height:100%}
.bars button.chosen{outline:2px solid #3469a6}.bars span{width:100%}.bars span:first-child{background:#176ca4}.bars span:nth-child(2){background:#bb6430}.bars span:last-child{background:#198373}
.legend{font-size:13px;justify-content:flex-start}.legend span:nth-child(2){color:#176ca4}.legend span:nth-child(3){color:#a55323}.legend span:last-child{color:#126b5d}
.scroll{overflow:auto;max-height:380px;margin-top:16px}.scroll table{white-space:nowrap;width:100%}.reason{white-space:normal;min-width:160px;overflow-wrap:anywhere}
details,.fields,.buttons{margin-top:16px}summary{cursor:pointer}code,dialog p{overflow-wrap:anywhere}
.fields{grid-template-columns:2fr 1fr 1fr}label{min-width:0}input,select{width:100%}fieldset{border:0;padding:0;margin:20px 0 0;max-height:150px;overflow:auto}
fieldset label{display:inline-flex;gap:7px;align-items:center;flex-direction:row;margin:5px 18px 0 0}input[type=checkbox]{height:16px;width:16px}
dialog{border:1px solid #d4e0eb;border-radius:16px;padding:26px;width:min(450px,92%)}dialog::backdrop{background:#0f233565}.buttons{justify-content:flex-end}
@media(max-width:700px){.metrics{grid-template-columns:repeat(2,1fr)}.panel,.metrics div{padding:14px}.fields{grid-template-columns:1fr}.bars{gap:2px}}
</style>
