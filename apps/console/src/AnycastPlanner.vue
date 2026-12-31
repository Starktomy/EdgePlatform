<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useNetworkPreview, type PreviewProps } from './networkPreview'

type Point = { id: string; ready: boolean }
type VIP = { key: number; prefix: string; address: string; points: Point[] }
type Region = {
  key: number; name: string; fallback: boolean; lines: string; latitude: number | ''; longitude: number | ''; vips: VIP[]
}
type Rule = { region: string; line?: string; latitude?: number; longitude?: number }
type Preview = {
  simulation: true; unavailable: string[]; hold_families: string[]
  records: { type: string; values: string[]; geo_rule?: Rule }[]
}
const props = defineProps<PreviewProps>()
const emit = defineEmits<{ expired: [] }>()
const { candidates, pending, failure, result, clearPreview, simulate } =
  useNetworkPreview<Preview>('anycast', props, () => emit('expired'))
const provider = ref('dnspod')
let seq = 0
function vip(prefix = '', address = ''): VIP {
  return { key: ++seq, prefix, address, points: [{ id: '', ready: false }] }
}
function region(name = '', lines = '', latitude: number | '' = '', longitude: number | '' = '', first = vip()): Region {
  return { key: ++seq, name, fallback: true, lines, latitude, longitude, vips: [first] }
}
// Documentation prefixes only. Never auto-select an operator's machines or
// infer service health from the inventory.
const regions = ref([
  region('欧洲', '欧洲', 50.11, 8.68, vip('2001:db8:101::/48', '2001:db8:101::1')),
  region('美洲', '北美洲，南美洲', 39.74, -104.99, vip('2001:db8:202::/48', '2001:db8:202::2'))
])
const count = computed(() => regions.value.reduce((n, r) => n + r.vips.length, 0))
const fallback = computed(() => regions.value.filter(r => r.fallback).map(r => r.name))
watch([provider, regions], clearPreview, { deep: true })
function moveUp(i: number) {
  const [item] = regions.value.splice(i, 1)
  regions.value.splice(i - 1, 0, item)
}
function label(rule?: Rule) {
  if (!rule) return '默认解析'
  return rule.region + ' · ' + (rule.line ?? (rule.latitude + '°, ' + rule.longitude + '°'))
}
async function preview() {
  clearPreview()
  if (new Set(regions.value.map(r => r.name)).size !== regions.value.length) {
    failure.value = '区域名称需要唯一，同区多个地址请用“添加 VIP”。'
    return
  }
  if (!fallback.value.length) { failure.value = '请至少指定一个默认候选区域。'; return }
  const geo_rules: Rule[] = []
  for (const r of regions.value) {
    if (provider.value === 'dnspod') {
      for (const line of r.lines.split(/[,，、]/).map(s => s.trim()).filter(Boolean)) {
        geo_rules.push({ region: r.name, line })
      }
    } else if (r.latitude !== '' || r.longitude !== '') {
      if (r.latitude === '' || r.longitude === '') { failure.value = '请成对填写经纬度。'; return }
      geo_rules.push({ region: r.name, latitude: r.latitude, longitude: r.longitude })
    }
  }
  if (!geo_rules.length || geo_rules.length > 16) { failure.value = '请填写 1 至 16 条地域规则。'; return }
  const selectors = geo_rules.map(g => g.line?.toLowerCase() ?? [g.latitude?.toFixed(6), g.longitude?.toFixed(6)].join(','))
  if (new Set(selectors).size < selectors.length) { failure.value = '线路或代表坐标不能重复。'; return }
  const vips = regions.value.flatMap(r => r.vips.map(v => ({
    region: r.name, prefix: v.prefix, address: v.address,
    announcers: v.points.map(p => p.id), ready: v.points.filter(p => p.ready).map(p => p.id)
  })))
  // Catch an identical prefix while the operator is editing. The API also
  // checks canonical forms, containment and less-specific advertisements.
  const owners = new Map<string,string>()
  for (const v of vips) {
    const prefix = v.prefix.toLowerCase()
    if (owners.has(prefix) && owners.get(prefix) !== v.region) {
      failure.value = '不同区域使用了相同或重叠的宣告前缀，不能按独立区域选路。'
      return
    }
    owners.set(prefix, v.region)
  }
  const ids = new Set(candidates.value.map(m => m.id))
  if (vips.some(v => v.announcers.some(id => !ids.has(id)) || new Set(v.announcers).size !== v.announcers.length)) {
    failure.value = '请为每个 VIP 选择有效且不重复的宣告点。'
    return
  }
  await simulate({ provider: provider.value, fallback_order: fallback.value, geo_rules, vips })
}
</script>

<template>
  <section class="panel anycast" aria-label="区域 Anycast 与 GeoDNS">
    <details>
      <summary><span>区域 Anycast 与 GeoDNS</span> <span class="tag">模拟 · 不写 DNS 或 BGP</span></summary>
      <p class="muted">预填欧洲和美洲的示例地址。选择假设宣告前缀的机器，再勾选可承载本站的入口。所有宣告点都就绪时，VIP 才能参与解析。</p>
      <form @submit.prevent="preview">
        <div class="fields intro">
          <label>DNS 服务商<select v-model="provider"><option value="dnspod">DNSPod</option><option value="bunny">Bunny DNS</option></select></label>
          <p class="muted">{{ provider === 'dnspod' ? '线路名以域名实际支持的列表为准，多个名称用逗号分隔。' : '按代表坐标就近选择区域，无法保证严格洲界。' }}地域条件留空时，该区域仅用于默认解析。</p>
        </div>
        <div v-for="(r,i) in regions" :key="r.key" class="area" role="group" :aria-label="'区域 ' + (i + 1)">
          <div class="row between">
            <strong>区域 {{ i + 1 }}</strong>
            <div class="row controls">
              <button v-if="i > 0" type="button" class="link" @click="moveUp(i)">上移</button>
              <button type="button" class="link" :disabled="regions.length === 1" @click="regions.splice(i,1)">移除区域</button>
            </div>
          </div>
          <div class="fields">
            <label>区域名称<input v-model.trim="r.name" required maxlength="96"></label>
            <label v-if="provider === 'dnspod'">DNSPod 线路<input v-model.trim="r.lines" placeholder="例如 欧洲"></label>
            <template v-else>
              <label>纬度<input v-model.number="r.latitude" type="number" step="0.000001" min="-90" max="90"></label>
              <label>经度<input v-model.number="r.longitude" type="number" step="0.000001" min="-180" max="180"></label>
            </template>
            <label class="check"><input type="checkbox" v-model="r.fallback">参与默认解析</label>
          </div>
          <div v-for="(v,j) in r.vips" :key="v.key" class="address">
            <div class="fields">
              <label>宣告前缀<input v-model.trim="v.prefix" required maxlength="48" placeholder="2001:db8:101::/48"></label>
              <label>业务 VIP<input v-model.trim="v.address" required maxlength="45" placeholder="2001:db8:101::1"></label>
              <button v-if="r.vips.length > 1" type="button" class="quiet" @click="r.vips.splice(j,1)">移除 VIP</button>
            </div>
            <div v-for="(p,k) in v.points" :key="k" class="fields point">
              <label>宣告点 {{ k+1 }}<select v-model="p.id" required @change="p.ready = false">
                <option value="" disabled>选择机器</option>
                <option v-for="m in candidates" :key="m.id" :value="m.id" :disabled="v.points.some(other => other !== p && other.id === m.id)">
                  {{ m.name }} · {{ m.fault_domain || '未分区' }} · {{ m.id.slice(0, 8) }}
                </option>
              </select></label>
              <label class="check"><input v-model="p.ready" type="checkbox" :disabled="!p.id">假设本站就绪</label>
              <button v-if="v.points.length > 1" type="button" class="quiet" @click="v.points.splice(k,1)">移除宣告点</button>
            </div>
            <div class="row between">
              <button type="button" class="link" :disabled="v.points.length >= Math.min(64, candidates.length)" @click="v.points.push({id:'',ready:false})">添加宣告点</button>
              <span class="tag" :class="{risk: v.points.some(p => !p.ready)}">就绪 {{ v.points.filter(p => p.ready).length }} / {{ v.points.length }}</span>
            </div>
          </div>
          <button type="button" class="quiet" :disabled="count >= 64" @click="r.vips.push(vip())">添加 VIP</button>
        </div>
        <div class="row between">
          <button type="button" class="quiet" :disabled="count >= 64" @click="regions.push(region())">添加区域</button>
          <button type="submit" :disabled="pending || !candidates.length">{{ pending ? '计算中…' : '预览解析' }}</button>
        </div>
        <p class="muted">默认候选顺序　{{ fallback.join(' → ') || '尚未指定' }}。A 和 AAAA 分别选择首个可用区域。</p>
        <p v-if="!candidates.length" class="muted">暂无可选的宣告点，请先登记机器。</p>
      </form>
      <p v-if="failure" role="alert" class="error">{{ failure }}</p>
      <div v-if="result" class="output" aria-live="polite">
        <strong>模拟结果 · {{ result.records.length }} 组解析记录</strong>
        <p v-if="result.unavailable.length" class="risk">宣告点未全部就绪，排除 {{ result.unavailable.join('、') }}</p>
        <p v-if="result.hold_families.length" class="risk">没有可用的默认候选，保留现有 {{ result.hold_families.join('、') }} 记录。</p>
        <div v-for="(record,i) in result.records" :key="i" class="answer">
          <span>{{ label(record.geo_rule) }}</span><b>{{ record.type }}</b><code>{{ record.values.join('、') }}</code>
        </div>
        <p class="muted">结果只依据本次输入。系统未检查真实宣告、DNS 线路、证书或站点健康。</p>
      </div>
    </details>
  </section>
</template>

<style scoped>
.anycast { min-width:0; padding:20px; overflow-wrap:anywhere }
summary { cursor:pointer }
summary span:first-child { font-size:19px; line-height:1.3; font-weight:700; margin-right:10px }
.intro { margin-top:14px }
.fields { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(190px,100%),1fr)); align-items:end; gap:12px }
.fields.intro { grid-template-columns:minmax(150px,1fr) 3fr; align-items:center }
.intro p { margin:0 }
.area,.output { border:1px solid var(--rule); padding:12px 16px; border-radius:var(--radius); margin:16px 0 }
.area>.row { margin-bottom:8px }
.controls { gap:4px }
label, .fields button { min-width:0 }
.fields input { width:100% }
.fields .check { display:flex; align-items:center; gap:8px; min-height:44px }
.check input { width:18px; height:18px; min-height:0; accent-color:var(--accent) }
.address { border-top:1px solid var(--rule); margin-top:14px; padding-top:14px }
.point { margin:10px 0 0; grid-template-columns:minmax(0,1fr) minmax(0,1fr) auto }
.risk { color:var(--warning) }
.tag.risk { background:var(--warning-bg) }
.output { background:var(--sidebar); margin-bottom:0 }
.answer { display:grid; grid-template-columns:2fr 70px 3fr; gap:12px; border-top:1px solid var(--rule); margin-top:10px; padding-top:10px }
@media (max-width:650px) {
  .fields, .fields.intro { grid-template-columns:minmax(0,1fr); gap:8px }
  .point { grid-template-columns:1fr auto; align-items:center }
  .point > label:first-child { grid-column:1 / -1 }
  .point button { padding-inline:8px }
  .area { padding:10px }
  .answer { grid-template-columns:1fr auto; gap:4px }
  code { grid-column:1 / -1 }
}
</style>
