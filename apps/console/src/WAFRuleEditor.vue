<script setup lang="ts">
import { computed } from 'vue'
import { actions, options, ruleKinds, needsGeo, needsBody, type WAFRule } from '../../../packages/ui/waf'

defineProps<{ busy: boolean }>()
const rules = defineModel<WAFRule[]>({ required: true })
const placeholders: Record<string, string> = {
  path_prefix: '/private', query_pair: 'name=value', header_contains: 'x-header:value',
  client_cidr: '203.0.113.0/24', body_size_gt: '1048576', method: 'POST', body_contains: '匹配文本',
  json_pair: '/user/id=42', country: 'US', region: 'US-CA', asn: '64500'
}
const presets: Record<string, Omit<WAFRule, 'priority'> & { label: string }> = {
  crs: { label: 'OWASP CRS v4', kind: 'managed', expression: 'crs-v4-pl1', action: 'block' },
  sql: { label: 'SQL 注入', kind: 'managed', expression: 'sqli-v1', action: 'block' },
  xss: { label: '跨站脚本', kind: 'managed', expression: 'xss-v1', action: 'block' },
  cc: { label: '登录限流', kind: 'path_prefix', expression: '/login', action: 'block',
    rate_limit: { requests: 30, window_seconds: 60 } },
  bot: { label: '机器人验证', kind: 'all', action: 'challenge',
    conditions: [{ kind: 'method', expression: 'GET' }, { kind: 'bot', expression: 'automated' }] }
}
const count = computed(() => rules.value.reduce((n, rule) => n + (rule.conditions?.length ?? 1), 0))
const pristine = computed(() => rules.value.length === 1 && rules.value[0].kind === 'path_prefix' &&
  rules.value[0].expression === '' && rules.value[0].action === 'block' && !rules.value[0].rate_limit)

function add(preset?: string) {
  const replace = !!preset && pristine.value
  const used = new Set(rules.value.map(rule => rule.priority))
  let priority = Math.max(0, ...used) + 10
  if (priority > 1000000) {
    priority = 10
    while (used.has(priority)) priority += 10
  }
  let rule: WAFRule = { priority, kind: 'path_prefix', expression: '', action: 'block' }
  if (preset) {
    const { label: _, ...fields } = structuredClone(presets[preset])
    rule = { priority: replace ? rules.value[0].priority : priority, ...fields }
  }
  if (replace) rules.value = [rule]
  else rules.value.push(rule)
}

function group(rule: WAFRule, kind: string) {
  if (kind === 'single') {
    if (rule.conditions) Object.assign(rule, rule.conditions[0])
    delete rule.conditions
  } else {
    rule.conditions ??= [{ kind: rule.kind, expression: rule.expression ?? '' }, { kind: 'method', expression: 'GET' }]
    delete rule.expression
    rule.kind = kind
  }
}
function setKind(leaf: {kind: string; expression?: string}, kind: string) {
  leaf.kind = kind
  leaf.expression = options[kind] ? Object.keys(options[kind])[0] : ''
}
function toggleLimit(rule: WAFRule) {
  if (rule.rate_limit) delete rule.rate_limit
  else rule.rate_limit = { requests: 30, window_seconds: 60 }
}
</script>

<template>
  <div class="waf-builder">
    <p class="muted">按优先级从小到大检查。建议先用仅记录模式检查误报，再切换到执行模式。</p>
    <p v-if="rules.some(r=>r.expression?.startsWith('crs-v4-'))" class="muted">CRS 仅能作为最后一条独立规则，支持记录或拦截。建议先试用 PL1。严格模式要求可检查的未压缩正文，请求最大 64 KiB，响应最大 512 KiB。官方用例尚未完全通过。</p>
    <div class="row presets">
      <span class="muted">快捷添加</span>
      <button v-for="(item, key) in presets" :key="key" type="button" class="quiet"
        :disabled="busy || rules.length >= 128 || count + (item.conditions?.length ?? 1) > 256"
        @click="add(key)">+ {{ item.label }}</button>
    </div>
    <fieldset v-for="(rule, i) in rules" :key="i" :disabled="busy" class="waf-rule">
      <legend>规则 {{ i + 1 }}</legend>
      <div class="row controls">
        <label>优先级<input v-model.number="rule.priority" name="priority" type="number" min="0" max="1000000" required /></label>
        <label>匹配方式
          <select :value="rule.conditions ? rule.kind : 'single'" name="group"
            @change="group(rule, ($event.target as HTMLSelectElement).value)">
            <option value="single">单个条件</option>
            <option value="all" :disabled="!rule.conditions && count >= 256">全部满足 AND</option>
            <option value="any" :disabled="!rule.conditions && count >= 256">任一满足 OR</option>
          </select>
        </label>
        <label>命中动作
          <select v-model="rule.action" name="action">
            <option v-for="(name, value) in actions" :key="value" :value="value">{{ name }}</option>
          </select>
        </label>
        <button class="link remove" type="button" :disabled="rules.length === 1" @click="rules.splice(i, 1)">移除规则</button>
      </div>
      <div v-for="(leaf, j) in rule.conditions ?? [rule]" :key="j" class="condition">
        <label>条件{{ rule.conditions ? ' ' + (j + 1) : '' }}
          <select :value="leaf.kind" name="kind" @change="setKind(leaf, ($event.target as HTMLSelectElement).value)">
            <option v-for="(name, value) in ruleKinds" :key="value" :value="value">{{ name }}</option>
          </select>
        </label>
        <label>匹配值
          <select v-if="options[leaf.kind]" v-model="leaf.expression" name="expression">
            <option v-for="(name, value) in options[leaf.kind]" :key="value" :value="value">{{ name }}</option>
          </select>
          <input v-else v-model="leaf.expression" name="expression" :placeholder="placeholders[leaf.kind]" maxlength="512" required />
        </label>
        <button v-if="rule.conditions && rule.conditions.length > 2" class="link remove" type="button"
          @click="rule.conditions.splice(j, 1)">删除条件</button>
      </div>
      <button v-if="rule.conditions" type="button" class="link" :disabled="rule.conditions.length >= 8 || count >= 256"
        @click="rule.conditions.push({ kind: 'path_prefix', expression: '' })">+ 添加条件</button>
      <div class="row limit">
        <label class="check"><input type="checkbox" name="rate" :checked="!!rule.rate_limit" @change="toggleLimit(rule)" />按 IP 限流</label>
        <template v-if="rule.rate_limit">
          <label>窗口秒数<input v-model.number="rule.rate_limit.window_seconds" type="number" name="seconds" min="1" max="3600" required /></label>
          <label>允许次数<input v-model.number="rule.rate_limit.requests" type="number" name="requests" min="1" max="1000000" required /></label>
          <span class="muted">每个节点单独计数，超限后{{ actions[rule.action] }}{{ rule.action === 'block' ? '（429）' : '' }}。</span>
        </template>
      </div>
      <p class="muted" v-if="rule.action === 'challenge'">仅 GET 展示验证码。其他方法在验证前返回 403。通过后继续检查后续规则。</p>
    </fieldset>
    <div class="row between">
      <button type="button" class="quiet" :disabled="busy || rules.length >= 128 || count >= 256" @click="add()">添加规则</button>
      <span class="muted">{{ rules.length }} / 128 条规则 · {{ count }} / 256 个条件</span>
    </div>
    <p class="muted" v-if="needsBody(rules)">托管和正文检测最多检查 64 KiB。执行模式下，需检查的未知长度、超限或压缩正文可能被拒绝。可用 AND 限定路径。</p>
    <p class="muted" v-if="needsGeo(rules)">发布前请在全部目标节点配置所需的 Country、City 或 ASN 地址库。行政区匹配需要 City 库。</p>
  </div>
</template>

<style scoped>
.waf-builder { margin: 16px 0; }
.waf-rule { min-width: 0; margin: 12px 0; padding: 14px 18px; border: 1px solid var(--rule); border-radius: var(--radius); }
legend { color: var(--accent); padding: 0 6px; font-size: 14px; font-weight: 700; }
.row { flex-wrap: wrap; }
.presets { margin: 14px 0; gap: 8px; }
.presets button { padding-inline: 12px; min-height: 38px; }
.controls, .limit { align-items: end; }
.controls label { flex: 1 1 135px; }
.controls label:first-child { flex: 0 1 110px; }
label, select { min-width: 0; }
input[type=number] { width: 100%; }
.condition { display: grid; gap: 12px; grid-template-columns: minmax(130px, .5fr) minmax(0, 1fr); align-items: end; margin-top: 12px; }
.remove { color: var(--danger); }
.condition .remove { grid-column: 1 / -1; justify-self: end; }
.limit { margin-top: 14px; border-top: 1px solid var(--rule); padding-top: 10px; }
.limit label:not(.check) { width: 115px; }
.limit .muted { align-self: center; }
.check { display: flex; align-items: center; min-height: 40px; cursor: pointer; }
.check input { width: 18px; height: 18px; min-height: 0; margin: 0; accent-color: var(--accent); }
@media (max-width: 680px) {
  .condition { grid-template-columns: minmax(0, 1fr); }
  .controls label, .controls label:first-child { flex: 1 1 115px; }
  .waf-rule { padding: 12px; }
  .condition .remove { grid-column: 1; }
}
</style>
