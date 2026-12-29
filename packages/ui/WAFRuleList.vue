<script setup lang="ts">
import { describeRule, ruleAction, needsBody, needsGeo, type WAFRule } from './waf'

defineProps<{ rules: WAFRule[]; mode: string }>()
</script>

<template>
  <div class="waf-preview">
    <p v-if="mode === 'observe'" class="muted">仅记录模式下所有规则均放行，表中列出切换至执行模式后的动作。</p>
    <p v-if="needsBody(rules)" class="muted">正文检查上限 64 KiB。执行拦截或验证时，无法检查的请求会被拒绝。</p>
    <p v-if="needsGeo(rules)" class="muted">发布前请确认所有目标节点已加载规则所需的 MMDB 地址库。</p>
    <table>
      <thead><tr><th>优先级</th><th>匹配条件</th><th>执行动作</th></tr></thead>
      <tbody>
        <tr v-for="rule in rules" :key="rule.priority">
          <td data-label="优先级">#{{ rule.priority }}</td>
          <td data-label="匹配条件">{{ describeRule(rule) }}</td>
          <td data-label="执行动作">{{ ruleAction(rule) }}</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.waf-preview { margin: 12px 0; }
td { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
