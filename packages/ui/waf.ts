export type WAFCondition = { kind: string; expression: string }
export type WAFRule = {
  priority: number
  kind: string
  expression?: string
  conditions?: WAFCondition[]
  action: 'block' | 'log' | 'challenge'
  rate_limit?: { requests: number; window_seconds: number }
}
export type WAFPolicy = {
  id: string; name: string; revision: string; mode: 'observe' | 'enforce'; rules: WAFRule[]; project_id?: string
}
export type WAFBinding = { policy_id: string; mode: 'observe' | 'enforce'; revision: string }

export const ruleKinds: Record<string, string> = {
  path_prefix: '路径前缀', method: '请求方法', query_pair: '查询参数', header_contains: '请求头包含',
  client_cidr: '客户端网段', body_size_gt: '正文超过字节数', body_contains: '正文包含', json_pair: 'JSON 字段',
  managed: '托管检测', bot: '机器人特征', country: '国家或地区', region: '行政区', asn: '自治系统号'
}
export const actions = { block: '拦截', log: '仅记录', challenge: '人机验证' }
export const options: Record<string, Record<string, string>> = {
  managed: { 'sqli-v1': 'SQL 注入 v1', 'xss-v1': '跨站脚本 XSS v1',
    'crs-v4-pl1': 'OWASP CRS 4.25.3 PL1', 'crs-v4-pl2': 'OWASP CRS 4.25.3 PL2',
    'crs-v4-pl3': 'OWASP CRS 4.25.3 PL3', 'crs-v4-pl4': 'OWASP CRS 4.25.3 PL4' },
  bot: { automated: '自动化客户端', crawler: '爬虫', missing: '缺少 User-Agent' }
}

function conditionName(kind: string, expression = '') {
  return (ruleKinds[kind] ?? kind) + ' ' + (options[kind]?.[expression] ?? expression)
}

export function describeRule(rule: WAFRule) {
  if (!rule.conditions) return conditionName(rule.kind, rule.expression)
  return rule.conditions.map(c => conditionName(c.kind, c.expression)).join(rule.kind === 'all' ? ' 且 ' : ' 或 ')
}

export function ruleAction(rule: WAFRule) {
  const limit = rule.rate_limit
  return (limit ? '每个 IP 在 ' + limit.window_seconds + ' 秒内超过 ' + limit.requests + ' 次后' : '') + actions[rule.action]
}

export function needsBody(rules: WAFRule[]) {
  return rules.some(rule => (rule.conditions ?? [rule]).some(c => ['body_contains', 'json_pair', 'managed'].includes(c.kind)))
}
export function needsGeo(rules: WAFRule[]) {
  return rules.some(rule => (rule.conditions ?? [rule]).some(c => ['country', 'region', 'asn'].includes(c.kind)))
}
