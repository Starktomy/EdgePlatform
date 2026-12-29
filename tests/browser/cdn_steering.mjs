// Exercise the portal with a local HTTP fixture. No live DNS zone is modified.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { mkdir } from 'node:fs/promises'
import { chromium } from 'playwright-core'

const root = fileURLToPath(new URL('../../apps/portal/', import.meta.url))
const { createServer } = await import(createRequire(root + 'package.json').resolve('vite'))
const server = await createServer({
  root, server: { host: '127.0.0.1', port: 0, fs: { allow: [root, root + '../../packages/ui'] } },
  plugins: [{
    name: 'test-cdn-operations',
    enforce: 'pre',
    load(id) {
      if (id !== root + 'src/main.ts') return
      return `
        import { createApp } from 'vue'
        import '../../../packages/ui/base.css'
        import Operations from './CDNOperations.vue'
        createApp(Operations, { project: 'project', siteId: 'site', siteRevision: '1',
          deploymentState: 'verified', csrf: 'test-csrf',
          domains: [{ id: 'claim', verified: true, domain: 'www.example.com' }]
        }).mount('#app')
      `
    }
  }]
})
let browser
try {
  await server.listen()
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
  for (const provider of ['dnspod', 'bunny']) {
    const page = await browser.newPage({ viewport: { width: 1080, height: 860 } })
    page.setDefaultTimeout(8000)
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    const click = name => page.getByRole('button', { name, exact: true }).click()
    const fill = (name, value) => page.locator('[name=' + name + ']').fill(value)
    const credentials = provider === 'dnspod' ? '42,fixture-token' : 'test-access-key'
    const writes = []
    const policies = [
      { id: 'first', revision: '2', name: '登录频率保护', mode: 'enforce', rules: [
        { priority: 10, action: 'block', kind: 'path_prefix', expression: '/login',
          rate_limit: { window_seconds: 60, requests: 20 } }
      ] },
      { id: 'second', revision: '3', name: '表单检测', mode: 'observe', rules: [
        { priority: 20, action: 'block', kind: 'any', conditions: [
          { kind: 'managed', expression: 'sqli-v1' }, { kind: 'managed', expression: 'xss-v1' }] }
      ] }
    ]
    const event = { policy_id: 'first', priority: 10, decision: 'rate_limit', status: 429,
      request_id: 'aa'.repeat(16), method: 'POST', path: '/login', sampled_at: '2026-12-29T07:02:03Z' }
    let binding = provider === 'bunny' ? { policy_id: 'first', revision: '1', mode: 'observe' } : null
    const connections = [{ id: 'unrelated', provider, zone: 'elsewhere.example', state: 'valid' }]
    let current = { claim_id: 'claim', domain: 'www.example.com', state: 'unconfigured', desired: [] }
    await page.route('**/api/v1/**', async route => {
      const req = route.request()
      const path = new URL(req.url()).pathname
      let json = { items: [] }
      if (req.method() !== 'GET') {
        writes.push({ path, method: req.method(), headers: req.headers(), body: req.postDataJSON() })
      }
      if (path.endsWith('/dns/connections')) {
        if (req.method() === 'POST') {
          json = { id: 'connection', zone: 'example.com', provider, state: 'valid' }
          connections.push(json)
        } else json.items = connections
      } else if (path.endsWith('/regions')) {
        json.items = [{ fault_domain: 'west', state: 'healthy', verified: true, revision: '1' }]
      } else if (path.endsWith('/waf-policies')) {
        json.items = policies
      } else if (path.endsWith('/waf-events')) {
        if (new URL(req.url()).searchParams.has('cursor')) {
          json.items = [{ ...event, decision: 'challenge', status: 403, request_id: 'bb'.repeat(16) }]
        } else json = { items: [event], next_cursor: 'page-2' }
      } else if (path.endsWith('/waf-stats')) {
        json.items = [{ policy_id: 'first', priority: 10, decision: 'rate_limit', hits: '1256' }]
      } else if (path.endsWith('/waf')) {
        if (req.method() === 'PUT') binding = { ...req.postDataJSON(), revision: '2' }
        if (!binding) return route.fulfill({ status: 404, json: {} })
        json = binding
      } else if (path.endsWith('/steering')) {
        json = { site_id: 'site', ready_regions: ['west'], claims: [current] }
      } else if (path.endsWith('/steering/claim') && req.method() === 'PUT') {
        const body = req.postDataJSON()
        current = { ...current, ...body, state: 'active',
          desired: [{ type: 'A', geo_rule: body.geo_rules[0], values: ['192.0.2.5'] }] }
      } else if (req.method() === 'DELETE') {
        current = { claim_id: 'claim', domain: 'www.example.com', state: 'unconfigured', desired: [] }
      }
      return route.fulfill({ json })
    })
    await page.goto(server.resolvedUrls.local[0])
    await page.getByText('新增 DNS 连接', { exact: true }).click()
    assert.equal(await page.locator('[name=steering_connection] option[value=unrelated]').count(), 0)
    await page.selectOption('[name=dns_provider]', provider)
    await fill('dns_zone', 'example.com')
    await fill('dns_credential', credentials)
    await click('验证并保存')
    await page.locator('[name=steering_connection] option[value=connection]').waitFor({ state: 'attached' })
    assert.equal(await page.inputValue('[name=dns_credential]'), '')
    assert.deepEqual(writes[0].body, { zone: 'example.com', provider, credentials: { token: credentials } })
    await click('添加区域规则')
    const rule = { region: 'west' }
    if (provider === 'dnspod') {
      rule.line = 'Europe'
      await fill('geo_line', rule.line)
    } else {
      rule.latitude = 0
      rule.longitude = -115.14
      await fill('geo_latitude', '0')
      await fill('geo_longitude', '-115.14')
    }
    await click('启用调度')
    await page.getByText(/west.*192\.0\.2\.5/).first().waitFor()
    assert.deepEqual(writes[1].body, { connection_id: 'connection', ttl_seconds: 300, geo_rules: [rule] })
    assert.equal(writes[1].headers['if-match'], '*')
    assert.equal(await page.locator('[name=steering_connection]').isDisabled(), true)
    assert.equal(await page.locator('[name=geo_region]').inputValue(), 'west')
    assert.equal((await page.content()).includes(credentials), false)
    await page.setViewportSize({ width: 390, height: 844 })
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390)
    page.on('dialog', dialog => dialog.accept())
    await click('停用并清理记录')
    await page.getByRole('button', { name: '启用调度', exact: true }).waitFor()
    assert.equal(writes[2].method, 'DELETE')
    const picker = page.locator('[name=cdn_waf_policy]')
    const mode = page.locator('[name=cdn_waf_mode]')
    assert.equal(await mode.inputValue(), provider === 'bunny' ? 'observe' : 'enforce')
    await picker.selectOption('second')
    assert.equal(await mode.inputValue(), 'observe')
    await page.getByText(/SQL 注入 v1 或 托管检测 跨站脚本/).waitFor()
    const stats = page.getByRole('region', { name: '近 24 小时规则统计' })
    await stats.getByText('1,256').waitFor()
    const events = page.getByRole('region', { name: 'WAF 安全事件' })
    await events.getByText('超限拦截').waitFor()
    await events.getByText('登录频率保护 v2 · #10').waitFor()
    await events.getByRole('button', { name: '下一页' }).click()
    await events.getByText('要求验证').waitFor()
    await events.getByRole('button', { name: '上一页' }).click()
    await events.getByText('超限拦截').waitFor()
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390)
    if (provider === 'dnspod') {
      await mkdir('dist/screenshots', { recursive: true })
      const panel = page.locator('.operation-section').first()
      await panel.screenshot({ path: 'dist/screenshots/EdgeWAFPortal-mobile.png' })
      await page.setViewportSize({ width: 1080, height: 1040 })
      await panel.screenshot({ path: 'dist/screenshots/EdgeWAFPortal.png' })
    }
    await click('保存 WAF')
    await page.getByText(/WAF 配置已保存/).waitFor()
    assert.deepEqual(writes[3].body, { policy_id: 'second', mode: 'observe' })
    assert.equal(writes[3].headers['if-match'], '1')
    console.log('OK  WAF template modes, historical rule versions, event paging and site binding')
    assert.ok(writes.every(w => w.headers['idempotency-key'] && w.headers['x-csrf-token'] === 'test-csrf'))
    assert.deepEqual(errors, [])
    await page.close()
    console.log('OK  ' + provider + ' credential entry, geographic rule, mobile layout and withdrawal')
  }
} finally {
  await browser?.close()
  await server.close()
}
