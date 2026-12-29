// Exercise the portal with a local HTTP fixture. No live DNS zone is modified.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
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
      } else if (path.endsWith('/waf')) {
        return route.fulfill({ status: 404, json: {} })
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
    assert.ok(writes.every(w => w.headers['idempotency-key'] && w.headers['x-csrf-token'] === 'test-csrf'))
    assert.deepEqual(errors, [])
    await page.close()
    console.log('OK  ' + provider + ' credential entry, geographic rule, mobile layout and withdrawal')
  }
} finally {
  await browser?.close()
  await server.close()
}
