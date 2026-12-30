// Mount the deployment form against two independent machine snapshots.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'

const root = fileURLToPath(new URL('../../apps/console/', import.meta.url))
const { createServer } = await import(createRequire(root + 'package.json').resolve('vite'))
const server = await createServer({
  root, server: { host: '127.0.0.1', port: 0, fs: { allow: [root, root + '../../packages/ui'] } },
  plugins: [{
    name: 'test-cdn-budgets', enforce: 'pre',
    load(id) {
      if (id !== root + 'src/main.ts') return
      return `
        import { createApp } from 'vue'
        import '../../../packages/ui/base.css'
        import Deployment from './CDNDeployment.vue'
        createApp(Deployment, { siteId: 'site', siteLabel: 'www.example.com', csrf: 'test-csrf' }).mount('#app')
      `
    }
  }]
})
let browser
try {
  await server.listen()
  browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
  const page = await browser.newPage({ viewport: { width: 1080, height: 860 } })
  page.setDefaultTimeout(8000)
  const errors = []
  page.on('pageerror', err => errors.push(err.message))
  const writes = []
  const a = 'aa'.repeat(16)
  const b = 'bb'.repeat(16)
  const machines = [a, b].map((id, i) => ({ id, name: 'CDN ' + i, lifecycle: 'online', fault_domain: 'region-' + i }))
  const budgets = {
    [a]: { listen: '[2001:db8::1]:443', auto_renew: true, renew_seconds: 300, cache_limits: { memory_mib: 16, disk_mib: 512 } },
    [b]: { listen: '192.0.2.10:443', auto_renew: false, cache_limits: { memory_mib: 64, disk_mib: 0 } }
  }
  await page.route('**/api/v1/**', async route => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (path.endsWith('/placement')) return route.fulfill({ status: 404, json: {} })
    let json = { items: [] }
    if (path.endsWith('/machines')) json = { items: machines }
    if (path.endsWith('/releases')) {
      const id = path.split('/').at(-2)
      if (request.method() === 'POST') {
        const body = request.postDataJSON()
        writes.push({ id, body })
        if (body.cache_limits) budgets[id].cache_limits = body.cache_limits
      }
      json = { ...budgets[id], state: 'verified', verified: true, revision: String(1 + writes.length),
        expires_at: '2027-01-01T00:00:00Z', assignment_id: 'cc'.repeat(16) }
    }
    await route.fulfill({ json })
  })
  await page.goto(server.resolvedUrls.local[0])
  const button = name => page.getByRole('button', { name, exact: true })
  const field = name => page.locator('[name=cdn_' + name + ']')
  const memory = field('cache_memory_mib')
  const disk = field('cache_disk_mib')
  await page.getByText(/内存 16 MiB · 磁盘 512 MiB/).waitFor()
  await button('调整缓存').click()
  await memory.fill('48')
  await field('release_machine').selectOption(b)
  await page.getByText(/内存 64 MiB · 磁盘 关闭/).waitFor()
  assert.equal(await memory.count(), 0)
  assert.equal(await field('release_listen').inputValue(), budgets[b].listen)
  await button('调整缓存').click()
  assert.equal(await memory.inputValue(), '64')
  assert.equal(await disk.inputValue(), '0')
  await disk.fill('16385')
  assert.equal(await disk.evaluate(input => input.checkValidity()), false)
  await button('取消调整').click()
  await button('发布完整快照').click()
  await page.getByText(/已提交完整快照版本 v2/).waitFor()
  assert.deepEqual(writes, [{ id: b, body: { listen: budgets[b].listen, auto_renew: false, expires_in_seconds: 86400 } }])
  await field('release_machine').selectOption(a)
  await button('调整缓存').click()
  await page.setViewportSize({ width: 390, height: 844 })
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390)
  await memory.fill('0')
  await disk.fill('1024')
  await button('发布完整快照').click()
  await page.getByText(/内存 关闭 · 磁盘 1024 MiB/).waitFor()
  assert.deepEqual(writes[1], { id: a, body: { listen: budgets[a].listen, auto_renew: true,
    expires_in_seconds: 300, cache_limits: { memory_mib: 0, disk_mib: 1024 } } })
  assert.deepEqual(errors, [])
  console.log('OK  Machine switches, limits, cancellation, renewal, IPv6 and mobile cache controls')
} finally {
  await browser?.close()
  await server.close()
}
