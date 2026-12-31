import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { readFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { once } from 'node:events'
import { promisify } from 'node:util'
import { createServer } from 'node:net'
import { exerciseEgress } from './proxy.mjs'
import { exerciseForward } from './forward.mjs'

export async function exerciseMachines({ open, consoleURL, credentials, click, read, capture, code, customer }) {
  const dir = process.argv[2]
  const work = await mkdtemp(join(tmpdir(), 'edge-browser-'))
  const children = []
  // Reserve the allowed loopback target without exposing a service. The
  // independent Python smoke drives HTTP/SOCKS5 traffic through the worker.
  const target = createServer(socket => socket.destroy())
  try {
    const page = await open(consoleURL)
    const email = 'machine@example.test'
    await credentials(page, email, read('machine-password'))
    await click(page, '登录')
    const field = page.locator('input[name=code]')
    await field.waitFor()
    await field.fill(code(email, 'staff_mfa'))
    await click(page, '验证并登录')
    await page.locator('input[name=machine]').fill('edge-lab-01')
    await page.locator('input[name=domain]').fill('local-a')
    const proxyOption = page.getByRole('checkbox', { name: /启用正向代理/ })
    assert.equal(await proxyOption.isChecked(), false)
    await proxyOption.check()
    await click(page, '创建节点')
    await page.locator('tbody tr').getByText('正向代理', { exact: true }).waitFor()
    assert.equal(await proxyOption.isDisabled(), true)
    const bulk = page.locator('section').filter({ hasText: '受限批量接入令牌' }).last()
    await bulk.getByLabel('名称前缀').fill('bulk-browser')
    await bulk.getByLabel('故障域').fill('local-b')
    const issuing = page.waitForResponse(res => res.request().method() === 'POST' && res.url().endsWith('/discovery-tokens'))
    await click(bulk, '签发批量令牌')
    const batch = await (await issuing).json()
    const guide = page.locator('[data-sensitive]')
    await guide.getByRole('button', { name: '下载批量令牌' }).waitFor()
    assert.equal(batch.value.length, 43)
    assert.equal(await page.evaluate(value => document.body.innerText.includes(value), batch.value), false)
    await click(guide, 'Docker 容器 (纯 CDN/代理)')
    assert.equal((await guide.locator('pre').innerText()).includes(batch.value), false)
    await click(guide, 'Linux 一键脚本 (Debian/Ubuntu/Alpine)')
    await page.evaluate(() => window.dispatchEvent(new Event('blur')))
    assert.ok(await guide.getByRole('button', { name: '下载批量令牌' }).isVisible())
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')))
    await guide.waitFor({ state: 'detached' })
    const batchRow = bulk.locator('tbody tr').filter({ hasText: 'bulk-browser' })
    await click(batchRow, '撤销')
    await batchRow.waitFor({ state: 'detached' })
    await bulk.getByLabel('只看有效令牌').uncheck()
    await batchRow.getByText('已撤销', { exact: true }).waitFor()
    await bulk.getByLabel('只看有效令牌').check()
    await batchRow.waitFor({ state: 'detached' })
    target.listen(0, '127.0.0.1')
    await once(target, 'listening')
    async function enroll(name) {
      await click(page.locator('tbody tr').filter({ hasText: name }), '签发令牌')
      const wizard = page.locator('[data-sensitive]')
      const linux = await wizard.locator('pre').innerText()
      await click(wizard, 'Docker 容器 (纯 CDN/代理)')
      const docker = await wizard.locator('pre').innerText()
      await click(wizard, 'Linux 一键脚本 (Debian/Ubuntu/Alpine)')
      const downloading = page.waitForEvent('download')
      await click(page, '下载一次性令牌')
      const download = await downloading
      const id = download.suggestedFilename().match(/^enroll-([0-9a-f]{32})\.token$/)[1]
      const token = join(work, 'enroll.token')
      const state = join(work, name + '-state')
      const node = join(dir, 'edge-node')
      const endpoints = [read('control-1.addr'), read('control-2.addr')].join(',')
      await download.saveAs(token)
      await download.delete()
      const secret = (await readFile(token, 'utf8')).trim()
      assert.equal(secret.length, 43)
      for (const command of [linux, docker]) {
        assert.equal(command.includes(secret), false)
        assert.ok(command.includes('/root/edge-enroll/enrollment.token'))
      }
      assert.equal(await page.evaluate(value => document.body.innerText.includes(value), secret), false)
      await click(wizard, '关闭向导')
      const enrolled = await promisify(execFile)(node, ['enroll', '--state', state,
        '--endpoints', endpoints, '--token-file', token, '--ca', join(dir, 'machine-ca.pem')],
        { timeout: 15000 })
      assert.equal(enrolled.stdout.trim(), id)
      const proxy = join(work, name + '-proxy')
      await mkdir(proxy, { mode: 0o700 })
      await writeFile(join(proxy, 'proxy.json'), JSON.stringify({
        version: 1, allowed_sources: ['127.0.0.2', '::1']
      }), { mode: 0o600 })
      const worker = spawn(join(dir, 'edge-proxy'), [
        '--state', proxy, '--allow-target', '127.0.0.1:' + target.address().port
      ], { stdio: 'ignore' })
      children.push(worker)
      await once(worker, 'spawn')
      const proc = spawn(node, ['run', '--state', state, '--proxy-state', proxy], { stdio: 'ignore' })
      children.unshift(proc)
      await once(proc, 'spawn')
    }
    await enroll('edge-lab-01')
    // No manual refresh. The visible page tracks the new control session.
    await page.getByText('在线', { exact: true }).waitFor({ timeout: 12000 })
    await page.locator('tbody tr').filter({ hasText: 'edge-lab-01' }).getByText('sing-box 1.14', { exact: true }).waitFor({ timeout: 12000 })
    await click(page, '链路探测')
    await page.getByText('探测成功').waitFor()
    await page.getByText('回执编号', { exact: false }).waitFor()
    await capture(page, 'EdgeMachines')
    await exerciseForward(customer, click, capture)
    async function enrollSubscription() {
      await page.bringToFront()
      await page.locator('input[name=machine]').fill('edge-lab-02')
      await page.locator('input[name=domain]').fill('local-b')
      await click(page, '创建节点')
      await enroll('edge-lab-02')
      await page.locator('tbody tr').filter({ hasText: 'edge-lab-02' }).getByText('在线', { exact: true }).waitFor({ timeout: 15000 })
      await page.locator('tbody tr').filter({ hasText: 'edge-lab-02' }).getByText('sing-box 1.14', { exact: true }).waitFor({ timeout: 12000 })
      const portCheck = createServer()
      portCheck.listen(0, '127.0.0.1')
      await once(portCheck, 'listening')
      const port = portCheck.address().port
      portCheck.close()
      await once(portCheck, 'close')
      return port
    }
    await exerciseEgress({ browser: page.context().browser(), consoleURL, credentials, click, read, capture, code, enrollSubscription, customer })
    await page.bringToFront()
    for (const name of ['edge-lab-01', 'edge-lab-02']) {
      const row = page.locator('tbody tr').filter({ hasText: name })
      await click(row, '撤销')
      await page.getByLabel('撤销原因').fill('结束本机测试')
      await click(page, '确认撤销')
      await row.getByText('已撤销', { exact: true }).waitFor()
    }
    await click(page, '退出登录')
    await page.getByText('员工登录', { exact: true }).waitFor()
    console.log('OK  Chromium operator, token download, real node enrollment, probe, revoke')
  } finally {
    for (const child of children) {
      if (!child?.pid || child.exitCode !== null || child.signalCode !== null) continue
      const exited = once(child, 'exit')
      child.kill('SIGTERM')
      const kill = setTimeout(() => child.kill('SIGKILL'), 8000)
      try { await exited } finally { clearTimeout(kill) }
    }
    target.close()
    await rm(work, { recursive: true, force: true })
  }
}
