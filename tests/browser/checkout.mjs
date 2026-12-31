import { exerciseWorkspaceNavigation, navigate } from './navigation.mjs'
import { exerciseTicketPaging } from './tickets.mjs'
import { exerciseWAF } from './waf.mjs'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { chromium } from 'playwright-core'
import { buyForward } from './forward.mjs'
import { exerciseSubscriptions } from './subscription.mjs'
import { exerciseMachines } from './machines.mjs'
import { exerciseAccount, exerciseCustomers } from './account.mjs'
import { exercisePublications } from './publications.mjs'
import { exerciseCatalog } from './catalog.mjs'
import { exerciseRouting } from './routing.mjs'

const read = name => readFileSync(join(process.argv[2], name), 'utf8').trim()
const [, portal, consoleURL] = read('api.log').match(
  /Portal (https:\/\/localhost:\d+) +Console (https:\/\/127\.0\.0\.1:\d+)/)
function code(email, purpose) {
  return read('mailbox.jsonl').split('\n').map(JSON.parse)
    .findLast(x => x.email === email && x.purpose === purpose)?.code
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
try {
  const context = await browser.newContext({
    ignoreHTTPSErrors: true, locale: 'zh-CN', timezoneId: 'Asia/Shanghai',
    viewport: { width: 1390, height: 900 }
  })
  context.setDefaultTimeout(10000)
  const errors = []
  async function open(url) {
    const page = await context.newPage()
    page.on('pageerror', err => errors.push(err.name))
    page.on('response', res => {
      if (res.status() >= 400 && !(res.status() === 401 && res.url().endsWith('/me'))) {
        errors.push(res.status())
      }
    })
    await page.goto(url)
    return page
  }
  const click = (page, name) => page.getByRole('button', { name, exact: true }).click()
  async function credentials(page, email, password) {
    await page.bringToFront()
    await page.locator('input[name=email]').fill(email)
    await page.locator('input[name=password]').fill(password)
  }
  async function capture(page, name) {
    for (const width of [1390, 390]) {
      await page.setViewportSize({ width, height: width > 500 ? 900 : 844 })
      await page.evaluate(() => document.fonts.ready)
      await page.evaluate(() => window.scrollTo(0, 0))
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
      const file = name + (width > 500 ? '' : '-mobile') + '.png'
      assert.equal(await page.locator('[data-sensitive]').count(), 0)
      await page.screenshot({
        path: join('dist', 'screenshots', file), fullPage: true,
        mask: [page.locator('[data-sensitive], input[type=password]')]
      })
    }
  }

  const user = 'customer-' + randomBytes(3).toString('hex') + '@example.test'
  const customer = await open(portal)
  await click(customer, '注册新账户')
  await credentials(customer, user, randomBytes(16).toString('hex'))
  await click(customer, '获取验证码')
  await customer.getByRole('status').waitFor()
  await customer.locator('#code').fill(code(user, 'register'))
  await click(customer, '注册并登录')
  await click(customer, '获取报价')
  const receipt = customer.waitForResponse(res =>
    res.request().method() === 'POST' && res.url().endsWith('/orders'))
  await click(customer, '确认下单')
  const order = (await (await receipt).json()).resource_id
  assert.match(order, /^[0-9a-f]{32}$/)
  await customer.getByText('待付款').first().waitFor()
  await customer.reload()
  const section = (page, name) => page.getByRole('region', { name, exact: true })
  const customerOrders = section(customer, '订单记录')
  await customerOrders.getByText(order).waitFor()
  // Present an unresolved provider receipt for one refresh, then resume the
  // real sandbox order. The portal must not invite a second checkout.
  await customer.route('**/organizations/*/orders', async route => {
    const response = await route.fetch()
    const json = await response.json()
    assert.equal(json.items[0].payment_pending, false)
    json.items[0].payment_pending = true
    await route.fulfill({ response, json })
  }, { times: 1 })
  await click(customerOrders, '刷新订单')
  await customerOrders.getByText('等待支付确认').waitFor()
  await customerOrders.getByText('请勿重复付款').waitFor()
  assert.equal(await customerOrders.getByRole('button', { name: '去支付' }).count(), 0)
  await click(customerOrders, '刷新订单')
  await click(customer, '去支付')
  await customer.getByRole('dialog').getByText(order).waitFor()
  await click(customer, '取消')
  await customerOrders.getByText('待付款').waitFor()
  await click(customer, '去支付')
  const attempt = customer.waitForResponse(res => res.url().endsWith('/checkout'))
  await click(customer, '确认模拟付款')
  assert.equal((await (await attempt).json()).state, 'succeeded')
  await customerOrders.getByText('已完成', { exact: true }).waitFor()
  await click(customer, '合同与权益')
  await section(customer, '项目权益').getByText('生效中').waitFor()
  await section(customer, '组织合同').getByText(order).waitFor()
  await click(customer, '交易与退款')
  await section(customer, '交易流水').getByText(order).waitFor()
  await customer.reload()
  await section(customer, '交易流水').getByText(order).waitFor()
  await click(customer, '合同与权益')
  await section(customer, '组织合同').getByText(order).waitFor()
  await section(customer, '项目权益').getByRole('cell', { name: '订阅代理', exact: true }).waitFor()
  await click(customer, '管理订阅代理')
  await section(customer, 'sing-box 订阅').waitFor()
  await customer.goBack()
  await section(customer, '项目权益').getByText('生效中').waitFor()
  await click(customer, '订单记录')
  await customerOrders.getByText('已完成', { exact: true }).waitFor()
  assert.equal(await customer.getByRole('button', { name: '去支付' }).count(), 0)
  await capture(customer, 'EdgeOrders')
  await exerciseWorkspaceNavigation(customer, portal)
  await exerciseTicketPaging(customer, portal, click)

  await navigate(customer, '选购服务')
  await customer.getByRole('radiogroup', { name: '服务套餐' }).waitFor()
  await capture(customer, 'EdgePortal')
  await customer.getByRole('radio', { name: /订阅代理/ }).check()
  await click(customer, '获取报价')
  const pendingCreated = customer.waitForResponse(res =>
    res.request().method() === 'POST' && res.url().endsWith('/orders'))
  await click(customer, '确认下单')
  const pendingId = (await (await pendingCreated).json()).resource_id
  const pendingRow = customerOrders.locator('tbody tr').filter({ hasText: pendingId })
  await pendingRow.getByText('待付款', { exact: true }).waitFor()
  await click(pendingRow, '取消订单')
  let cancelDialog = customer.getByRole('dialog', { name: '取消订单？' })
  await click(cancelDialog, '保留订单')
  await pendingRow.getByText('待付款', { exact: true }).waitFor()
  let cancellationKey
  await customer.route('**/orders/*/cancellations', async route => {
    cancellationKey = route.request().headers()['idempotency-key']
    const response = await route.fetch()
    assert.ok(response.ok())
    await route.abort()
  }, { times: 1 })
  await click(pendingRow, '取消订单')
  cancelDialog = customer.getByRole('dialog', { name: '取消订单？' })
  await cancelDialog.getByLabel('取消原因').fill('Browser test cancellation')
  await click(cancelDialog, '确认取消订单')
  await cancelDialog.getByRole('alert').waitFor()
  const retryCancellation = customer.waitForRequest(req => req.method() === 'POST'
    && req.url().endsWith('/cancellations'))
  await click(cancelDialog, '确认取消订单')
  assert.ok(cancellationKey)
  assert.equal((await retryCancellation).headers()['idempotency-key'], cancellationKey)
  await cancelDialog.waitFor({ state: 'hidden' })
  await pendingRow.getByText('已取消', { exact: true }).waitFor()
  assert.equal(await pendingRow.getByRole('button', { name: '去支付' }).count(), 0)

  // Simulate another order page and a test channel. The mandate must use
  // the live contract price even when the original purchase is off-page.
  await customer.route('**/organizations/*/orders', route => route.fulfill({ json: { items: [] } }), { times: 1 })
  const stripe = { provider: 'stripe', name: 'Stripe Test', id: '7'.repeat(32) }
  await customer.route('**/organizations/*/payment-methods', route => route.fulfill({ json: { items: [stripe] } }), { times: 1 })
  await customer.route('**/contracts/*/renewal-mandates', route => route.fulfill({ json: {} }), { times: 1 })
  await customer.reload()
  await customerOrders.getByText('暂无订单').waitFor()
  await click(customer, '合同与权益')
  await click(customer, '开启自动续费')
  const mandateDialog = customer.getByRole('dialog', { name: '开启自动续费' })
  await mandateDialog.getByText(/29\.00/).waitFor()
  await mandateDialog.getByLabel('Stripe 支付方式引用').fill('pm_local_fixture')
  const mandate = customer.waitForRequest(req => req.url().endsWith('/renewal-mandates'))
  await click(mandateDialog, '确认开启')
  assert.equal((await mandate).postDataJSON().max_minor, '2900')
  await mandateDialog.waitFor({ state: 'hidden' })
  await click(customer, '订单记录')
  await customer.reload()
  await customerOrders.getByText(order).waitFor()
  console.log('OK  Chromium unresolved checkout and per-contract cap with simulated Stripe responses')

  // Commit a partial refund request, then lose the first response in transit.
  // A second submit must recover the same request without reserving more money.
  await customer.route('**/orders/*/refund-requests', async route => {
    const response = await route.fetch()
    assert.ok(response.ok())
    await route.abort()
  }, { times: 1 })
  await click(customerOrders, '申请退款')
  const refundDialog = customer.getByRole('dialog', { name: '申请退款' })
  const amount = refundDialog.getByLabel('退款金额（元）')
  assert.equal(await amount.inputValue(), '29.00')
  await amount.fill('0.01')
  await refundDialog.getByLabel('退款原因').fill('Test partial refund')
  await click(refundDialog, '提交退款申请')
  await refundDialog.getByRole('alert').waitFor()
  await click(refundDialog, '提交退款申请')
  await refundDialog.waitFor({ state: 'hidden' })
  await click(customer, '交易与退款')
  const refunds = section(customer, '退款记录')
  await refunds.getByText('待审批').waitFor()
  assert.equal(await refunds.locator('tbody tr').count(), 1)

  const employee = await open(consoleURL)
  const staff = 'finance@example.test'
  await credentials(employee, staff, read('staff-password'))
  await click(employee, '登录')
  const field = employee.locator('input[name=code]')
  await field.waitFor()
  await field.fill(code(staff, 'staff_mfa'))
  const orders = employee.waitForResponse(res => res.url().endsWith('/admin/orders'))
  await click(employee, '验证并登录')
  const row = (await (await orders).json()).items.find(item => item.id === order)
  assert.ok(row)
  assert.equal(row.id, order)
  assert.equal(row.state, 'completed')
  assert.equal(row.amount_minor, '2900')
  await section(employee, '订单记录').getByText(order).waitFor()
  await section(employee, '入账记录').getByText(order).waitFor()
  await section(employee, '入账记录').getByText('已入账').waitFor()
  await section(employee, '退款审批与执行').getByText(/[¥￥]0\.01/).waitFor()
  const reconciliation = section(employee, '渠道对账')
  await reconciliation.getByRole('combobox').selectOption({ index: 1 })
  await reconciliation.getByLabel('营业日').fill('2001-01-01')
  await reconciliation.getByLabel('渠道净额（分）').fill('-1')
  await click(reconciliation, '执行对账')
  const totals = section(employee, '渠道对账结果')
  await totals.getByText('2001-01-01', { exact: true }).waitFor()
  await totals.getByText(/-[¥￥]0\.01/).waitFor()
  console.log('OK  Chromium lost refund acknowledgement, one reservation, signed CNY totals and business date')
  await capture(employee, 'EdgeConsole')
  await click(employee, '退出登录')
  await employee.getByText('员工登录', { exact: true }).waitFor()
  await exerciseRouting({ employee, credentials, click, read, code, capture })
  await exerciseWAF({ employee, credentials, click, read, code, capture })
  await exerciseCatalog({ employee, customer, credentials, click, read, code, capture })
  await buyForward(customer, click)
  await exerciseSubscriptions(customer, click, capture)
  await exerciseMachines({ open, consoleURL, credentials, click, read, capture, code, customer })
  await exercisePublications({ browser, employee, customer, portal, credentials, click, read, code, capture })
  await click(customer, '退出登录')
  await customer.getByText('登录工作台', { exact: true }).waitFor()
  await exerciseAccount({ customer, browser, portal, user, credentials, click, code, capture })
  await exerciseCustomers({ employee, user, credentials, click, read, code, capture })
  assert.deepEqual(errors, [])
  console.log('OK  Chromium sandbox payment, grants, contract, receipts, session restore, staff MFA, logout, desktop and mobile')
} finally {
  await browser.close()
}
