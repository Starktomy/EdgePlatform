import assert from 'node:assert/strict'

export async function buyForward(customer, click) {
  await customer.bringToFront()
  const region = customer.getByRole('region', { name: 'HTTP / SOCKS5 账号' })
  await region.getByText('当前项目暂无可用权益', { exact: false }).waitFor()
  assert.equal(await region.locator('[name=proxy_username]').count(), 0)
  await customer.getByRole('radio', { name: /正向代理/ }).check()
  await click(customer, '获取报价')
  const created = customer.waitForResponse(res =>
    res.request().method() === 'POST' && res.url().endsWith('/orders'))
  await click(customer, '确认下单')
  const order = (await (await created).json()).resource_id
  const row = customer.getByRole('region', { name: '订单记录' }).locator('tbody tr').filter({ hasText: order })
  await click(row, '去支付')
  await customer.getByRole('dialog').getByText(order).waitFor()
  await click(customer, '确认模拟付款')
  await row.getByText('已完成', { exact: true }).waitFor()
  await customer.getByRole('region', { name: '项目权益' }).getByText('HTTP / SOCKS5 代理', { exact: true }).waitFor()
  await region.locator('[name=proxy_username]').waitFor()
}

export async function exerciseForward(customer, click, capture) {
  await customer.bringToFront()
  const region = customer.getByRole('region', { name: 'HTTP / SOCKS5 账号' })
  const username = 'browser_forward'
  const row = region.locator('tbody tr').filter({ hasText: username })
  const secret = region.locator('[data-sensitive]')
  async function checkPassword() {
    await secret.waitFor()
    // Assert inside Chromium. A failure must not print the credential.
    assert.equal(await secret.locator('code').evaluate(el => /^[A-Za-z0-9_-]{32}$/.test(el.textContent)), true)
    await click(region, '我已保存')
    await secret.waitFor({ state: 'detached' })
  }
  await region.locator('[name=proxy_username]').fill(username)
  await click(region, '创建并生成密码')
  await checkPassword()
  await row.getByText('密码版本 1', { exact: true }).waitFor()
  await row.getByText('可用', { exact: true }).waitFor({ timeout: 30000 })
  await row.getByText('随合同续费', { exact: true }).waitFor()
  await row.getByText(/^HTTP 127\.0\.0\.1:\d+$/).waitFor()
  await row.getByText(/^SOCKS5 127\.0\.0\.1:\d+$/).waitFor()
  assert.equal(await region.locator('[name=proxy_username]').count(), 0)
  await capture(customer, 'EdgeForward')
  await click(row, '换密')
  await checkPassword()
  await row.getByText('密码版本 2', { exact: true }).waitFor()
  await row.getByText('可用', { exact: true }).waitFor({ timeout: 30000 })
  await customer.reload()
  await row.getByText('密码版本 2', { exact: true }).waitFor()
  assert.equal(await secret.count(), 0)
  await click(row, '撤销')
  const dialog = customer.getByRole('dialog', { name: '撤销 ' + username + '？' })
  await click(dialog, '取消')
  await click(row, '撤销')
  await click(dialog, '确认撤销')
  await row.getByText('已撤销', { exact: true }).waitFor()
  await region.locator('[name=proxy_username]').waitFor()
  assert.equal(await row.getByRole('button', { name: '换密' }).count(), 0)
  console.log('OK  Chromium paid forward entitlement, HTTP/SOCKS5 account activation, rotation and revocation')
}
