import { navigate } from './navigation.mjs'
import assert from 'node:assert/strict'

export async function exerciseSubscriptions(customer, click, capture) {
  await customer.bringToFront()
  await navigate(customer, '订阅代理')
  const region = customer.getByRole('region', { name: 'sing-box 订阅', exact: true })
  const name = region.locator('[name=subscription_name]')
  await name.waitFor()
  await name.fill('browser_sub')

  const created = customer.waitForResponse(res =>
    res.request().method() === 'POST' && res.url().endsWith('/proxy/subscriptions'))
  await click(region, '创建订阅')
  assert.equal((await created).status(), 200)

  const secret = region.locator('[data-sensitive]')
  await secret.waitFor()
  const firstLink = await secret.locator('code').textContent()
  assert.match(firstLink ?? '', /^https:\/\/localhost:\d+\/s\/[A-Za-z0-9_-]{43}$/)
  assert.equal(await customer.evaluate(text => Object.values(localStorage).some(value => String(value).includes(text)), firstLink), false)
  await click(region, '我已保存')
  await secret.waitFor({ state: 'detached' })

  const row = region.locator('tbody tr').filter({ hasText: 'browser_sub' })
  await row.getByText('可用', { exact: true }).waitFor()
  await row.getByText('0 条', { exact: false }).waitFor()

  await customer.reload()
  await row.waitFor()
  assert.equal(await region.locator('[data-sensitive]').count(), 0)

  await click(row, '换链接')
  let dialog = customer.getByRole('dialog')
  await dialog.getByRole('heading', { name: '更换订阅链接？' }).waitFor()
  await click(dialog, '确认更换')
  const secondSecret = region.locator('[data-sensitive]')
  await secondSecret.waitFor()
  const secondLink = await secondSecret.locator('code').textContent()
  assert.notEqual(secondLink, firstLink)
  await click(region, '我已保存')
  await secondSecret.waitFor({ state: 'detached' })

  await click(row, '换身份和链接')
  dialog = customer.getByRole('dialog')
  await dialog.getByRole('heading', { name: '更换订阅身份和链接？' }).waitFor()
  await click(dialog, '确认更换')
  const thirdSecret = region.locator('[data-sensitive]')
  await thirdSecret.waitFor()
  const thirdLink = await thirdSecret.locator('code').textContent()
  assert.notEqual(thirdLink, secondLink)
  await click(region, '我已保存')
  await thirdSecret.waitFor({ state: 'detached' })
  await row.getByText('v2', { exact: true }).waitFor()

  await click(row, '撤销')
  dialog = customer.getByRole('dialog')
  await dialog.getByRole('heading', { name: '撤销 browser_sub？' }).waitFor()
  await click(dialog, '取消')
  await click(row, '撤销')
  await click(dialog, '确认撤销')
  await row.getByText('已撤销', { exact: true }).waitFor()
  assert.equal(await row.getByRole('button', { name: '换链接' }).count(), 0)

  await capture(customer, 'EdgeSubscriptions')
  console.log('OK  Chromium sing-box subscription issuance, one-time links, rotation and revocation')
}
