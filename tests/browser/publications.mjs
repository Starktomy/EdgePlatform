import { navigate } from './navigation.mjs'
import assert from 'node:assert/strict'

export async function exercisePublications({ browser, employee, customer, portal, credentials, click, read, code, capture }) {
  const address = 'support@example.test'
  await credentials(employee, address, read('staff-password'))
  await click(employee, '登录')
  const field = employee.locator('input[name=code]')
  await field.waitFor()
  await field.fill(code(address, 'staff_mfa'))
  await click(employee, '验证并登录')
  await click(employee, '内容与消息')
  const customerID = await customer.evaluate(async () => (await (await fetch('/api/v1/me')).json()).id)
  const text = '正常的纯文本 <strong>此处不应加粗</strong>'
  const history = employee.getByRole('region', { name: '发布记录' })
  async function publish(kind, title) {
    await click(employee, kind)
    if (kind === '知识库') await employee.getByLabel('分类', { exact: true }).fill('入门')
    if (kind === '站内信') await employee.getByLabel('收件人客户编号').fill(customerID)
    await employee.getByLabel('标题', { exact: true }).fill(title)
    await employee.getByLabel('正文', { exact: true }).fill(text)
    await click(employee, '预览内容')
    const preview = employee.getByRole('region', { name: '发布预览' })
    await preview.getByText(text, { exact: true }).waitFor()
    await click(preview, '确认发布')
    await history.getByText(title, { exact: true }).waitFor()
  }

  await publish('公告', '服务公告')
  await publish('站内信', '账户专属消息')
  await publish('知识库', '开始使用')
  await click(history, '修订')
  await employee.getByLabel('标题', { exact: true }).fill('开始使用新版')
  await click(employee, '预览内容')
  await click(employee, '确认发布')
  await history.getByText('开始使用新版', { exact: true }).waitFor()
  await capture(employee, 'EdgePublications')

  await customer.bringToFront()
  await navigate(customer, '消息与帮助')
  const inbox = customer.getByRole('region', { name: '消息中心' })
  await inbox.getByText('账户专属消息').waitFor()
  await inbox.getByText('服务公告').waitFor()
  await click(inbox.locator('article').filter({ hasText: '账户专属消息' }), '标为已读')
  await inbox.getByText('站内信 · 已读').waitFor()
  await click(customer, '工单回复提醒已开启')
  await customer.getByRole('button', { name: '工单回复提醒已关闭' }).waitFor()
  await customer.getByText('开始使用新版', { exact: false }).click()
  await capture(customer, 'EdgeInbox')

  const guest = await browser.newPage({ ignoreHTTPSErrors: true })
  try {
    await guest.goto(portal)
    await click(guest, '知识库')
    await guest.getByLabel('搜索知识库').fill('入门')
    const search = guest.waitForResponse(res => res.url().includes('/public/knowledge?search='))
    await click(guest, '搜索')
    await search
    await guest.locator('summary').filter({ hasText: '开始使用新版' }).click()
    await guest.getByText(text, { exact: true }).waitFor()
    assert.equal(await guest.locator('details strong').count(), 0)
    assert.equal(await guest.getByText('账户专属消息').count(), 0)
    await employee.bringToFront()
    await click(history, '撤回')
    await click(history, '确认撤回')
    await employee.getByText('内容已撤回。').waitFor()
    await guest.bringToFront()
    await click(guest, '刷新文章')
    await guest.getByText('暂无文章').waitFor()
  } finally {
    await guest.close()
  }
  await employee.bringToFront()
  await click(employee, '退出登录')
  await employee.getByText('员工登录', { exact: true }).waitFor()
  console.log('OK  Chromium public knowledge, revision, withdrawal, literal markup, private inbox and preferences')
}
