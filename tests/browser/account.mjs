import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'

export async function exerciseAccount({ customer, browser, portal, user, credentials, click, code, capture }) {
  const password = randomBytes(16).toString('hex')
  await customer.bringToFront()
  await click(customer, '忘记密码')
  await credentials(customer, user, password)
  await click(customer, '获取验证码')
  await customer.getByText(/如果该邮箱对应有效账户/).waitFor()
  let proof
  for (let attempt = 0; attempt < 50 && !proof; attempt++) {
    proof = code(user, 'recover')
    if (!proof) await sleep(100)
  }
  assert.match(proof, /^[0-9]{6}$/)
  await customer.locator('#code').fill(proof)
  await click(customer, '重置密码')
  await customer.getByText(/密码已更新/).waitFor()
  assert.equal(await customer.locator('input[name=password]').inputValue(), '')
  await credentials(customer, user, password)
  await click(customer, '登录')
  const other = await browser.newPage({ ignoreHTTPSErrors: true })
  try {
    await other.goto(portal)
    await credentials(other, user, password)
    await click(other, '登录')
    await other.getByRole('button', { name: '账户安全' }).waitFor()
    await customer.bringToFront()
    await click(customer, '账户安全')
    await customer.getByText('当前会话').waitFor()
    await customer.getByLabel('显示名称').fill('Test Customer')
    await click(customer, '保存资料')
    await customer.getByText('账户资料已保存。').waitFor()
    await capture(customer, 'EdgeAccount')
    await click(customer, '撤销会话')
    await customer.getByText('已撤销该会话。').waitFor()
    await other.reload()
    await other.getByText('登录工作台', { exact: true }).waitFor()
  } finally {
    await other.close()
  }
  const next = randomBytes(16).toString('hex')
  await customer.getByLabel('当前密码').fill(password)
  await customer.getByLabel('新密码', { exact: true }).fill(next)
  await customer.getByLabel('确认新密码').fill(password)
  await click(customer, '修改密码并退出')
  await customer.getByText('两次输入的新密码不一致。').waitFor()
  await customer.getByLabel('确认新密码').fill(next)
  await click(customer, '修改密码并退出')
  await customer.getByText(/密码已更新/).waitFor()
  await credentials(customer, user, next)
  await click(customer, '登录')
  for (const [action, label] of [['enable', '开启'], ['disable', '关闭']]) {
    await customer.bringToFront()
    await click(customer, '账户安全')
    const factor = customer.getByRole('region', { name: '登录二次验证' })
    await click(factor, label + '二次验证')
    await factor.getByLabel('验证账户密码').fill(next)
    await click(factor, '发送验证码')
    await factor.getByLabel('邮箱验证码').waitFor()
    await factor.getByLabel('邮箱验证码').fill(code(user, 'customer_mfa_' + action))
    await click(factor, '确认' + label + '并退出')
    await customer.getByText(/登录二次验证设置已更新/).waitFor()
    await credentials(customer, user, next)
    await click(customer, '登录')
    if (action === 'enable') {
      await customer.getByText('验证登录', { exact: true }).waitFor()
      assert.equal(await customer.locator('input[type=password]').count(), 0)
      await customer.locator('#code').fill(code(user, 'customer_mfa'))
      await click(customer, '验证并登录')
    }
  }
  await click(customer, '退出登录')
  await customer.getByText('登录工作台', { exact: true }).waitFor()
  console.log('OK  Chromium recovery, session list, independent browser revocation, password change and optional login verification')
}

export async function exerciseCustomers({ employee, user, credentials, click, read, code, capture }) {
  const operator = 'customers@example.test'
  await credentials(employee, operator, read('staff-password'))
  await click(employee, '登录')
  const field = employee.locator('input[name=code]')
  await field.waitFor()
  await field.fill(code(operator, 'staff_mfa'))
  await click(employee, '验证并登录')
  await employee.getByLabel('查找客户').fill(user)
  const result = employee.waitForResponse(res => res.url().includes('customers?search='))
  await click(employee, '查找')
  await result
  await click(employee, '管理账户')
  const panel = employee.getByRole('region', { name: '账户详情' })
  await panel.getByLabel('显示名称').waitFor()
  assert.equal(await panel.getByLabel('显示名称').inputValue(), 'Test Customer')
  await panel.getByLabel('显示名称').fill('Customer Account')
  await click(panel, '保存资料')
  await panel.getByText('资料已更新。').waitFor()
  for (const action of ['暂停登录', '恢复登录', '撤销所有会话']) {
    await click(panel, action)
    await panel.getByLabel('操作原因').fill('Account test')
    await click(panel, '确认' + action)
    await panel.getByText(action + '操作已完成。').waitFor()
    if (action === '暂停登录') {
      await panel.getByText('需手动恢复登录').waitFor()
      await capture(employee, 'EdgeCustomers')
    }
  }
  await panel.getByText('最近操作').click()
  assert.equal(await panel.locator('details p').count(), 5)
  await click(employee, '退出登录')
  await employee.getByText('员工登录', { exact: true }).waitFor()
  console.log('OK  Chromium customer directory, profile editing, login suspension, resume and audit history')
}
