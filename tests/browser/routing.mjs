import assert from 'node:assert/strict'

export async function exerciseRouting({ employee, credentials, click, read, code, capture }) {
  async function login(role) {
    const email = role + '@example.test'
    await credentials(employee, email, read('staff-password'))
    await click(employee, '登录')
    const field = employee.locator('input[name=code]')
    await field.waitFor()
    await field.fill(code(email, 'staff_mfa'))
    await click(employee, '验证并登录')
  }
  const panel = employee.getByRole('region', { name: '网络审批设置' })
  const toggle = panel.getByRole('switch', { name: '要求双人审批' })
  await login('superadmin')
  await panel.getByText('双人审批已开启').waitFor()
  await toggle.uncheck()
  await click(panel, '取消')
  assert.equal(await toggle.isChecked(), true)
  await toggle.uncheck()
  await click(panel, '确认关闭')
  await panel.getByText('双人审批已关闭').waitFor()
  await employee.reload()
  await panel.getByText('双人审批已关闭').waitFor()
  assert.equal(await toggle.isChecked(), false)
  await click(employee, '退出登录')
  await login('network')
  await panel.getByText('双人审批已关闭').waitFor()
  assert.equal(await toggle.count(), 0)
  await click(employee, '退出登录')
  await login('superadmin')
  await toggle.check()
  await click(panel, '确认开启')
  await panel.getByText('双人审批已开启').waitFor()
  await capture(employee, 'EdgeRouting')
  await click(employee, '退出登录')
  console.log('OK  Chromium routing approval switch, confirmation, persistence and network role isolation')
}
