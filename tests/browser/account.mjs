import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'

export async function exerciseAccount({ customer, browser, portal, user, credentials, click, code, capture }) {
  const password = randomBytes(16).toString('hex')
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
    await click(customer, '账户安全')
    await customer.getByText('当前会话').waitFor()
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
  await click(customer, '退出登录')
  await customer.getByText('登录工作台', { exact: true }).waitFor()
  console.log('OK  Chromium recovery, session list, independent browser revocation and password change')
}
