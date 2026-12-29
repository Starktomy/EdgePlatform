import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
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
  // Add only inventory rows to the temporary test database. No router is enrolled.
  const db = process.env.EDGE_DEV_DB
  assert.match(db, /^edge_dev_[0-9a-f]{16}$/)
  const sql = statement => execFileSync(process.env.MARIADB_BIN || 'mariadb', ['--no-defaults',
    '--socket=' + process.env.TEST_DB_SOCKET, '-u', process.env.EDGE_DEV_DB_USER || 'root', db, '-e', statement])
  const org = randomBytes(16).toString('hex')
  sql("INSERT INTO organizations(id,name) VALUES(UNHEX('" + org + "'),'backbone-fixture')")
  for (const [i, name] of ['ams-a','ams-b','dal-a','web-a'].entries()) {
    sql("INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities) VALUES(" +
      "UNHEX('" + randomBytes(16).toString('hex') + "'),UNHEX('" + org + "'),'" + name + "','pop-" + i + "','enrolled',1,'[]')")
  }
  await login('network')
  await panel.getByText('双人审批已关闭').waitFor()
  assert.equal(await toggle.count(), 0)
  const planner = employee.getByRole('region', { name: '骨干网络规划' })
  await planner.getByLabel('本地 ASN').fill('64512')
  await planner.getByLabel('WireGuard 拓扑').selectOption('partial')
  await planner.getByLabel('iBGP 模式').selectOption('rr')
  for (const [name,role] of [['ams-a','rr'], ['ams-b','rr'], ['dal-a','core'], ['web-a','leaf']]) {
    await planner.getByLabel(name + ' 的角色').selectOption(role)
  }
  await click(planner,'按顺序串联')
  await planner.getByRole('checkbox', {name:/ams-b/}).check()
  await planner.getByRole('checkbox', {name:/ams-a/}).check()
  await click(planner,'预览拓扑')
  await planner.getByText(/2 条骨干链路.*3 组 iBGP 会话/).waitFor()
  await planner.getByText(/分区的路由器.*ams-b/).waitFor()
  await planner.getByText(/网关顺序.*ams-b → ams-a/).waitFor()
  for (const width of [1390,390]) {
    await employee.setViewportSize({width,height:900})
    assert.equal(await employee.evaluate(() => document.documentElement.scrollWidth), width)
    await planner.screenshot({path:'dist/screenshots/EdgeBackbone-' + width + '.png'})
  }
  await planner.getByLabel('WireGuard 拓扑').selectOption('full')
  assert.equal(await planner.getByText(/网关顺序/).count(),0)
  const geo = employee.getByRole('region', {name:'区域 Anycast 与 GeoDNS'})
  await geo.locator('summary').click()
  const eu = geo.getByRole('group', {name:'区域 1', exact:true})
  const am = geo.getByRole('group', {name:'区域 2', exact:true})
  async function point(area, index, name) {
    const menu = area.getByLabel('宣告点 ' + index)
    const id = await menu.locator('option').filter({hasText:name}).getAttribute('value')
    assert.ok(id)
    await menu.selectOption(id)
  }
  await point(eu,1,'ams-a')
  await eu.getByLabel('假设本站就绪').check()
  await click(eu,'添加宣告点')
  await point(eu,2,'ams-b')
  await point(am,1,'dal-a')
  await click(geo,'预览解析')
  await geo.getByText(/保留现有 AAAA 记录/).waitFor()
  await am.getByLabel('假设本站就绪').check()
  assert.equal(await geo.getByText(/保留现有/).count(),0)
  await click(geo,'预览解析')
  await geo.getByText(/模拟结果 · 3 组解析记录/).waitFor()
  await geo.getByText(/排除 2001:db8:101::1/).waitFor()
  assert.equal(await geo.getByText('2001:db8:202::2',{exact:true}).count(),3)
  for (const width of [1390,390]) {
    await employee.setViewportSize({width,height:900})
    assert.equal(await employee.evaluate(() => document.documentElement.scrollWidth),width)
    await geo.screenshot({path:'dist/screenshots/EdgeAnycast-' + width + '.png'})
  }
  await eu.getByLabel('假设本站就绪').last().check()
  await geo.getByLabel('DNS 服务商').selectOption('bunny')
  await click(geo,'预览解析')
  await geo.getByText(/模拟结果 · 2 组解析记录/).waitFor()
  assert.equal(await geo.getByText('默认解析',{exact:true}).count(),0)
  await geo.getByText('2001:db8:101::1',{exact:true}).waitFor()
  await am.getByLabel('宣告前缀').fill('2001:db8:101::/48')
  await am.getByLabel('业务 VIP').fill('2001:db8:101::2')
  await click(geo,'预览解析')
  await geo.getByRole('alert').filter({hasText:'重叠的宣告前缀'}).waitFor()
  assert.equal(await geo.getByText(/模拟结果/).count(),0)
  sql("DELETE FROM machines WHERE org_id=UNHEX('" + org + "'); DELETE FROM organizations WHERE id=UNHEX('" + org + "')")
  await click(employee, '退出登录')
  await login('superadmin')
  await toggle.check()
  await click(panel, '确认开启')
  await panel.getByText('双人审批已开启').waitFor()
  await capture(employee, 'EdgeRouting')
  await click(employee, '退出登录')
  console.log('OK  Chromium routing approvals, role isolation, backbone and regional Anycast simulations')
}
