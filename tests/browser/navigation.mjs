import assert from 'node:assert/strict'

// The mobile drawer is a modal. Drive it as a user would before selecting a page.
export async function navigate(page, name) {
  await page.getByRole('button', { name: '退出登录', exact: true }).waitFor()
  const drawer = page.getByRole('button', { name: '打开导航' })
  if (await drawer.isVisible()) await drawer.click()
  await page.getByRole('navigation').getByRole('button', { name, exact: true }).click()
}

// This tab uses the real customer session with two isolated organization fixtures.
export async function exerciseWorkspaceNavigation(customer, portal) {
  const page = await customer.context().newPage()
  const errors = []
  page.on('pageerror', err => errors.push(err.name))
  const lists = {
    organizations: [{ id: 'a', name: '组织 A', role_key: 'owner' }, { id: 'b', name: '组织 B', role_key: 'member' }],
    'organizations/a/projects': [{ id: 'one', name: '项目一' }, { id: 'two', name: '项目二' }],
    'organizations/a/members': [],
    'organizations/a/projects/one/roles': [{ id: 'one', role_key: 'reader', email: 'one@example.test' }],
    'organizations/a/projects/two/roles': [{ id: 'two', role_key: 'admin', email: 'two@example.test' }],
    'organizations/b/projects': [{ id: 'three', name: '项目三' }],
    'projects/three/tickets': []
  }
  try {
    await page.route('**/api/v1/**', route => {
      const path = new URL(route.request().url()).pathname.slice('/api/v1/'.length)
      if (path === 'me') return route.continue()
      if (!lists[path] || route.request().method() !== 'GET') errors.push(path)
      return route.fulfill({ json: { items: lists[path] ?? [] } })
    })
    await page.goto(portal + '#team')
    await page.getByText('one@example.test', { exact: true }).waitFor()
    const selector = name => page.getByRole('combobox', { name, exact: true })
    await selector('项目').selectOption('two')
    await page.getByText('two@example.test', { exact: true }).waitFor()
    assert.equal(await page.getByText('one@example.test', { exact: true }).count(), 0)
    await selector('组织').selectOption('b')
    await page.getByText('还没有工单。').waitFor()
    assert.equal(await selector('项目').inputValue(), 'three')
    assert.equal(await page.getByRole('button', { name: '成员与项目' }).count(), 0)
    await page.evaluate(() => { location.hash = 'orders' })
    await page.waitForURL('**/#tickets')
    assert.deepEqual(errors, [])
    console.log('OK  Chromium project roles, organization switching and forbidden billing navigation')
  } finally {
    await page.close()
    await customer.bringToFront()
  }
}
