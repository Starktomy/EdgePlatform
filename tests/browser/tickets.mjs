import { navigate } from './navigation.mjs'
import assert from 'node:assert/strict'

// This page shares only the test customer's session. No changes are submitted.
export async function exerciseTicketPaging(customer, portal, click) {
  const page = await customer.context().newPage()
  const tickets = page.getByRole('region', { name: '项目工单' })
  const id = number => number.toString(16).padStart(32, '0')
  function ticket(pageNo) {
    return { id: id(pageNo), state: 'open', subject: '测试工单 ' + pageNo,
      created_at: new Date().toISOString(), priority: 2, messages: [] }
  }
  let pages = 0
  let release
  const delayed = new Promise(resolve => { release = resolve })
  let delayFirst = false
  try {
    await page.route('**/projects/*/tickets**', async route => {
      const url = new URL(route.request().url())
      if (url.pathname.endsWith('/tickets')) {
        const current = Number(url.searchParams.get('cursor') || '1')
        pages++
        const next = current < 52 ? current + 1 : 52
        return route.fulfill({ json: { items: [ticket(current)], next_cursor: String(next) } })
      }
      const number = parseInt(url.pathname.split('/').pop(), 16)
      if (delayFirst && number === 1) await delayed
      await route.fulfill({ json: ticket(number) })
    })
    await page.goto(portal)
    await navigate(page, '项目工单')
    const row = number => tickets.locator('button.ticket-row').filter({
      has: page.getByText('测试工单 ' + number, { exact: true })
    })
    await row(1).waitFor()
    assert.equal(pages, 1)
    for (let number = 2; number <= 51; number++) {
      await click(tickets, '加载更多工单')
      await row(number).waitFor()
    }
    await click(tickets, '加载更多工单')
    await tickets.getByText(/列表游标/).waitFor()
    assert.equal(await tickets.locator('.ticket-row').count(), 51)
    await row(1).click()
    const reply = tickets.getByLabel('补充说明')
    await reply.fill('仅第一单可见')
    await row(2).click()
    await tickets.getByRole('heading', { name: '测试工单 2' }).waitFor()
    assert.equal(await reply.inputValue(), '')
    await row(1).click()
    await tickets.getByRole('heading', { name: '测试工单 1' }).waitFor()
    assert.equal(await reply.inputValue(), '仅第一单可见')
    delayFirst = true
    const started = page.waitForRequest(req => req.url().endsWith('/tickets/' + id(1)))
    await row(1).click()
    await started
    await row(2).click()
    await tickets.getByRole('heading', { name: '测试工单 2' }).waitFor()
    release()
    await click(tickets, '新建工单')
    await tickets.getByRole('heading', { name: '创建工单' }).waitFor()
    console.log('OK  Chromium incremental pages, cursor cycle, ticket cancellation and draft isolation')
  } finally {
    release()
    await page.close()
    await customer.bringToFront()
  }
}
