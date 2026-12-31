import { computed, onScopeDispose, ref, watch } from 'vue'
import { message, request, RequestError } from './http'
import { incremental } from './pager'

type Ticket = {
  id: string; project_id: string; subject: string; priority: number
  state: string; assigned_to?: string; created_at: string
}
type TicketDetail = Ticket & { messages: {
  id: string; ticket_id: string; sender_id: string
  audience: 'customer' | 'staff'; content: string; sent_at: string
}[] }

export function ticketQueue(base: () => string, csrf: () => string, expired: () => void) {
  const list = incremental<Ticket>(expired)
  const selected = ref<TicketDetail>()
  const selectedID = ref('')
  const busy = ref(false)
  const opening = ref(false)
  const error = ref('')
  const notice = ref('')
  const drafts = ref<Record<string, string>>({})
  const reply = computed({
    get: () => drafts.value[selectedID.value] ?? '',
    set: value => { if (selectedID.value) drafts.value[selectedID.value] = value }
  })
  let read: AbortController | undefined
  let write: AbortController | undefined

  function reset() {
    read?.abort()
    selected.value = undefined
    selectedID.value = error.value = notice.value = ''
    opening.value = false
  }
  watch(base, url => {
    write?.abort()
    busy.value = false
    drafts.value = {}
    reset()
    void list.start(url)
  }, { immediate: true })
  onScopeDispose(() => { read?.abort(); write?.abort() })

  function handle(err: unknown) {
    if (err instanceof RequestError && err.status === 401) expired()
    else error.value = message(err)
  }

  async function openTicket(id: string) {
    if (busy.value) return
    reset()
    selectedID.value = id
    opening.value = true
    read = new AbortController()
    const { signal } = read
    try {
      const result = await request<TicketDetail>(base() + '/' + encodeURIComponent(id), { signal })
      if (!signal.aborted && result.id === id) selected.value = result
    } catch (err) { if (!signal.aborted) handle(err) }
    finally { if (!signal.aborted) opening.value = false }
  }

  async function post(action: 'messages' | 'closures' | '', body: object) {
    if (busy.value || opening.value || (action && !selected.value)) return false
    busy.value = true
    error.value = notice.value = ''
    const id = selectedID.value
    const path = base() + (action ? '/' + encodeURIComponent(id) + '/' + action : '')
    write = new AbortController()
    const { signal } = write
    try {
      const result = await request<TicketDetail>(path, { method: 'POST', csrf: csrf(), signal, body })
      if (signal.aborted || (action && result.id !== id)) return false
      selected.value = result
      selectedID.value = result.id
      delete drafts.value[result.id]
      list.items = [result, ...list.items.filter(row => row.id !== result.id)]
      notice.value = action === 'closures' ? '工单已关闭。' : action ? '回复已发送。' : '工单已创建，客服回复会显示在这里。'
      return true
    } catch (err) { if (!signal.aborted) handle(err); return false }
    finally { if (!signal.aborted) busy.value = false }
  }

  return { list, selected, opening, busy, error, notice, reply, openTicket,
    newTicket: () => { if (!busy.value) reset() },
    sendReply: () => reply.value.trim() && post('messages', { message: reply.value.trim() }),
    closeTicket: () => post('closures', {}),
    create: (body: { subject: string; priority: number; message: string }) => post('', body)
  }
}
