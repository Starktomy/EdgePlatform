export type Page<T> = { items: T[]; next_cursor?: string }

export class RequestError extends Error {
  constructor(public readonly status: number, message: string, public readonly code?: string) {
    super(message)
  }
}

export function message(error: unknown): string {
  return error instanceof RequestError ? error.message : '网络连接异常，请稍后重试。'
}

type Options = {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'
  csrf?: string
  key?: string
  ifMatch?: string
  signal?: AbortSignal
  body?: unknown
}

// Transport only. Each app supplies its own endpoint and session context.
export async function request<T>(path: string, options: Options = {}): Promise<T> {
  const { method = 'GET', body, csrf, signal, key, ifMatch } = options
  const headers = new Headers({ Accept: 'application/json' })
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  if (csrf) {
    headers.set('X-CSRF-Token', csrf)
    headers.set('Idempotency-Key', key ?? crypto.randomUUID())
  }
  if (ifMatch) headers.set('If-Match', ifMatch)
  else if (method === 'DELETE') headers.set('If-Match', '*')
  const response = await fetch(path, {
    method, headers, mode: 'same-origin', credentials: 'same-origin', cache: 'no-store',
    body: body === undefined ? undefined : JSON.stringify(body), signal
  })
  if (!response.ok) {
    const problem = await response.json().catch(() => null)
    const detail = typeof problem?.detail === 'string' && problem.detail
    throw new RequestError(response.status, detail || `请求失败（${response.status}），请重试。`, problem?.code)
  }
  return response.status === 204 ? undefined as T : response.json()
}

export async function pages<T>(path: string, signal: AbortSignal): Promise<T[]> {
  const items: T[] = []
  let cursor = ''
  const seen = new Set<string>()
  const maxPages = 50
  const sep = path.includes('?') ? '&' : '?'
  do {
    if (seen.has(cursor)) throw new RequestError(500, '无法继续读取列表，请刷新。')
    if (seen.size >= maxPages) throw new RequestError(500, '列表页数过多，请缩小查询范围。')
    seen.add(cursor)
    const params = new URLSearchParams({ limit: '100' })
    if (cursor) params.set('cursor', cursor)
    const page: Page<T> = await request(`${path}${sep}${params}`, { signal })
    items.push(...(page.items ?? []))
    cursor = page.next_cursor ?? ''
  } while (cursor)
  return items
}
