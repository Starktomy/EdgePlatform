export type Article = {
  id: string
  kind: 'knowledge' | 'notification' | 'notice' | 'ticket_reply'
  title: string
  text: string
  locale: string
  category?: string
  revision: string
  published_at: string
  expires_at?: string
  withdrawn_at?: string
  read_at?: string
  customer_id?: string
  author_id?: string
}
