export function passwordProblem(password: string): string {
  return Array.from(password).length < 12 || new TextEncoder().encode(password).length > 72
    ? '密码至少 12 个字符，UTF-8 编码后最多 72 字节。' : ''
}
