# 订阅交付抗风控与抗封锁设计规范

本文档说明 EdgePlatform 订阅分发链路如何摆脱传统 Xboard `/s/{token}` 的高特征模式，并给出现有能力、推荐部署实践与后续演进方案。

## 1. 为什么传统 `/s/{token}` 容易被风控与封锁

传统面板（如 Xboard / V2Board）订阅链路之所以频频被屏蔽，核心原因通常是**多层特征叠加**，而不仅仅是路径包含 `/s/`：

1. **URL 与路径特征**：固定前缀 `/s/` 或 `/api/v1/client/subscribe?token=...`，配合固定长度高熵随机串，极易被正则与规则库命中。
2. **差分 404 主动探测预言机（Oracle）**：探测器向疑似域名请求 `/`、`/s/test`、以及“符合正则但无效的伪造路径”时，若反代层返回 HTML 404 而后端返回 Go/PHP 风格的纯文本或 JSON 404（状态码、响应头、`Content-Type`、响应体字节数、响应耗时存在差异），就能立即确认背后存在订阅接口。
3. **空壳 404 站点**：订阅域名根目录 `/` 长期返回 `404`，没有任何真实静态页面或常规业务内容，却存在大量周期性小包拉取流量。
4. **Certificate Transparency（CT）与基础设施关联**：在多域名证书（SAN）中同时绑定面板域名与多个订阅域名，或所有订阅域名直连同一裸机 IP，会导致一次曝光连带整池封锁。
5. **浏览器/社交预览爬虫直开泄露**：订阅链接在聊天工具或浏览器中被打开时，微信/QQ/Telegram 预览爬虫会立即抓取 URL 并直接拿到明文节点列表，进而触发封锁或风控。
6. **流量集中度**：全量用户集中在单一小众域名与单一境外机房 IP，呈现明显的定时订阅拉取画像。

## 2. 当前已落地的订阅抗特征能力

EdgePlatform 已在控制面与数据面接口中落地以下能力，参见 [OpenResty 独立订阅站示例](../../deploy/docker/1panel/openresty-subscription.conf.example) 与 [1Panel 部署手册](../../deploy/docker/1panel/README.md)：

- **域名与面板完全分离**：在管理端「平台设置 → 订阅交付与防探测」配置独立订阅域名列表（`domains`），支持 `round_robin` / `primary` 多域名轮转与备用链接输出，并可停用客户站主域名的 `/s/` 入口（`disable_portal_path`）。
- **按域名独立路径模板（`domain_templates`）**：每个订阅域名可配置独立的路径格式，避免“单域特征暴露导致全池连坐”。
- **多段拆分与查询参数占位符**：
  - `{token}`：完整 43 字符 Base64URL 令牌（如 `/assets/v2/app.json?v={token}`）。
  - `{t1}` / `{t2}`：将令牌自动拆分为两段（如 `/pkg/2026/{t1}/{t2}/manifest.json`、`/feed/{t1}/release.json?k={t2}`、`/releases/{t1}.{t2}.json`），消除单段超长高熵字符串特征；若 `{t1}` 与 `{t2}` 位于同一路径段或同一参数值内，中间必须包含 `.` 分隔符。
- **后端静音错误（`silent_errors`）**：无效、过期或触发限流的订阅请求不返回 JSON 错误特征与 `X-Request-ID` / `CSP` / `HSTS`。

## 3. 运维落地与后续演进方案

### 3.1 消除差分 404 预言机

仅靠后端返回 `404 page not found\n` 仍会与 Nginx 默认 HTML 404 产生指纹差异。**推荐在 OpenResty 启用错误拦截**：

```nginx
proxy_intercept_errors on;
error_page 404 = @decoy_404;
```

无论路径是否命中订阅正则、令牌是否存在或是否触发限流，最终都由 OpenResty 的 `@decoy_404`（或真实伪装站的 404 页面）统一渲染完全一致的状态码、响应头和页面内容。后续可在后端静音分支加入 `20~80ms` 随机微延迟，进一步抹平查库失败与静态 404 的时间差。

### 3.2 真实静态伪装站 + 客户端门控（防浏览器与社交预览）

- **真实静态伪装**：每个订阅域名在 `location /` 挂载一套轻量、独立的静态伪装站（开源文档站、静态博客、工具页等），禁止根目录长期返回 `404`。
- **请求门控（规划）**：在后端或边缘层增加可配置的客户端门控开关：当检测到典型浏览器导航特征（`Sec-Fetch-Mode: navigate`、`Sec-Fetch-Dest: document`、`Accept: text/html`）或社交软件链接预览爬虫（微信、QQ、Telegram、Slack 等 UA）时，直接回落伪装站页面或 `404`，仅放行代理客户端（`sing-box` / `SFA` / `SFI` / `SFM` 等）拉取配置。

### 3.3 三域分离、独立证书与边缘 CDN / Cloudflare Worker 中继

1. **三域隔离与独立证书**：
   - 管理端仅放内网 / Tailscale / ZeroTrust；
   - 客户站与订阅池使用完全不同的域名与服务器（或边缘反代）；
   - **每个订阅域名单独签发单域名证书**，严禁把多个订阅域名或面板域名放进同一张 SAN 证书（防止从 CT 日志一键枚举）；避免使用 `sub.`、`dy.`、`v2.`、`clash.`、`xboard.` 等敏感前缀，改用 `static.`、`assets.`、`cdn.`、`docs.`、`feed.`。
2. **边缘 CDN / Cloudflare Worker 中继（强烈推荐）**：
   - 将订阅域名托管于 Cloudflare Workers / AWS CloudFront / Fastly 等大厂 Anycast 边缘节点，不直接暴露源站 IP。
   - 在 Worker 层实现“外部伪装路由 + 回源校验头（如 `X-Sub-Edge-Secret`）”，源站只放行携带合法边缘密钥的回源请求，直接扫描源站 IP 一律返回伪装站或静默 404。

参考 Cloudflare Worker 边缘代理脚本骨架：

```js
export default {
  async fetch(request, env) {
    const url = new URL(request.url)
    const accept = request.headers.get('accept') || ''
    const secMode = request.headers.get('sec-fetch-mode') || ''
    // 浏览器或链接预览直接回落真实伪装站
    if (secMode === 'navigate' || accept.includes('text/html')) {
      return fetch(env.DECOY_ORIGIN + url.pathname + url.search)
    }
    const isSub = /^\/pkg\/2026\/[A-Za-z0-9_-]{21}\/[A-Za-z0-9_-]{22}\/manifest\.json$/.test(url.pathname)
    if (!isSub) {
      return fetch(env.DECOY_ORIGIN + url.pathname + url.search)
    }
    const upstream = new URL(env.API_ORIGIN + url.pathname + url.search)
    const headers = new Headers(request.headers)
    headers.set('Host', url.host)
    headers.set('X-Sub-Edge-Secret', env.EDGE_SECRET)
    headers.set('X-Forwarded-For', request.headers.get('cf-connecting-ip') || '')
    headers.set('X-Forwarded-Proto', 'https')
    const resp = await fetch(upstream.toString(), { method: request.method, headers })
    if (resp.status === 404) {
      return fetch(env.DECOY_ORIGIN + '/404.html')
    }
    return resp
  }
}
```

### 3.4 按用户一致分片与熔断轮转（Blast Radius 隔离）

- **稳定分片（规划）**：替代全局自增轮询，按 `hash(principal_id)` 将用户稳定映射到域名池中的 1～2 个专属域名（建议每 `200~500` 活跃用户共享 1 个炮灰域名）。单域异常时仅影响该分片用户，在后台标记域名「退役/熔断」即可自动切换，其余分片完全无感。

### 3.5 单 Token 异常扩散风控与高对抗加密拉取（规划）

- **单 Token 异常扩散保护**：按滑动窗口统计单个订阅令牌的来源 `/24` 网段基数（例如 1 小时超过阈值），命中异常扩散后自动对新网段静音回落并向客户/运营告警，防止泄露链接引来全网扫描器拖累整域名。
- **高对抗加密拉取**：面向自有客户端演进短时签名 URL（`?t=时间戳&sig=HMAC`）与 TLS 内 AEAD 加密配置响应，避免中间人或合规扫描从明文 JSON 中直接提取协议关键字与节点 IP。
