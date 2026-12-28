# 代理协议安全、维护与抗审查评审

> 评审日期为 2026-12-28。评审范围是 Xboard 体系中保留的十个非仅 Xray 协议，即 `vless`、`vmess`、`trojan`、`shadowsocks`、`hysteria` v1、`hysteria2`、`tuic`、`naive`、`anytls`、`mieru`。`xhttp` 等仅 Xray 支持的传输不在本文范围。本文依据公开规范、维护仓库、安全公告、学术测量和 EdgePlatform 当前工作树编写，不替代针对真实线路的持续对抗测试。

> 依赖状态更新：评审时指出的 Cedar2025 旧 pin 已迁移到 `Starktomy/sing-box`，基线为官方 `stable` v1.14.11 之后的稳定提交，并保留 Mieru 与多用户更新补丁。下文涉及“当前”依赖的段落记录的是迁移前的评审状态。

## 结论摘要

十种协议中，没有一种可以被称为“绝对安全”或“绝对不可检测”。需要优先处理的风险已经比较清楚。

- **明确已经淘汰的是 Hysteria v1。** 官方仓库把它标为 `legacy`，并且与 Hysteria2 不兼容。新套餐不应再启用。来源见 [Hysteria README](https://github.com/apernet/hysteria#readme)、[Hysteria 2 vs 1](https://v2.hysteria.network/docs/misc/2-vs-1/)。
- **已经公开确认存在协议设计问题的是旧版 Shadowsocks AEAD。** 官方问题单记录了跨连接重放、拼接与响应交换等可靠性缺陷，Xray 文档和 Shadowsocks 2022 规范也明确把它视为需要替代的旧设计。流密码则被实现方直接标为 `UNSAFE`。新用户应只允许 Shadowsocks 2022 AES-128/256。来源见 [Shadowsocks issue #183](https://github.com/shadowsocks/shadowsocks-org/issues/183)、[Xray Shadowsocks 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/shadowsocks.md)、[SIP022](https://shadowsocks.org/doc/sip022.html)、[shadowsocks-rust README](https://github.com/shadowsocks/shadowsocks-rust/blob/master/README.md)。
- **明显老旧、只适合兼容而不是作为新用户默认的是 VMess。** Xray v1.5.1 发布说明已经明确提醒去掉 `alterID`，而当前 EdgePlatform 仍允许最大 65535。裸 VMess 也落在全加密流量被动识别的研究范围内。来源见 [Xray v1.5.1 发布说明](https://github.com/XTLS/Xray-docs-next/blob/main/docs/about/news.md)、[USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi)。
- **维护或成熟度风险较高的是 Trojan、AnyTLS、Mieru 和 TUIC。** Trojan 官方实现自 2024-08 后没有新推送，AnyTLS 较年轻且维护者明确列出多项指纹弱点，Mieru 缺少独立公开审计，评审时还依赖明确声明“不保证全部 sing-box 功能”的 fork，TUIC 规范仓库自 2025-05 后没有新推送。这些不等于已经发现可利用漏洞，但不适合在缺少灰度与回退时作为唯一公共入口。来源见 [Trojan commits](https://github.com/trojan-gfw/trojan/commits/master/)、[AnyTLS FAQ](https://github.com/anytls/anytls-go/blob/main/docs/faq.md)、[cedar2025/sing-box README](https://github.com/cedar2025/sing-box/blob/testing/README.md)、[TUIC commits](https://github.com/tuic-protocol/tuic/commits/master/)。
- **最容易因部署配置而直接失效的是 VLESS 的 `security=none` 和 VMess 的明文传输模式。** VLESS 官方要求公网必须使用 TLS、Reality 或 VLESS Encryption。当前 EdgePlatform 的 VLESS 与 VMess handler 仍接受传输层 `none`，必须由生产策略层硬拒绝。来源见 [Xray VLESS 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/vless.md)、[VLESS handler](../../apps/proxy/internal/singbox/protocols.go)、[VMess handler](../../apps/proxy/internal/singbox/protocol_vmess.go)。
- **UDP/QUIC 协议必须作为独立产品档位，而不是唯一出口。** Hysteria2 与 TUIC 都面临 UDP/QUIC 被限速、丢弃或阻断的风险。Hysteria 官方文档也说明部分网络会阻断 HTTP/3，并提供 Salamander 混淆作为应对。来源见 [Hysteria About HTTP/3](https://v2.hysteria.network/docs/misc/About-HTTP3/)、[Hysteria full server config](https://v2.hysteria.network/docs/advanced/Full-Server-Config/)、[USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/zohaib)。
- **TLS 套 TLS 能提高伪装质量，但不能消除被动指纹。** VLESS、Trojan、AnyTLS、Naive 都存在包装真实 TLS 的场景。USENIX Security 2024 论文表明，封装在另一层 TLS 中的握手仍能被统计分类器识别。来源见 [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)。
- **评审时最大的系统性风险在依赖基线，而不是单个协议代码。** EdgePlatform 当时固定了 2026-03 的 `cedar2025/sing-box`，而上游在 2026-12-23 已经发布 v1.14.11。当前 pin 没有包含之后针对 AnyTLS、Naive、VMess/VLESS、Shadowsocks、TLS 热重载、协议填充和输入校验的修复。来源见 [EdgePlatform go.mod](../../apps/proxy/go.mod)、[上游最新版本](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11)、[上游提交历史](https://github.com/SagerNet/sing-box/commits/dev/)。

## 协议结论表

| 协议 | 老化与维护判断 | 已确认的安全问题 | 被识别或被阻断风险 | 建议定位 |
| --- | --- | --- | --- | --- |
| VLESS | 现代，活跃 | 协议本身不加密，裸 `none` 不安全 | 正确配置 TLS/Reality 后仍有 TLS-in-TLS 风险，裸模式风险高 | 默认首选，强制 TLS/Reality |
| VMess | 协议代际较老 | 未发现协议级 CVE，但 `alterID` 已淘汰，依赖严格时钟同步 | 裸 VMess 属全加密检测范围，套 TLS 后仍有 TLS-in-TLS 风险 | 仅兼容，强制 TLS 与 `alter_id=0` |
| Trojan | 协议成熟，官方实现长期低活动 | 未发现协议级 CVE，缺少真实 fallback 会破坏主动探测防御 | TLS-in-TLS 可被指纹，缺 fallback 时主动探测风险升高 | 可选兼容，必须配置真实 fallback |
| Shadowsocks | 新版本活跃，旧方法已淘汰 | 旧 AEAD 有公开设计缺陷，流密码明确不安全，SS2022 仍无前向保密 | 原生全加密流量可被统计识别 | 新上线仅 SS2022 AES，限制为兼容档 |
| Hysteria v1 | 官方 legacy | 未发现 v1 专属公开 CVE，整体已过时 | UDP/QUIC 受限，混淆与指纹取决于配置 | 新套餐禁用，只做迁移 |
| Hysteria2 | 活跃 | 参考实现存在多项 2026 CVE，但不直接等同于当前 `sing-quic` | UDP/QUIC 可被阻断，未配置 masquerade 时更像专用服务 | 可选 UDP 档，强制 TLS、masquerade 与额度 |
| TUIC | 规范低活动，版本为 v5 | 未找到公开 CVE，0-RTT UDP 资源分配需配额保护 | UDP/QUIC 可被阻断，不提供 Hysteria2 式网页伪装 | 可选 UDP 档，默认关闭 UDP 或限权 |
| NaiveProxy | 活跃，Chromium 依赖复杂 | 未找到公开 CVE，官方架构要求真实前端反代才能抗主动探测 | 应用前置可缓解主动探测，TLS-in-TLS 仍可被动分析 | 高级可选，强制前端与稳定版本策略 |
| AnyTLS | 新兴，参考实现年轻 | 未找到公开 CVE，维护者主动列出多项被动与主动探测弱点 | padding 可动态调整，但官方明确不保证不被墙 | 实验档，不作为默认或唯一入口 |
| Mieru | 协议活跃，当前集成 fork 风险高 | 未找到公开 CVE，也缺少独立公开密码学审计 | 无 TLS，属于全加密流量，缺少针对该协议的独立大规模公开测量 | 实验室或小范围，独立维护 fork |

表中的“未找到公开 CVE”只表示截至评审日，在 GitHub Security Advisories、OSV 和仓库安全页的检索范围内没有发现对应公告，不能推导为“没有漏洞”。检索入口见 [GitHub Advisory Database](https://github.com/advisories) 与 [OSV](https://osv.dev/)。

## 判断边界

本文把不同性质的风险分开处理，避免把实验结论、实现缺陷和部署错误混为一谈。

| 类别 | 含义 | 典型例子 |
| --- | --- | --- |
| 协议设计风险 | 规范本身缺少重放保护、前向保密、握手认证或明确的探测响应 | 旧 Shadowsocks AEAD、无外层 TLS 的 VLESS |
| 具体实现漏洞 | 某个库或仓库中的 CVE，升级即可修复 | Hysteria 参考实现 2.9.2 前的 DoS 与 UDP ACL 绕过 |
| 部署配置风险 | 协议实现本身没问题，但服务端没有配置 fallback、fronting、TLS 或限额 | Trojan 无 fallback、Naive 无前置反向代理、Hysteria2 无 masquerade |
| 网络策略风险 | 线路阻断 UDP、QUIC、SNI 或整个端口，与加密是否破解无关 | 运营商阻断 UDP/443、QUIC SNI 过滤 |
| 实验性抗审查判断 | 论文在特定网络、时间和样本上的结果，不保证所有线路和当前日期成立 | 全加密检测、TLS-in-TLS 分类、主动探测分类 |

### 公开测量研究给出的可迁移结论

1. **全加密流量已经成为可分类对象。** Wu 等人在 USENIX Security 2023 报告了 GFW 对全加密流量的被动检测与阻断，测量覆盖 Shadowsocks、VMess、Obfs4 等代理。结论不表示每个目的地和每个时段都会命中，但说明“密文看起来随机”不再足以逃避大规模流量分类。来源见 [USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi)。
2. **嵌套 TLS 握手仍可指纹识别。** Xue 等人在 USENIX Security 2024 展示了封装 TLS 握手的分类方法，能够从加密流量中识别 TLS-in-TLS 模式。多路复用、随机 padding 和分批发送可以降低信号，但不能保证完全消除。来源见 [USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)。
3. **主动探测防御不是协议名的同义词。** Frolov 等人早在 NDSS 2020 就证明，被标为 probe-resistant 的代理仍可因少量探测连接产生的 TCP 行为差异被识别。服务端必须让未认证连接与真实回落站点保持可观察的一致性。来源见 [NDSS 2020](https://www.ndss-symposium.org/ndss-paper/detecting-probe-resistant-proxies/)。
4. **QUIC 与 SNI 组合有独立封锁面。** Zohaib 等人在 USENIX Security 2025 研究了 GFW 基于 SNI 的 QUIC 封锁，并分析了 QUIC Initial 过滤。该结论不能自动套用到所有国家的运营商，但足以支持“UDP/QUIC 必须有 TCP 回退”的产品要求。来源见 [USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/zohaib)。

## 实现与依赖基线

EdgePlatform 当前已经注册并测试十个协议。协议 handler 位于 [protocols.go](../../apps/proxy/internal/singbox/protocols.go)、[protocol_vmess.go](../../apps/proxy/internal/singbox/protocol_vmess.go)、[protocol_trojan.go](../../apps/proxy/internal/singbox/protocol_trojan.go)、[protocol_shadowsocks.go](../../apps/proxy/internal/singbox/protocol_shadowsocks.go)、[protocols_quic.go](../../apps/proxy/internal/singbox/protocols_quic.go)、[protocol_naive.go](../../apps/proxy/internal/singbox/protocol_naive.go)、[protocol_anytls.go](../../apps/proxy/internal/singbox/protocol_anytls.go) 和 [protocol_mieru.go](../../apps/proxy/internal/singbox/protocol_mieru.go)。

评审时的关键依赖如下，均以当时的 `apps/proxy/go.mod` 为准；现已完成下述迁移。

- 评审时 `github.com/sagernet/sing-box` 被替换为 `github.com/cedar2025/sing-box v1.14.0-alpha.2.0.20260316103356-2e665cb7e295`。
- 现已替换为 `github.com/Starktomy/sing-box v1.14.12-0.20261228112128-81c8d3aecb25`，基于官方 `stable` 的 v1.14.11 后续稳定提交。
- `github.com/sagernet/sing` 为 `v0.8.2`，`sing-quic` 为 `v0.6.0`。
- `github.com/anytls/sing-anytls` 为 `v0.0.11`。
- `github.com/enfein/mieru/v3` 为 `v3.29.0`，而上游最新 release 为 v3.41.0，发布于 2026-12-14。
- `github.com/sagernet/quic-go` 为 `v0.59.0-sing-box-mod.4`，上游当前 `go.mod` 已使用 `v0.66.0-sing-box-mod` 线路。

### `cedar2025/sing-box` 的维护风险

该 fork 的 README 当前仍然写着自己是一个 mieru 协议的 `mbox` 参考实现，并明确声明“不保证所有 sing-box 功能可用”，建议用户维护自己的 fork。GitHub 元数据显示该仓库最后推送时间为 2026-03-16。来源见 [cedar2025/sing-box README](https://github.com/cedar2025/sing-box/blob/testing/README.md)、[cedar2025/sing-box](https://github.com/cedar2025/sing-box)。

上游 `SagerNet/sing-box` 最后推送时间为 2026-12-28，最新稳定版 v1.14.11 发布于 2026-12-23。当前 pin 到 v1.14.11 之间已经相隔约九个月，并且在 GitHub compare 中存在历史分叉。这里不能只用一次普通版本升级解决，因为 Mieru 尚未进入当前上游主线，整个数据面被一个实验性 fork 绑定会让其他九个协议一起承担升级延迟。来源见 [SagerNet/sing-box](https://github.com/SagerNet/sing-box)、[v1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11)、[compare](https://github.com/SagerNet/sing-box/compare/2e665cb7e295949ba7c5536f9b7754f94ab78cee...v1.14.11)。

下面是 pin 之后、与当前协议集直接相关的代表性上游修复。它们不是都带有 CVE，但明确说明当前 pin 仍包含后续修复已经解决的问题。

| 日期 | 上游提交 | 与当前系统的关系 |
| --- | --- | --- |
| 2026-09-02 | [`c388290`](https://github.com/SagerNet/sing-box/commit/c3882903855589177deb12d2500830c09969dda0) | AnyTLS 迁移到上游自维护库 |
| 2026-09-28 | [`44076fd`](https://github.com/SagerNet/sing-box/commit/44076fdf12e49f490609eb23ae189a6150305830) | 协议输入校验修复 |
| 2026-11-24、11-30 | [`a000201`](https://github.com/SagerNet/sing-box/commit/a00020144235490e0ad1fb9208d9cc036f256a47)、[`b7b561f`](https://github.com/SagerNet/sing-box/commit/b7b561f32b3357b4e7ea4eb28eb98f708095ff7e) | AnyTLS 控制帧写 deadline 与锁顺序修复 |
| 2026-12-07 | [`b56c826`](https://github.com/SagerNet/sing-box/commit/b56c82600ab85e01c06b658f2a0c25345999d1f3) | inbound TLS 客户端认证绕过与证书热重载竞态修复，mTLS 启用时才直接命中认证绕过部分 |
| 2026-12-12 | [`8362b13`](https://github.com/SagerNet/sing-box/commit/8362b13245c8155ab94a730e2e1237741f39606a) | Shadowsocks inbound detour 修复 |
| 2026-12-21 | [`9909dc9`](https://github.com/SagerNet/sing-box/commit/9909dc961d3988b27f2398e3f45fb4e0ab9893ff)、[`83a8418`](https://github.com/SagerNet/sing-box/commit/83a841806790c2a06db464020e3b79c943734226) | Naive inbound 把 padding 当应用数据、超时后数据丢失修复 |
| 2026-12-22 | [`cddbb59`](https://github.com/SagerNet/sing-box/commit/cddbb596e1b713a975244753e54dc84681989709) | VMess/VLESS mux inbound 向已结束 session 发送修复 |
| 2026-12-23 | [`ba7ac65`](https://github.com/SagerNet/sing-box/commit/ba7ac658bdb7052cc3aeec49e6e0c732598605f2) | 协议 padding 与 DNS 未初始化数据修复，依赖同步升级 |

当前单元测试也留下了 AnyTLS 的直接风险信号。仓库在 `-race` 构建时会跳过 AnyTLS 客户端真实连接测试，原因写的是 `upstream AnyTLS client has a known session-close data race`。这说明当前 pin 的 AnyTLS 依赖没有通过完整的竞态验证。来源见 [protocols_tcp_test.go](../../apps/proxy/internal/singbox/protocols_tcp_test.go)、[race_disabled_test.go](../../apps/proxy/internal/singbox/race_disabled_test.go)。

### 公开公告的作用范围

必须避免把其他仓库同名组件或参考实现的 CVE 直接算到当前 EdgePlatform 头上。

- `sagernet/sing-box` 的公开高危公告是 2023 年的 SOCKS inbound 认证绕过 `CVE-2023-43644`，修复版本为 1.4.5 和 1.5.0-rc.5。当前 v1.14 线路不在其影响范围。来源见 [GHSA-r5hm-mp3j-285g](https://github.com/sagernet/sing-box/security/advisories/GHSA-r5hm-mp3j-285g)。
- `apernet/hysteria` 在 2026 年有四项与 DoS、OOM 和已认证 UDP ACL 绕过相关的公告，其中三项明确在参考实现 2.9.2 修复，另一项影响 2.8.1 及更早版本且公告未列出修复版本。当前 EdgePlatform 使用的是 `sing-quic v0.6.0`，没有直接依赖 `github.com/apernet/hysteria/core/v2`，因此不能直接宣称当前进程命中这些 CVE。但这也意味着不能假设 `sing-quic` 自动具备参考实现之后的修复，必须做等价安全核对与模糊测试。来源见 [GHSA-qh5x-rfwf-rvfv](https://github.com/apernet/hysteria/security/advisories/GHSA-qh5x-rfwf-rvfv)、[GHSA-jqc5-2p7q-fqfc](https://github.com/apernet/hysteria/security/advisories/GHSA-jqc5-2p7q-fqfc)、[GHSA-vgrc-hq28-p3xp](https://github.com/apernet/hysteria/security/advisories/GHSA-vgrc-hq28-p3xp)、[GHSA-9fw6-xgg2-mq9q](https://github.com/apernet/hysteria/security/advisories/GHSA-9fw6-xgg2-mq9q)、[OSV API](https://api.osv.dev/v1/vulns/GHSA-vgrc-hq28-p3xp)。
- Xray-core 的 `GHSA-5wf9-h793-w73c` 是低危的证书固定实现问题，影响 `pinnedPeerCertSha256` 在 `ServerName` 为空时的证书校验，修复于 v26.7.11。它属于 Xray 客户端实现，不是 VLESS 或 Trojan 的协议漏洞，当前 sing-box 数据面也不直接受影响。来源见 [Xray-core advisory](https://github.com/XTLS/Xray-core/security/advisories/GHSA-5wf9-h793-w73c)。
- 在本次对 `anytls-go`、`sing-anytls`、`naiveproxy`、`tuic-protocol/tuic`、`trojan-gfw/trojan`、`mieru`、`sing-shadowsocks`、`sing-shadowsocks2`、`sing-vmess` 的公告与 OSV 检索中，没有找到已发布的对应漏洞。这里只能说“截至评审日未发现”，不能说“已被证明安全”。

## 逐协议分析

### VLESS

**定位与维护。** VLESS 是 Xray 的现代轻量协议，官方实现与 sing-box 都持续维护。本次检索没有找到 VLESS 协议本身的公开 CVE。来源见 [Xray VLESS 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/vless.md)、[Xray-core](https://github.com/XTLS/Xray-core)、[sing-box](https://github.com/SagerNet/sing-box)。

**安全设计。** VLESS 的 `decryption: none` 表示它本身不提供负载加密，安全性完全依赖外层 TLS、Reality 或新的 VLESS Encryption。Xray 官方明确要求，`streamSettings.security: "none"` 只允许用于私有地址和受信网络，或者已经启用 VLESS Encryption 的场景。因此 VLESS 的问题通常不是“加密被破解”，而是错误部署导致完全没有传输保密性。来源见 [VLESS 安全警告](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/vless.md)、[VLESS Encryption PR #5067](https://github.com/XTLS/Xray-core/pull/5067)。

**检测风险。** TLS 加真实证书时，VLESS 至少具备正常 HTTPS 的外层形态，但代理内部再次承载 TLS 时仍属于 TLS-in-TLS，2024 年的测量方法可以作为风险依据。Reality 通过借用目标站握手来降低主动探测差异，但不是“不可检测”保证。目标站选择、SNI、shortId、证书长度和 fallback 限速都可能形成新特征。Xray 文档还提醒，无法通过 Reality 认证的连接会被转发到 target，目标若为共享 CDN 可能让服务器成为额外转发节点。来源见 [Reality 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/transports/reality.md)、[USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)。

**EdgePlatform 当前行为。** `vlessHandler` 接受 `none`、`tls` 和 `reality`，其中 `none` 会被直接构建为无传输加密的 inbound，当前契约也没有暴露 VLESS Encryption。现有校验没有区分“实验室内部链路”和“面向公网的用户线路”。来源见 [protocols.go](../../apps/proxy/internal/singbox/protocols.go)、[proxy policy](../../contracts/policy/proxy.go)。

**建议。** 将 VLESS 作为默认 TCP 协议，但生产编译层只允许 `tls` 或 `reality`。只有在显式标记为 loopback、私网或开发环境时才允许 `none`。Reality 应优先选择同 ASN、证书特征合适的目标，校验 SNI 与目标，避免把共享 CDN 当作默认回落而变成额外转发节点。Xray 文档提醒回落限速本身也可能成为可识别特征，如启用必须随机化参数，不能当作无代价的安全开关。

### VMess

**定位与维护。** VMess 属于 V2Ray 早期协议代际，Xray 和 sing-box 仍然保留兼容实现。Xray 在 v1.5.1 的发布说明中已经提醒用户从 VMess 配置中移除 `alterID`。这说明现代部署应使用 `alter_id=0` 和当前 AEAD 模式，而不是继续沿用旧认证参数。来源见 [Xray v1.5.1 发布说明](https://github.com/XTLS/Xray-docs-next/blob/main/docs/about/news.md)、[Xray VMess 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/vmess.md)。

**安全设计。** 本次没有找到 VMess 协议本身的已确认密码学 CVE。它的主要设计负担是依赖系统时间，官方要求 UTC 时钟误差不超过 120 秒。历史 `alterID` 方案已经退出推荐配置，错误配置会增加协议差异并扩大兼容维护面。来源见 [Xray VMess 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/vmess.md)、[Xray v1.5.1 发布说明](https://github.com/XTLS/Xray-docs-next/blob/main/docs/about/news.md)。

**检测风险。** 不带 TLS 的 VMess 是最典型的高风险用法。USENIX Security 2023 的公开测量明确把 VMess 纳入全加密代理检测的观察范围。套 TLS 后可以消除一部分裸协议指纹，但会进入 TLS-in-TLS 问题，且旧客户端与旧服务器的时间同步错误会造成可用性问题。来源见 [USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi)、[USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)。

**EdgePlatform 当前行为。** `vmessHandler` 允许传输安全模式 `none` 或 `tls`，并允许 `alter_id` 最大到 65535。它没有提供“生产只允许 `alter_id=0`”的策略层检查。来源见 [protocol_vmess.go](../../apps/proxy/internal/singbox/protocol_vmess.go)。

**建议。** VMess 仅用于旧客户端兼容，不作为新用户默认协议。生产环境应硬拒绝传输层 `none`，硬限制 `alter_id=0`，并在界面中明确其为兼容协议。不能将当前允许的旧参数继续传播到新订阅。

### Trojan

**定位与维护。** Trojan 协议简单稳定，Xray 与 sing-box 仍支持。官方主要实现 `trojan-gfw/trojan` 最后推送时间为 2024-08-21，截至评审日已经超过两年，属于低活动维护。这里没有仓库归档或官方弃用声明，因此更准确的结论是“老化且维护弱”，不是“已被确认不安全”。来源见 [Trojan 仓库](https://github.com/trojan-gfw/trojan)、[Trojan commits](https://github.com/trojan-gfw/trojan/commits/master/)。

**安全设计。** Trojan 先完成真实 TLS，再在加密通道内发送凭据与请求。官方协议明确要求，对于密码错误或不是 Trojan 协议的数据，服务端要把连接转发到预置的本地站点，默认是 `127.0.0.1:80`，从而让主动探测看到普通 HTTPS 后端。没有 fallback 的 Trojan 只是在 TLS 后关闭或返回错误，这不等同于官方设计的抗主动探测形态。来源见 [Trojan Protocol](https://trojan-gfw.github.io/trojan/protocol)。

**检测风险。** 真实 TLS 和回落站点可以缓解主动探测，但内部代理流量仍属于 TLS-in-TLS。USENIX Security 2024 的研究说明，即使存在随机化或多路复用，嵌套 TLS 握手的统计特征仍可被识别。来源见 [Trojan Protocol](https://trojan-gfw.github.io/trojan/protocol)、[USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)。

**EdgePlatform 当前行为。** 当前 handler 已强制 `SecurityMode=tls`，这是正确基线。但 `BuildInbound` 没有设置 sing-box Trojan inbound 的 `fallback` 或 `fallback_for_alpn`，尽管 pinned sing-box 已支持这两个字段。这意味着当前 worker 的直接 listener 不能完整兑现 Trojan 协议的回落设计。来源见 [protocol_trojan.go](../../apps/proxy/internal/singbox/protocol_trojan.go)、[sing-box Trojan options](https://github.com/cedar2025/sing-box/blob/testing/option/trojan.go)。

**建议。** 保留为可选兼容协议。生产发布前必须要求真实证书与真实 TLS fallback，例如指向受控的本地 HTTPS 站点，并检测 fallback 行为是否符合正常 HTTPS。缺少 fallback 的配置应禁止面向公网发布。

### Shadowsocks

**定位与维护。** Shadowsocks 的实现生态仍然活跃，但必须区分旧版 AEAD、流密码和 Shadowsocks 2022。官方 SIP022 是当前规范，要求固定长度 PSK、BLAKE3 子密钥派生、独立消息类型和完整重放保护。旧 AEAD 没有 UDP 重放保护，也有被官方确认的设计缺陷。`shadowsocks-rust` 把流密码放入默认关闭的构建特性，并明确标注 `UNSAFE`。来源见 [SIP022](https://shadowsocks.org/doc/sip022.html)、[Shadowsocks issue #183](https://github.com/shadowsocks/shadowsocks-org/issues/183)、[shadowsocks-rust README](https://github.com/shadowsocks/shadowsocks-rust/blob/master/README.md)。

**安全设计。** 旧 AEAD 的主要问题不是某一个实现忘了校验，而是协议结构允许跨连接重放、交换和拼接响应，并且旧实现的安全缓解无法可靠扩展。Shadowsocks 2022 已经在协议层修复这些问题。即便使用 SS2022，规范也明确说明它不提供前向保密，因此长期密钥泄露会暴露使用该密钥保护的流量，必须支持凭据撤销与轮换。来源见 [Shadowsocks issue #183](https://github.com/shadowsocks/shadowsocks-org/issues/183)、[SIP022 概览](https://shadowsocks.org/doc/sip022.html)、[Xray Shadowsocks 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/shadowsocks.md)。

**检测风险。** Shadowsocks 原生模式没有 TLS。SS2022 规范强调密文看起来像随机字节流，但这并不等于不会被大规模分类。USENIX Security 2023 已经报告 GFW 通过统计规则识别包括 Shadowsocks 在内的全加密流量。因此 SS2022 的安全修复主要针对协议可靠性与重放，不会消除被统计识别和被阻断的风险。来源见 [SIP022](https://shadowsocks.org/doc/sip022.html)、[USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi)。

**EdgePlatform 当前行为。** 当前允许 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`aes-128-gcm`、`aes-256-gcm` 和 `chacha20-ietf-poly1305`，尚未按协议年代区分生产策略。来源见 [protocol_shadowsocks.go](../../apps/proxy/internal/singbox/protocol_shadowsocks.go)。

**建议。** 基于当前多用户 handler 的可验证支持面，新上线只允许 SS2022 AES-128 和 AES-256。旧 AEAD 仅作为显式兼容选项，并应有淘汰时间。流密码保持拒绝。由于原生模式没有 TLS，应将 Shadowsocks 从核心默认档移出，作为兼容或性能优先档，并强制密钥轮换策略。

### Hysteria v1

**定位与维护。** Hysteria 官方 README 顶部直接把 1.x 标为 `legacy`，并指向单独的 v1 文档。Hysteria2 与 Hysteria1 不兼容，协议与代码都经过重写。来源见 [Hysteria README](https://github.com/apernet/hysteria#readme)、[Hysteria 2 vs 1](https://v2.hysteria.network/docs/misc/2-vs-1/)。

**安全设计。** 本次没有找到只针对 Hysteria v1 且可直接套用到当前 `sing-box/protocol/hysteria` 的公开协议 CVE。它的明确问题首先是生命周期和技术代际，而不是已证实密码学破解。官方已经停止把它作为主推协议，新版能力和修复集中在 Hysteria2。来源见 [Hysteria README](https://github.com/apernet/hysteria#readme)。

**检测风险。** Hysteria v1 同样依赖 UDP/QUIC，面临 UDP 被丢弃、限速和 QUIC 策略过滤。旧代实现的混淆能力和部署方式都不如当前 Hysteria2 的 HTTP/3 masquerade 方案完整。来源见 [Hysteria 文档](https://v2.hysteria.network/)、[Hysteria About HTTP/3](https://v2.hysteria.network/docs/misc/About-HTTP3/)。

**EdgePlatform 建议。** 新套餐和新增用户禁用。仅在已有订阅迁移期间开启，并设置明确截止时间。继续支持 Hysteria v1 会把旧协议和旧 `sing-quic` 依赖长期留在主 worker 中，不利于安全更新。

### Hysteria2

**定位与维护。** Hysteria2 是当前活跃协议，参考实现仓库在 2026-12-25 仍有推送。它继承 Hysteria v1 的主要能力，重新设计了协议，支持 0-RTT UDP、HTTP/3 伪装与不同的拥塞控制模式。来源见 [Hysteria README](https://github.com/apernet/hysteria#readme)、[Hysteria 2 vs 1](https://v2.hysteria.network/docs/misc/2-vs-1/)。

**已确认实现漏洞。** 参考实现 `apernet/hysteria` 在 2026 年公开了四项高危问题，包括极小 `max_datagram_frame_size` 导致的服务器崩溃、sniff 开启时超大 HTTP header 导致 DoS、sniff 下构造 QUIC 包导致 OOM，以及已认证用户通过更改 UDP session 目标绕过 ACL 并访问 localhost 或私网 UDP 服务。其中，极小 datagram 崩溃、超大 HTTP header DoS 和 UDP ACL 绕过明确在 2.9.2 修复，ACL 绕过影响 2.0.0 至 2.9.1。sniff OOM 影响 2.8.1 及更早版本，公告没有列出修复版本。来源见 [GHSA-qh5x-rfwf-rvfv](https://github.com/apernet/hysteria/security/advisories/GHSA-qh5x-rfwf-rvfv)、[GHSA-jqc5-2p7q-fqfc](https://github.com/apernet/hysteria/security/advisories/GHSA-jqc5-2p7q-fqfc)、[GHSA-vgrc-hq28-p3xp](https://github.com/apernet/hysteria/security/advisories/GHSA-vgrc-hq28-p3xp)、[GHSA-9fw6-xgg2-mq9q](https://github.com/apernet/hysteria/security/advisories/GHSA-9fw6-xgg2-mq9q)。

这些公告针对 `github.com/apernet/hysteria` 和 `core/v2`，而 EdgePlatform 使用 `sing-quic v0.6.0`，所以不能把四项 CVE 直接归因给 EdgePlatform。但相似协议逻辑与资源处理路径仍然存在，特别是 UDP 会话 ACL、分片大小、sniff 输入上限和认证前资源配额，必须按同一威胁模型审计。来源见 [apps/proxy/go.mod](../../apps/proxy/go.mod)、[GHSA-vgrc-hq28-p3xp](https://github.com/apernet/hysteria/security/advisories/GHSA-vgrc-hq28-p3xp)。

**检测风险。** Hysteria2 的优势在于可以伪装成 HTTP/3。官方说明如果服务端不配置 masquerade，所有普通 HTTP 请求都会返回 404，这会削弱伪装效果。masquerade 必须真正提供可访问的网页或反代内容。另一方面，部分网络直接阻断 UDP 或 QUIC，官方也明确建议在 UDP 不可用时回落 TCP。若启用 Salamander 混淆，官方同时说明服务端将不再兼容标准 QUIC，也不再是有效的 HTTP/3 服务端，这应作为网络策略选择而不是默认叠加项。来源见 [Hysteria masquerade 文档](https://v2.hysteria.network/docs/advanced/Full-Server-Config/#masquerade)、[Hysteria About HTTP/3](https://v2.hysteria.network/docs/misc/About-HTTP3/)、[USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/zohaib)。

**EdgePlatform 当前行为。** 当前 handler 强制 TLS 与 UDP listener，但没有构造 `masquerade` 字段，也没有暴露真实网页回退。sing-box 已支持 file、proxy、string 三种 masquerade，因此这是当前配置层缺口，而不是协议能力缺失。来源见 [protocols_quic.go](../../apps/proxy/internal/singbox/protocols_quic.go)、[sing-box Hysteria2 options](https://github.com/cedar2025/sing-box/blob/testing/option/hysteria2.go)。

**建议。** 将 Hysteria2 放在单独 UDP 档，不作为唯一出口。发布配置必须包含 TLS、真实 masquerade、每用户带宽和连接上限、UDP idle 超时与出站 ACL。客户端需要 TCP 回退。若网络阻断 QUIC，不要把连接失败误报为账号或凭据错误。

### TUIC

**定位与维护。** TUIC 规范当前版本为 v5，主要用于 0-RTT TCP/UDP 转发和 Full Cone UDP。`tuic-protocol/tuic` 与 `EAimTY/tuic` 最后推送时间均为 2025-05-15，截至评审日约 19 个月没有更新，但仓库未归档。结论是规范仍然可用且较简洁，维护活跃度低于 Hysteria2。来源见 [TUIC 仓库](https://github.com/tuic-protocol/tuic)、[TUIC commits](https://github.com/tuic-protocol/tuic/commits/master/)、[TUIC SPEC v5](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)。

**安全设计。** TUIC 使用 TLS 加密流，认证字段由 UUID 与通过 TLS Keying Material Exporter 生成的 token 组成。规范允许客户端把认证与其他命令并行发送，服务器在认证前只能接收命令头并暂停任务。UDP 部分允许每条 QUIC 连接按 16 位 associate ID 创建 UDP socket。这些机制本身没有已知公开 CVE，但它们要求服务端严格实现认证前暂停、UDP socket 配额、目标地址 ACL、关联超时和并发限制。否则可能被认证用户或并发连接耗尽资源。来源见 [TUIC SPEC](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)、[TUIC 0-RTT 与鉴权说明](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md#authentication)。

**检测风险。** TUIC 没有 Hysteria2 那种标准 HTTP/3 网页 masquerade 设计，外层仍是 QUIC。它更容易受目标网络对 UDP/QUIC 的 QoS、端口过滤和 SNI 策略影响。现有公开论文不能证明 TUIC 在每条线路上都必然失败，但足以要求产品提供 TCP 回退和独立健康检查。来源见 [USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/zohaib)、[Hysteria About HTTP/3](https://v2.hysteria.network/docs/misc/About-HTTP3/)。

**EdgePlatform 当前行为。** 当前 handler 已强制 TLS、UDP listener，并限制拥塞控制值为空、`cubic`、`new_reno` 或 `bbr`。代码尚未看到按用户限制 UDP associate 数量、socket 总量或出口私网访问的独立配额。来源见 [protocols_quic.go](../../apps/proxy/internal/singbox/protocols_quic.go)。

**建议。** 作为可选 UDP 档，只向明确需要 UDP 的用户开放。每个用户应有 UDP associate 上限、并发连接上限、空闲回收和严格的出口 ACL。默认策略不应把私网、回环和管理地址作为可代理目标。TUIC 不承担默认主协议角色。

### NaiveProxy

**定位与维护。** NaiveProxy 当前仍活跃，官方实现复用 Chromium 网络栈，以接近 Chrome 的 TLS、HTTP/2 和 HTTP/3 行为为目标。它同时引入了 Chromium 规模巨大的代码依赖和更新频率，必须使用稳定 tag，不能直接追 `master`，因为官方会随 Chrome 版本重写历史。来源见 [NaiveProxy README](https://github.com/klzgrad/naiveproxy/blob/master/README.md)、[NaiveProxy commits](https://github.com/klzgrad/naiveproxy/commits/master/)。

**安全设计。** 本次在 NaiveProxy 仓库、OSV 和相关 NVD 检索范围内没有找到已发布的协议级漏洞。但 NaiveProxy 的抗主动探测依赖“应用前置”架构，也就是由 Caddy forwardproxy、HAProxy 等常见前端按 HTTP 认证头将代理请求与普通网站请求分开。只暴露一个接受 Basic Auth 的代理 listener，缺少正常的普通站点行为，不能等同于官方推荐形态。来源见 [NaiveProxy 架构](https://github.com/klzgrad/naiveproxy#architecture)、[NaiveProxy README](https://github.com/klzgrad/naiveproxy/blob/master/README.md)。

**检测风险。** Chromium 网络栈可以降低 TLS 参数指纹差异，HTTP/2 多路复用和 padding 可以平滑部分长度特征。但代理负载内部常常再次承载 TLS，因此仍面对 TLS-in-TLS 被动识别。Chromium 版本不匹配也会让指纹与真实 Chrome 群体产生偏差。来源见 [NaiveProxy README](https://github.com/klzgrad/naiveproxy/blob/master/README.md)、[USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting)。

**EdgePlatform 当前行为。** 当前 handler 强制 `tls` 和 `tcp`，并将凭据写入 sing-box naive inbound。但每个代理服务都直接监听一个本地端口，系统没有模型化的“真实前端反代加普通站点”组合。来源见 [protocol_naive.go](../../apps/proxy/internal/singbox/protocol_naive.go)。

**建议。** 作为高级可选协议，定价与产品说明都应明确要求前端反代。没有前端落地的配置不应标记为抗主动探测就绪。服务端还应限制依赖体积与更新责任，客户端侧保持正规发布版本与 Chrome 指纹同步。

### AnyTLS

**定位与维护。** AnyTLS 的目标是缓解嵌套 TLS 握手指纹，提供连接复用与可调整 padding。官方参考仓库 `anytls/anytls-go` 最新 release 为 v0.0.13，EdgePlatform 使用的独立 Go 实现库 `github.com/anytls/sing-anytls` 则 pin 在 v0.0.11。整个协议和实现代际较新，尚未积累像 VLESS 或 Shadowsocks 那样的长期部署数据。来源见 [AnyTLS 仓库](https://github.com/anytls/anytls-go)、[AnyTLS releases](https://github.com/anytls/anytls-go/releases)、[EdgePlatform go.mod](../../apps/proxy/go.mod)。

**已公开的设计弱点。** AnyTLS FAQ 主动列出了多项尚未修复的问题。TLS over TLS 需要更多握手往返，下行流量没有做 padding，PaddingScheme 语法只有固定长度和单一区间随机，首个 RTT 会同时发出三个或更多数据包，TLS-in-TLS 同时改变包长与 MTU 形态，并且由于它不是 HTTP 服务器，仍可能存在主动探测问题。维护者还明确表示默认 PaddingScheme 只是一个示例，不能保证不被墙。来源见 [AnyTLS FAQ](https://github.com/anytls/anytls-go/blob/main/docs/faq.md)。

**实现风险。** 本次没有找到 AnyTLS 的公开 CVE。但当前 EdgePlatform pin 早于上游针对 AnyTLS 控制帧写 deadline 与锁顺序的修复，而且仓库在 `-race` 下会跳过 AnyTLS 客户端真实连接测试。这至少说明当前依赖版本在竞态与稳定性方面不具备成熟证明。来源见 [sing-box commit c388290](https://github.com/SagerNet/sing-box/commit/c3882903855589177deb12d2500830c09969dda0)、[sing-box commit a000201](https://github.com/SagerNet/sing-box/commit/a00020144235490e0ad1fb9208d9cc036f256a47)、[sing-box commit b7b561f](https://github.com/SagerNet/sing-box/commit/b7b561f32b3357b4e7ea4eb28eb98f708095ff7e)、[protocols_tcp_test.go](../../apps/proxy/internal/singbox/protocols_tcp_test.go)。

**EdgePlatform 建议。** 定位为实验档，不由默认套餐启用。升级到包含 AnyTLS 修复的上游库后再评估，服务端需要自定义而非示例 padding，并在真实代表性线路上做主动与被动探测。不要将“缓解 TLS-in-TLS”表述为“不会被识别”。

### Mieru

**定位与维护。** Mieru 是活跃的独立协议与实现，提供 TCP、UDP 传输，不使用 TLS，采用 XChaCha20-Poly1305、用户名密码和时间派生密钥、随机 padding 与重放检测。官方宣称其难以分类和探测，但这类表述属于项目自述，不能代替独立密码学审计。来源见 [Mieru README](https://github.com/enfein/mieru#readme)、[Mieru protocol](https://github.com/enfein/mieru/blob/main/docs/protocol.md)。

**安全设计。** 在本次公告与 OSV 检索中未找到 Mieru 的公开 CVE。规范显示密钥依赖静态用户名、密码和两分钟分桶的系统时间，网络两端时钟偏差不能超过四分钟。它没有基于临时公钥交换的明显前向保密机制，长期凭据泄露会威胁相应时间窗口内的流量。官方 `docs/security.md` 主要讨论浏览器隔离、流量分流和 Tor，并不是密码学审计报告。来源见 [Mieru protocol](https://github.com/enfein/mieru/blob/main/docs/protocol.md)、[Mieru security guide](https://github.com/enfein/mieru/blob/main/docs/security.md)。

**检测风险。** Mieru 没有 TLS，属于无外层协议伪装的全加密流量。USENIX Security 2023 已经说明全加密流量可以被统计分类，但该论文没有专门验证 Mieru。因此合理结论是“具有全加密流量的共性风险，缺少针对 Mieru 的独立大规模验证”，而不是断言它已经被某种规则稳定阻断。来源见 [Mieru README](https://github.com/enfein/mieru#readme)、[USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi)。

**集成风险。** 当前 EdgePlatform 为实现 Mieru，把整个 `sing-box` 替换为 `cedar2025/sing-box`，而该 fork 的 README 明确写着它是 mieru 的参考实现、功能不保证完整并建议自维护。当前依赖的 `mieru` 为 v3.29.0，上游已经到 v3.41.0。也就是说，为了实验协议把整个数据面的维护责任交给了低活跃 fork。来源见 [cedar2025/sing-box README](https://github.com/cedar2025/sing-box/blob/testing/README.md)、[Mieru v3.41.0](https://github.com/enfein/mieru/releases/tag/v3.41.0)、[apps/proxy/go.mod](../../apps/proxy/go.mod)。

**建议。** 放在实验室或小范围试运行，不作为公共默认协议。若业务确实需要 Mieru，应把 Mieru 独立到单独 worker 或专门 fork，用上游稳定 `sing-box` 承载其余九个协议，并为 Mieru 建立固定责任人、上游同步、fuzz 与凭据轮换机制。

## EdgePlatform 安全策略建议

### 协议分层

| 能力档位 | 协议 | 生产默认 |
| --- | --- | --- |
| 核心 TCP 档 | VLESS TLS/Reality | 启用，且强制安全传输 |
| 兼容档 | VMess、Trojan、Shadowsocks、Hysteria v1 | 仅显式选择，按各自最低配置收紧 |
| UDP 高性能档 | Hysteria2、TUIC | 可选，默认提供 TCP 回退 |
| 高级伪装档 | NaiveProxy | 必须部署真实前端 |
| 实验档 | AnyTLS、Mieru | 默认关闭，小范围授权 |

### 最低安全配置

- **VLESS** 只允许 `tls` 或 `reality` 面向公网。`none` 仅在 loopback、私网或开发模式出现。Reality 必须验证 target、SNI、shortId 和私钥，默认避免共享 CDN target。回落限速如启用必须随机化，不能当作固定安全开关。来源见 [Xray VLESS 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/inbounds/vless.md)、[Xray Reality 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/transports/reality.md)。
- **VMess** 生产只允许 `tls` 与 `alter_id=0`。任何 `none` 或 `alter_id>0` 都应在编译或配置发布阶段拒绝。来源见 [Xray v1.5.1 说明](https://github.com/XTLS/Xray-docs-next/blob/main/docs/about/news.md)、[protocol_vmess.go](../../apps/proxy/internal/singbox/protocol_vmess.go)。
- **Trojan** 生产必须配置 TLS 和实际可用的 fallback。缺少 fallback 时只能用于内网实验。来源见 [Trojan Protocol](https://trojan-gfw.github.io/trojan/protocol)。
- **Shadowsocks** 新用户只允许 `2022-blake3-aes-128-gcm` 和 `2022-blake3-aes-256-gcm`。旧 AEAD 仅作为带截止时间的兼容档。流密码和未知方法全部拒绝。来源见 [SIP022](https://shadowsocks.org/doc/sip022.html)、[shadowsocks-rust README](https://github.com/shadowsocks/shadowsocks-rust/blob/master/README.md)。
- **Hysteria v1** 不提供新实例。已有实例只能进入迁移状态。来源见 [Hysteria README](https://github.com/apernet/hysteria#readme)。
- **Hysteria2** 必须启用 TLS、真实 masquerade、每用户带宽与连接上限、出口 ACL。未配置 masquerade 时不标记为抗审查就绪。来源见 [Hysteria masquerade 文档](https://v2.hysteria.network/docs/advanced/Full-Server-Config/#masquerade)、[Hysteria 2 vs 1](https://v2.hysteria.network/docs/misc/2-vs-1/)。
- **TUIC** 必须启用 TLS，并增加 UDP associate、socket、连接数和速率上限。默认拒绝代理私网、回环、链路本地和管理网地址。来源见 [TUIC SPEC](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)、[GHSA-vgrc-hq28-p3xp](https://github.com/apernet/hysteria/security/advisories/GHSA-vgrc-hq28-p3xp)。
- **NaiveProxy** 必须配合独立的前端反向代理与普通站点。只监听代理端口的配置不能标记为抗主动探测就绪。来源见 [NaiveProxy README](https://github.com/klzgrad/naiveproxy/blob/master/README.md)。
- **AnyTLS** 保持实验标签。升级到包含后续修复的依赖后再开放较大流量，使用自定义 padding，禁止默认凭猜测启用。来源见 [AnyTLS FAQ](https://github.com/anytls/anytls-go/blob/main/docs/faq.md)。
- **Mieru** 保持实验标签，强制时钟同步，记录 `traffic_pattern` 版本，独立管理 fork 与依赖更新。来源见 [Mieru protocol](https://github.com/enfein/mieru/blob/main/docs/protocol.md)、[cedar2025/sing-box README](https://github.com/cedar2025/sing-box/blob/testing/README.md)。

### 策略与产品接口

1. **把安全约束放进编译层和发布器。** 仅靠管理界面的提示不够。能够生成合规模板的同时，也必须在服务端拒绝不安全的协议组合，避免旧数据库、脚本或 API 调用绕过。来源见 [EdgePlatform proxy policy](../../contracts/policy/proxy.go)。
2. **给协议声明清晰能力状态。** 至少记录是否可作为默认协议、是否为兼容档或实验档、是否要求 TLS、是否要求 fallback 或 fronting、是否使用 UDP、是否已经弃用。前端据此展示风险并决定是否允许公网发布。
3. **UDP 单独授权。** Hysteria2 和 TUIC 属于独立能力，不能随 TCP 套餐自动开启。每个节点要有 UDP 健康探测，当 UDP 不可用时通知订阅端使用 TCP 回退。来源见 [Hysteria About HTTP/3](https://v2.hysteria.network/docs/misc/About-HTTP3/)。
4. **出口默认拒绝私网和管理面。** Hysteria 的已认证 UDP ACL 绕过公告说明，即使有认证也不能把用户可控目标当作可信。EdgePlatform 需要在节点和应用层同时限制私网、回环、NetBird、管理网和云元数据地址。来源见 [GHSA-vgrc-hq28-p3xp](https://github.com/apernet/hysteria/security/advisories/GHSA-vgrc-hq28-p3xp)。
5. **把回落一致性纳入节点验收。** 对 Reality、Trojan fallback、Hysteria2 masquerade 和 Naive fronting 做未认证请求测试，核对状态码、响应头、证书和关闭行为是否与真实站点一致。来源见 [Trojan Protocol](https://trojan-gfw.github.io/trojan/protocol)、[Xray Reality 文档](https://github.com/XTLS/Xray-docs-next/blob/main/docs/config/transports/reality.md)、[NaiveProxy README](https://github.com/klzgrad/naiveproxy/blob/master/README.md)。
6. **把协议安全状态做成可部署约束。** 弃用协议只能占迁移额度，实验协议只能受权用户使用，要求 TLS 的策略不满足时拒绝生成配置，要求 fronting 的配置未部署前端时拒绝宣称抗探测。

### 依赖治理

1. **停止把所有协议绑死在 2026-03 的 fork（已完成）。** 至少为九个上游已支持协议建立升级路径，目标是把 `sing-box` 恢复到上游稳定版。若 Mieru 仍需保留，则给 Mieru 单独 worker 或单独维护分支，避免一个实验协议阻塞 TLS、QUIC、VMess、Shadowsocks 和 AnyTLS 的安全修复。来源见 [EdgePlatform go.mod](../../apps/proxy/go.mod)、[v1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11)、[cedar2025/sing-box README](https://github.com/cedar2025/sing-box/blob/testing/README.md)。
2. **引入依赖准入检查。** 发布前执行 OSV、`govulncheck` 和 GitHub Advisory 检查，记录 SBOM，归档每个发布对应的协议库版本。对候选版本的差异做协议层回归，至少覆盖 AnyTLS、Naive、VMess/VLESS、Shadowsocks 和 TLS 热重载。
3. **为高风险解析面做 fuzz。** QUIC datagram 大小、UDP 分片、HTTP header、padding 长度、认证前命令和 session 关闭竞态是最值得优先覆盖的输入。来源见 [GHSA-qh5x-rfwf-rvfv](https://github.com/apernet/hysteria/security/advisories/GHSA-qh5x-rfwf-rvfv)、[GHSA-jqc5-2p7q-fqfc](https://github.com/apernet/hysteria/security/advisories/GHSA-jqc5-2p7q-fqfc)、[GHSA-9fw6-xgg2-mq9q](https://github.com/apernet/hysteria/security/advisories/GHSA-9fw6-xgg2-mq9q)。
4. **维护策略与真实测试线。** 任何协议都不能仅凭论文或仓库自述获得“不可检测”标签。应在不同运营商、不同时间段验证 TLS 握手、连接建立、首包长度、UDP 可达性、SNI 与持续传输表现，并把测试结果与协议版本、客户端指纹绑定。

## 最终判断

如果只问哪几个协议存在明确问题，答案是旧 Shadowsocks AEAD 和 Hysteria v1 最应淘汰，VMess 旧参数不应继续进入新部署。Trojan、AnyTLS、Mieru、TUIC 的主要风险分别是维护老化、年轻且自认有弱点、缺少独立审计与依赖 fork、规范低活动。VLESS、Hysteria2、NaiveProxy 的设计方向和生产活跃度更好，但都高度依赖正确配置，不能脱离 TLS、fallback、masquerade 或 fronting 单独评价。

如果只问哪类最容易在受限网络中被识别或阻断，裸 VLESS、裸 VMess、旧 Shadowsocks 和其它无外层 TLS 的全加密流量风险最高，Hysteria2 与 TUIC 还需要额外考虑 UDP/QUIC 网络策略。TLS-in-TLS 方案并非安全无虞，只是观察成本通常高于未加保护的裸协议。任何“无 CVE”结论都只适用于公开检索范围和特定版本，不能替代依赖升级、配置审计和真实线路测量。
