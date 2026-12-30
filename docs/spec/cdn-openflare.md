# Edge CDN 全链路设计与 OpenFlare 对照

**`edge-cdn` 的业务代码已使用 Rust 和 Pingora 实现。** 每台纯 CDN 机器只需两个常驻进程。Go `edge-node` 负责设备、配置交付和回执，Rust `edge-cdn` 直接服务访客。保留引擎替换能力，只开发这一套生产实现。

**优先解决共享入口的租户隔离。** 一个站点换证时，其他客户的连接应保持正常。离线节点在缓存清理后重新加入时，不能再次提供旧对象。域名转移后，昨天积压的用量仍应记在昨天的合同上。三件事都需要系统记住每个站点在每台机器上何时使用过哪个版本。

本文核对 [OpenFlare 59640c4](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/architecture.md) 的设计与实现，及 EdgePlatform 的开发版。第 3 节区分实际能力与缺口，第 4 至 6 节描述后续生产设计。具体运行步骤见[开发手册](../../apps/cdn/README.md)。配套 [引擎设计](cdn.md) 详述请求流程、缓存竞态、其他项目对照和压测方法。

## 1. 哪些部分用 Rust

<div class="diagram">
<div class="twocol"><b>EdgePortal · 客户域名</b><b>EdgeConsole · 员工域名</b></div>
<small>HTTPS · /api/v1</small>
<div><b class="control">Go EdgeAPI 集群 · 业务、编译和发布</b></div>
<small>设备主动连接 ↕ 双向 gRPC + mTLS</small>
<div><b class="agent">Go edge-node · 设备管理</b></div>
<small>本机 UDS ↕ 配置、回执和用量</small>
<div><b>访客 → Rust edge-cdn → 源站</b></div>
</div>

| 组件 | 建议职责 | 不授予的权限 |
| --- | --- | --- |
| EdgeAPI / worker | 项目、订单、权益、域名认领、DNS、ACME、站点编译、放置、发布、清理任务、计量和结算 | 业务 API 不直接改服务器进程或网卡 |
| EdgeNode | 唯一机器身份、会话恢复、制品校验与授权交接、独立服务升级、转交回执和用量 | 不解读客户 HTTP 请求，不在每次握手或回源时参与决策 |
| edge-cdn | TLS、H1/H2、可选 H3、规则、访问控制、WAF、缓存、选源、流式交付与本地计量 | 无机器控制私钥、数据库凭据、DNS 写权限、BIRD 控制口和内核网络管理权 |
| edge-proxy / BIRD / 内核 | HTTP 与 SOCKS5 正向代理、sing-box 订阅服务独立运行。路由由 BIRD 负责，转发由内核负责 | CDN 站点不触发 BGP 或 WireGuard。只有已批准的 BGP 骨干链路启用内核 WG |

**全 Rust 的边界。** OpenFlare 的 [Edge 依赖](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/Cargo.toml#L8-L36) 选用 Pingora 0.9.1 的 OpenSSL、proxy、cache 特性。H3 使用 Quinn、h3 和 rustls [适配 Pingora 的自定义会话](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/http3.rs#L1-L49)。[安全库](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/shared/security/Cargo.toml) 默认接入的 [zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec/blob/5ff7540236bf1bac277062a058ba1c5af0a35fb6/README.md) 自身采用 Rust。建议以这组组件做兼容性验证，业务无需 Go 插件、Lua 或本机 HTTP 二次转发。整个依赖树仍可能含 C 和汇编，发行前按目标平台核对链接库与安全更新。

**复用范围。** [OpenFlare 的声明](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/NOTICE) 标注 AGPL-3.0-only。[Pingora](https://github.com/cloudflare/pingora) 采用 Apache-2.0。采用公开接口和行为作为参考，独立实现 Edge 的业务逻辑，逐项核对选用的库、规则包与数据文件。当前引擎依赖 Pingora 和 OpenSSL，未复制 OpenFlare 的代码。

## 2. 按业务环节对照

优先级说明开发依赖和验证成本。P0 是可向客户交付并计费的基础，P1 是规模扩大后值得投入的能力，P2 是独立产品或需实测证明收益的选项。无需为此安排三次上线。

### 从订单到站点生效

| 环节 | OpenFlare 可借鉴的做法 | Edge 的决定和缺口 |
| --- | --- | --- |
| P0 项目与权限 | [控制面分层](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/control-plane-architecture-design.md) 将业务变更、编译与后台执行分开 | 用现有组织、项目、合同和权益做授权。客户只选允许的服务区域。运营配置池、容量、基线和故障域。付款成功只创建权益，域名待验证时不能显示站点在线 |
| P0 域名 | [Zone 模型](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/zone-design.md) 将注册域、具体主机名、路由与证书分开 | 注册域用于分组，权限落到已验证的主机名。允许单独授权子域。增加通配与精确名的并发冲突检测，解绑保留对残留解析的保护 |
| P0 DNS 和证书 | [多服务商账户](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/cloudflare-pointing.md) 发现可管理区域，[证书流程](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/guide/certificates.md) 复用 DNS 授权 | 外部 DNS 提供 CNAME 与 TXT 自检，托管记录只在明确授权下修改。预检 CAA、证书覆盖、私钥匹配与续签依赖。代理 DNS 和多级 CNAME 分开诊断 |
| P0 配置编译 | [刷新器](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/internal/controlplane/publication/refresh.go#L18-L83) 在提交后唤醒，周期复查源版本并在一致读中编译，[发布模块](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/internal/controlplane/publication/release.go) 保存版本 | 区分站点草稿、已批准版本、实例期望和实际运行版本。编译排队及失败可见。按实例合并客户改动，条件更新时发现版本变化就重新合并 |
| P0 同步恢复 | [清单与资源摘要](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/control/config_sync.rs) 支持按需同步，[当前和上一份快照](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/config.rs#L608-L694) 支持冷恢复 | 沿用双向 gRPC。通知只唤醒，断线按已应用版本、待决操作和回执补齐。上一份仅可在当前授权允许时恢复 |
| P0 私钥分发 | [服务器审查发放范围](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/internal/apps/openflare/agent/tls_keys.go#L35-L57)，[离线 TLS](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/offline_tls.rs#L24-L72) 有独立密钥和授权期限 | 为已批准的候选预检及现役服务分别签发授权，限制目标、用途和期限。密钥按受众封装。解决失联时进程重启、紧急撤销与过期的差异 |
| P0 入口切流 | [外部 DNS 指向](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/cloudflare-pointing.md) 与 [SmartDNS](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/smartdns-design.md) 分开 | 先直接探测每个目标 IP 的证书与真实内容，再检查公网解析和实际可达性。分别显示已部署、可接流、解析中和已验证。外部记录被人工修改时停止自动覆盖 |

### 从一次访问到一次结算

| 环节 | OpenFlare 可借鉴的做法 | Edge 的决定和缺口 |
| --- | --- | --- |
| P0 请求与回源 | [请求处理](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/request.rs) 与 [上游选择](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/upstream.rs) 分开 | 补齐路径路由、源站组、主备和健康状态。按租户、TLS 与协议隔离连接池。为 WebSocket、SSE 和 gRPC 区分超时、缓存和计量。禁止自动重放有副作用的请求 |
| P0 防护 | [有界安全执行器](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/prebuffer.rs#L37-L65) 约束正文、时间、队列和并发。[规则编排](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/waf-orchestration-design.md) 区分全局和站点策略 | 先做平台基线、受管规则包、站点例外和影子比较。明确超限、超时和检查不完整的处理。客户只可配置授权范围内的条件和动作 |
| P0 本机缓存 | [缓存策略](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/edge-cache-design.md) 分请求准入和响应准入，处理 Age、304 和 Vary。[磁盘实现](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/shared/ofc/src/disk.rs) 分段管理 | 已支持按机器设置两层上限、流式写盘、定向清理与预热。本机同变体同区间可合并，已验证 16 个并发 HTTP/3 请求一次回源。仍需测长下载与多机同时过期。默认带 Cookie 的请求绕过共享缓存。证书或采样率变化保留缓存，内容与访问边界变化才换代 |
| P0 清理和预热 | [邻居失效通知](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/cache/ofc/invalidation.rs#L1-L48) 有队列上限，可尽力通知 | 另设持久清理序号、目标和逐节点回执。离线节点显示待确认。预热检查对象实际入库，另计源站流量。客户操作限定已认领域名和路径 |
| P0 日志与计费 | [访问事实](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/telemetry/access_log.rs#L25-L67) 带路由、发布序号和摘要。[观测设计](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/observability-design.md) 区分业务、边缘和宿主机 | 单列不可采样的结算流水。访问记录按当时绑定授权查询，流量账单按历史权益归属。计费缺样、重复和冲突可追查，网卡总量只用于容量分析 |
| P0 故障与升级 | [节点策略与站点覆盖](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/guide/performance-policies.md) 区分热更新和排空。[升级恢复](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/control/update/lifecycle.rs#L224-L253) 记录尝试与回退 | EdgeNode 管二进制升级，systemd 分开保活，Rust 进程只管配置切换。为同机 BIRD 全表、代理、控制和计量预留资源。验证旧 CPU、断电和不兼容快照 |
| P0 停服与迁移 | [配置同步](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/control/site_sync.rs) 对最新版本和失败版本分别记账 | 引入独立于配置的撤权进度。先停止新接入，按策略排空现有连接，再撤销密钥、清内容、结清迟到用量。站点删除不能删除共享监听或别人的证书 |

### 有条件引入的能力

| 优先级 | 可以学习的实现 | 采用条件 |
| --- | --- | --- |
| P1 HTTP/3 | [把 QUIC 请求转换成统一会话](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/http3/session.rs) | 已接入可选 QUIC 监听、Pingora 自定义会话与证书探测，和 H1/H2 共享策略与缓存。[回源协议](../../apps/cdn/README.md#http3-回源)独立选择，h3 使用受许可的固定地址与 TLS 身份。公网 UDP 可达性、抖动、过载和排空仍需验收 |
| 预留 SmartDNS | [按链路质量选点](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/dns/src/engine.rs#L1154-L1235) 和 [样本回退](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/dns/src/quality.rs#L128-L191) | 先在控制面提供模拟解析，按地区、ASN、地址族记录质量与时效。自建权威 DNS 独立部署并预留容灾，不塞进每个 CDN 进程 |
| P1 诊断、风控和自动化 | [离线复核](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/risk-replay.md) 和 [CLI / MCP](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/guide/automation.md) | 用同一套权限、幂等键、审计和版本预览。AI 可解释误拦、容量和账单，默认只读，不能自行发布。限时诊断限制站点、字段、样本量和保存时长 |
| P2 区域缓存 | [一跳近邻读取](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/shared/ofc/src/peer/mod.rs#L130-L154) | 两台机器分属不同机房时先各自直连源站。等同区域有足够节点后，对比减少的回源字节、额外 RTT 和失效成本。按站点授权，避免隐式建立全网互信 |
| 预留 Pages 和 Wasm | [独立资源与执行边界](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/edge-runtime-design.md) | 为路由目标保留类型和能力版本，当前只接受受控 HTTP 源站。静态托管与 Wasm 留给后续能力版本。Tunnel 在网络模块另行设计和评估，本轮不提供私网连接器 |

## 3. 仓库里已有的基础和实际缺口

[CDN 数据字典](../models/cdn.md) 包含 18 个基线模型。迁移 006 和 007 追加访问批次、访问记录和 DNS 调度策略。迁移 020 增加派发时的站点版本和 WAF 事件，024 和 025 分别持久化每机缓存采样和 HTTP/3 源站选项。路径含 `/cdn/` 的本地 HTTP 操作共 50 个，客户占 30 个，员工占 20 个。已接入客户发布、回滚、预热、日志、自动续期、证书、WAF、清理、区域放置、用量、健康地址调度和 DNSPod/Bunny GeoDNS 规则。外部 DNS 与 CA 联调、真实递归解析命中、日志保留和商业结算仍待完成。验证记录见[全流程审查](../review-2026-12-29.md)。

| 现有位置 | 还不能表达或执行的内容 | 建议改动 |
| --- | --- | --- |
| `contracts/http/openapi.json` | 站点与源站控制面已实现，`OriginInput.port` 已收紧到 1 至 65535。`RuleInput` 有单项和组合条件、动作枚举及限流参数，尚无更细的缓存条件、探测路径和预览语义 | 用有版本的类型化条件、动作和组合限制。明确健康路径、期望状态和超时。预览返回命中顺序和拒绝原因 |
| [制品协议](../../contracts/proto/artifact.proto) | 开发版支持单站 1 至 8 个加权源站、一张证书、独立授权期限、精确主机名、路径清理和结构化 WAF | 补资源目录、多证书绑定、策略版本、权益期限、必要能力、撤权及清理基线。引用有类型、长度、摘要和授权范围 |
| [机器控制协议](../../contracts/proto/control.proto) | `Result` 能描述实例状态，无法直接展示各站点、各域名的验证结果。`Telemetry` 可上报设备、模块、每机 CDN 缓存统计和 BIRD 状态。预热任务有独立结果，访问日志有专门的批量上报流 | 增加有界站点证据摘要与分批获取能力，保留现有会话、制品、日志、用量和健康通道 |
| `apps/api/internal/machinestream` 与 `apps/node/internal/agent` | 已接入代理、路由和 CDN 工作进程，支持整机快照、区域发布、续期与机器回执 | 增加站点级证明、客户自助预览和可恢复的跨区域切流 |
| [本机协议](../../contracts/proto/local.proto) 与 `apps/node/internal/agent/proxy_worker.go` | 已定义 Workload 和 AgentIngest。当前代理和 CDN 路径基于同 UID、私有目录和 4 MiB 清单限制 | 生产环境计划让 CDN 以独立 UID 运行，双向校验对端凭据，分开控制和上报 socket。控制消息保持小，资源按摘要分块交付。不能简单放大代理限额或放宽代理权限 |
| `apps/node/internal/policy/plan.go` | 非路由模块禁止带 Engine、BGP 和 WG 字段 | 不改变此约束。Rust 构建版本、功能和 schema 通过 Describe 与 Hello 协商，只向兼容机器发布 |
| `db/schema.sql` 和 `apps/api/internal/lifecycle/states.json` | `assignments.org_id` 是机器归属，`site_versions` 只有站点状态，`operation_receipts` 记录单次操作。缺少将三者组合起来的时间历史 | 分开保存客户站点版本、实例清单、单站应用证据、实际服务归属和入口切流状态。不能把机器 ID 当成站点或权益 ID |
| `usage_batches`、`usage_lines`、`cdn_release_sites` | 可以按历史版本校验站点、项目和权益归属，支持迟到用量 | 补齐缺样告警、争议复算与商业结算 |

### 数据模型增量

下表列出建议的持久化边界。先复用现有订单、权益、任务、部署、端口、证书和计量模型。表中包含目标设计，实际落库字段以数据字典为准。

| 领域 | 拟补充模型和关键字段 | 必须保持的约束 |
| --- | --- | --- |
| 域名和 DNS | `domain_scopes`、`dns_targets` 保存父域锁范围、主机名、记录、授权、期望值与实测值 | 现有 `domain_claims` 对完全相同名称唯一。增加父域竞争锁，精确名与覆盖它的单层通配在同一事务检查。记录被外部修改时按原值比较，禁止覆盖 |
| 路由与回源 | `site_routes`、`origin_groups` 归属 `site_version_id`，关联域名、路径条件、优先级、目标组、主备、探测与重试策略 | 一次编译固定全部依赖版本。每个请求有唯一终止动作。禁用跨项目源站引用和无穷重写 |
| 放置与授权 | `cdn_instances`、`cdn_site_bindings`，包含实例、分配、站点、项目、权益、启用与停止时间、授权代次 | 共享端口由运营实例申请一次。每条站点绑定单独校验项目权益。同站点可以有多个区域副本，单个副本的归属区间不得重叠 |
| 发布与证明 | `cdn_manifest_sites`、`cdn_site_results` 以分配、实例版本和站点为索引，关联站点版本、绑定、操作、证据和探测时间 | 清单固定成员，回执不能替未探测的主机名背书。最新状态与历史证据分开查询。未确认的区域保留失败原因 |
| TLS 与撤权 | `cdn_key_grants`、`cdn_revocations` 记录接收实例、证书指纹、用途、版本范围、有效期、撤销序号和发放审计 | 只有密钥引用和审计元数据入业务表。服务授权到期、撤销和证书自然过期分别处理，回滚不降低撤权序号 |
| 缓存操作 | 扩展 `cache_jobs` 的范围类型、站点序号、命名空间，新增 `cache_job_targets`、`cache_checkpoints` | 清理分配站点连续序号，预热单独排队。每个目标持久保存处理进度。新副本上线前必须追平基线 |
| 防护与观测 | `waf_policy_versions`、`cdn_diagnostic_sessions`、日志批次索引与用量绑定引用 | WAF 绑定不可变版本。诊断有范围、截止时间和审计。访问明细可过期，账单仍能依历史绑定复算 |

客户沿用 `/api/v1/projects/{project}/cdn/sites`，补齐 DNS 授权范围、路由编辑、按区域的发布证据、清理进度和请求诊断。复用项目的 `jobs/{id}` 展示异步结果。员工在 `/api/v1/admin/cdn` 增加容量、性能模板、密钥发放审计、清理落后和计费异常视图。项目可见的日志、错误和任务明细不能包含同实例其他项目或机器控制信息。

## 4. 生产目标与当前实现的区别

开发版仅支持全量 APPLY。证书与密钥可由本地预置或经 EdgeNode 加密交付，激活后逐个主机名核对本机 TLS 指纹。`artifact_sha256` 校验原始制品，`content_sha256` 校验固定版本 Go 生成器的 CDNPlan 编码。Rust 同时要求重新编码的整份清单与收到的原始字节一致，未知字段与未支持的编码形式一律拒绝。版本兼容需双方共同验证。以下为后续目标。

假设两个客户共享节点 N 的 443。当前实例版本为 50，包含甲站点 v7、乙站点 v3。甲要切源站，乙同时换证。

1. **提交与编译。** Go API 校验项目、权益、依赖版本、幂等键和预览摘要。已批准变更连同 outbox 入库。编译器在一致视图中读取资源，将结果条件写入。甲先成功时，实例 51 包含甲 v8 与乙 v3。乙的编译若仍以 50 为基线，必须在 51 上重算为 52，包含甲 v8 与乙 v4。
2. **资源交付。** EdgeNode 通过现有 `Connect` 收到指令，使用 `Fetch` 请求该目标获准访问的缺失资源。清单引用一份完整目标集合，普通更新只下载变化的字节。预先限定单资源、资源总量、解压量与并发。清单过大时按摘要索引分页，缺页不得激活。丢通知后通过 `Reconcile` 重新核对。
3. **预检。** 通过本机 `Execute(PREPARE)` 交付只读句柄。Rust 校验资源类型、版本、站点授权、证书覆盖、规则预算、源站和监听。缺必需能力时返回明确错误，保留现役配置。候选不可通过公网触发私钥使用。
4. **激活与探测。** 对已有监听一次切换完整快照。已建立的连接可以排空，每个新流重新检查域名与当前授权。用明确的 IP、Host、SNI 和预期响应探测变更站点，并对未变更站点做隔离抽查。新区域先验证再切入 DNS。已有流量的区域先在独立预检入口测试，实际切换后再验证，失败可短暂影响正在变更的站点。
5. **提交与恢复。** 同一实例的激活操作串行执行，下一份清单可预编译。操作、当前版本、候选、上一份可恢复快照和待确认回执分别持久化。EdgeNode 重启先取 `Status` 并核对运行摘要。上一操作失败时，队列中的后续清单按有效基线重算。已提交后回滚甲要生成更高版本，保留乙的有效版本。
6. **控制副本切换。** 过期会话不能继续下命令。新协调者读持久决定、已应用版本和未决回执。重传沿用原操作 ID 及原回执字节，历史回执只补证。两台机器可分别成功或失败，门户按真实区域显示进度，不要求所有站点参加全网事务。

### Go 与 Rust 的接口细节

- **只定义一份协议。** Rust 以 [prost](https://docs.rs/prost/latest/prost/) 和 [tonic 的 UDS 支持](https://docs.rs/tonic/latest/tonic/transport/server/struct.UdsConnectInfo.html) 消费共享 proto。Go 与 Rust 生成代码各自编译。双方按预配置 UID 验证 Unix 对端，无法取得对端身份时拒绝。只读目录以实例隔离，句柄禁止携带路径。
- **按原始字节验证。** [Protobuf 不保证跨实现的规范化序列化](https://protobuf.dev/programming-guides/serialization-not-canonical/)。拟将 `content_sha256` 定义为独立清单正文原始字节的摘要，正文不含该摘要本身。`artifact_sha256` 校验实际传输的制品。签名绑定机器、目标、版本、schema、有效期和正文摘要。保存原始字节，禁止解码再编码后计算对端摘要。未知必需能力、未知动作及冲突字段在执行前拒绝。
- **把密钥与普通资源分开。** 设备私钥留在 EdgeNode。CDN 进程持有仅用于接收本站点密钥材料的本地密钥，公钥由已认证 EdgeNode 登记，不获得第二个远程控制身份。密钥领取要核对有效分配、允许的证书、接收方和操作用途。普通快照、日志和崩溃报告禁止保存明文。现有 `contracts/device/sealed.go` 是代理专用封装，需要单独定义 CDN 使用方式。
- **多个期限分别生效。** 操作截止时间约束新操作。运行时按站点授权、证书和密钥授权三者最早截止时间停止对应入口。缓存读取授权独立到期时可转为回源。撤权记录独立持久化，检查点丢失或时间不可信时先在线核对。离线无法保证即时撤权，必须明确最长期限。
- **离线恢复有代价。** 默认只在内存持有站点私钥。仅重启 EdgeNode 时 Rust 继续服务。若 Rust 进程也在断网期间重启，缺密钥的 HTTPS 入口等待重新授权。需离线冷启动的区域显式启用有期限的加密密钥包，保护密钥与密文分开保存。不能用同机密文保证设备失陷后的保密性。


## 5. 请求正确性、用量和故障恢复

**两个必须独立验证的顺序。** 请求先完成平台限制、域名授权、路径改写、WAF 和鉴权，再共享缓存或回源。清理先持久化失效范围，保证新读取和在途填充都受约束，再确认用户任务。排障时需要还原请求经过的机器、使用的站点版本和命中的规则。

### 容易被框架选型掩盖的细节

- **正文防护。** 必须检查完整正文的路由，在通过前不能把未检查部分流给源站。对上传和长流显式定义检查范围、字节限制和超限响应。必选防护缺失时拒绝对应请求，影子检测超时只记缺口。节点和租户分别限制 CPU、排队、压缩前后字节与并发，避免一个站点耗尽共享线程。
- **缓存和协议。** 先验证条件请求、304 修改 Vary、Age 传递、编码变体及冷热点合并。OpenFlare [可从缓存读取 Range](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/cache.rs#L321-L348)，[写入判定](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/cache.rs#L514-L530) 跳过 206 与带 Content-Range 的响应。EdgePlatform 可从完整对象读取单段区间，也能存储严格验证的 206。分片拼接要求相同强 ETag、总长度与表示信息。覆盖不全时转发原区间，按缺口填充仍待评估。
- **缓存失效。** 以客户可见 URL 匹配所有变体及分片。旧填充提交时再查失效序号。清理 41、43 先到时，只能确认连续到 41，直到 42 补齐或完成整站换代。预热禁止绕过访问策略。配置回退、缓存清理、授权撤销各用独立序号。
- **入口健康。** 一站的源站返回 5xx 只改变该站源站池。共享 Anycast 前缀仍在宣告时，其他站点不能受牵连。新站点必须能被所有可能接流的入口服务或经受控路径转发，否则先使用区域专用入口。共享前缀的调整由运营授权的路由模块独立决定。
- **预算。** 资源配置由机器可用额度、运营上限和站点策略共同约束。为索引、正文检测、慢连接缓冲、缓存读写、候选快照与旧版本并存、日志和计量保留空间。先限制预热和影子检查，再停止缓存写入。未确认用量和撤权记录不能被缓存回收覆盖。

### 从一次下载到一行账单

假设按压缩后实际下行正文计费，客户下载一个 10 MiB 对象，连接中断前边缘向下游成功写入 3 MiB。即使源站传来 10 MiB 且重试额外获取 2 MiB，交付量仍只记 3 MiB。这里的成功写入不表示客户端应用已经读完。缓存命中与回源使用同一计量点，探测、预热、节点间流量和回源另记运营成本。

| 信息 | 记录内容 | 谁需要它 |
| --- | --- | --- |
| 访问与安全事件 | 请求 ID、站点、路由、发布摘要、缓存结果、尝试次数、错误阶段、WAF 版本和耗时 | 客户可查本项目的脱敏事实，员工按权限查看区域和机器证据。日志有采样与保留期限 |
| 实例和宿主机 | 监听就绪、快照、证书期限、连接、队列、CPU、RSS、磁盘压力、网卡流量 | 运营看容量与故障域，门户只展示受影响的服务区域 |
| 计费用量 | 绑定 ID、站点、权益、账期、度量、数量、策略版本、批次、计量代次和序号 | 由结算系统独立接收和核销。按带宽计费时各机器先按时间窗合并，再按合同计算分位数 |

Rust 进程分窗汇总，长连接跨账期或绑定变化时拆行。本地批次落盘后经 `SubmitUsage` 交给 EdgeNode。后者持久接收后才能确认本机交接，再通过 `ReportUsage` 上传。仅在平台确认存储或完全相同的重复批次后清理转发记录。相同序号不同摘要隔离。机器崩溃导致尚未落盘的窗口缺失时显式报缺，按合同处理，禁止用采样访问日志推算收费。若计量保留区将满，按套餐停止新的付费请求或使用已有额度内的有限宽限，并告警。

### 故障验收表

| 注入条件 | 应看到的行为 |
| --- | --- |
| 两个项目同时认领 `*.example.com` 与 `img.example.com` | 同一覆盖范围最多允许一个项目发布。精确名不能绕开已有通配占用，根域与多级子域按各自覆盖范围校验 |
| 乙换证时证书与私钥不匹配，甲正在下载 | 拒绝乙的候选，甲的连接不受影响。更新乙后检查 H1、H2 和启用中的 H3 均返回新指纹 |
| 一台 API 在验证回执到达后、确认发送前退出 | 新副本按操作与回执 ID 去重，不重复执行。最新已提交内容与节点实际摘要一致 |
| 已撤销站点的旧快照完整，最新文件损坏 | 恢复时先执行当前撤权下限。旧绑定不恢复。其他有完整授权的站点可独立恢复 |
| 一台机器断网，另一台正在填充时收到清理 | 在线机器确认后新请求不能读旧内容。离线机器列为待确认，重连后先追平清理进度再就绪 |
| 流量高峰时磁盘满、WAF 队列满或单源站过载 | 缓存停止新写入，按站点限制资源。核心防护不能静默跳过。回执、计量和路由保有独立资源 |
| 域名从甲迁到乙后收到甲的旧用量 | 根据历史绑定和账期核销甲的用量，乙不能看到甲的日志。重复批次收费一次 |
| 新构建在旧 CPU 上无法启动 | 按架构基线预检，先在同类测试机试启动。失败后恢复上一构建与兼容快照，其他进程不跟随重启 |
| 托管 DNS 被人工更改，或源站故障但节点仍健康 | DNS 冲突提示复核，禁止覆盖外部修改。单站故障不改变共享 BGP 宣告 |

## 6. 下一步编码顺序和选型验证

| 顺序 | 工作范围 | 可交付证据 |
| --- | --- | --- |
| 1 | 补站点路由、实例与项目历史绑定、证据结构、规则和资源协议，约定测试向量 | Go 编译、Rust 验证同一份不可变制品。预览和实际请求对域名、改写、查询参数、缓存键、动作与错误码给出相同结果 |
| 2 | 在现有 Rust 工作进程与 UDS 基础上，增加进程隔离、密钥分发和独立业务探测 | 两个 EdgeAPI 副本可发布两个测试站点，真实 HTTPS 请求经同端口抵达各自源站。停止 EdgeNode 后已有授权仍能工作 |
| 3 | 接通下单权益、域名、ACME、托管与自管 DNS、策略基线和入口探测 | 两个项目可各自发布、续证、改源站、回滚及停服。门户能解释失败，运营能按证据定位 |
| 4 | 实现缓存读写、清理、预热、WAF 预算、用量交接和客户查询 | 通过旧填充、离线重放、错序批次、计费缺口和跨租户故障测试。逐项确认收费口径 |
| 5 | 覆盖排空升级、资源极限、区域切流与容量验证 | 按真实业务比例回放冷热点、动态 API、TLS 建连、带正文 WAF、大文件和长连接。得到每核吞吐、P99、每交付 GiB 的 CPU、峰值内存、磁盘写放大与回源成本 |

**本地已验证**两个完整的 EdgeAPI 副本切换，以及同一边缘入口用动态分配的 HTTPS 端口承载两个项目、两套站点证书和多个源站。加第二台边缘后再验证断线清理和区域恢复。先保证证书、缓存、账单和授权完全隔离，再在同一台机器上比较同等功能与持久化要求下的 Pingora 和标准 OpenResty。

OpenFlare 的[公开测试](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/reference/pingora-benchmark.md)使用 923 B 本地 Pages，不经过反代缓存或上游。其两台机器开启完整 WAF 后的吞吐分别下降 61.3% 和 66.9%。这组数据提示应单独测量 WAF 和日志成本，无法预测 Edge 的吞吐或 Rust 对 OpenResty 的提升。详细负载和对照方法见 [引擎设计第 8 节](cdn.md)。
