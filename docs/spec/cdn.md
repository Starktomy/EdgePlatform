# Edge CDN 引擎设计 · Rust 与 Pingora

**Go EdgeNode 已接入独立的 Rust / Pingora 工作进程。** 支持 TLS、HTTP/1.1、HTTP/2、可独立设置的访客侧 HTTP/3 和 HTTP/3 回源、按机器限额的两级缓存、大文件流式写盘、单段 Range、热点请求合并、加权多源站、结构化 WAF、定向清理、预热、用量和访问日志上报、多区域配置发布与健康地址调度。见[运行手册](../../apps/cdn/README.md)和[全流程审查](../review-2026-12-29.md)。下文也包含后续目标。

## 1. 选型依据

多租户共用 443 时，一次证书更新、一次大文件下载和一条耗时的 WAF 规则可能同时发生。把资源预算、配置生命周期和请求决策放在同一 Rust 进程，能直接控制何时共享、何时隔离。这是优先试做 Pingora 的原因。语言本身不能保证低内存或高吞吐，验证方法见第 8 节。

| 选项 | 适合的情况 | 我们需要承担的工作 |
| --- | --- | --- |
| Rust 和 Pingora，已采用 | 需要自定义请求流程、跨线程共享连接与快照、精细控制缓存和访问策略 | 增加 Rust 构建与值班能力，维护 Go 互通、原生依赖、持久存储和版本兼容 |
| Go 工作进程 | 可直接使用既有编译工具和部分旧逻辑 | 需重做租户隔离、磁盘缓存和资源预算，验证 GC 与大文件并发下的尾延迟 |
| 官方 OpenResty 加受控 Lua | 以成熟的代理缓存和标准模块为主，可作为独立性能对照 | 适配本机控制协议，协调多个 worker 的配置、证书、计量及恢复，补齐分布式清理 |
| 自行维护 OpenResty 或 NGINX 分支 | 已证明瓶颈必须改核心才能解决，且具备长期维护资源 | 跟进上游安全修复，维护 C 补丁、依赖组合、跨架构构建和升级回归 |

只开发一套生产请求路径。可替换性来自本机协议、版本化站点行为和外部验收套件。缓存文件、线程模型和连接池属于具体实现。更换引擎时排空旧进程，用原契约重新加载配置，必要时从空缓存开始。请求无需逐次咨询 EdgeNode。

### Rust 进程的内部分工

| 目标模块 | 承担的职责 | 关键约束 |
| --- | --- | --- |
| `apps/cdn/src/control` | tonic 服务与客户端、能力声明、操作日志和本机交接 | 管理请求走专用 UDS，控制与用量分别限流，无设备私钥和控制面登录 |
| `snapshot` 与 `tls` | 解析清单、授权、证书、站点索引和恢复 | 用不可变 `Arc` 快照一次切换，旧请求按引用释放。新请求同时检查最新撤权状态 |
| `http3` 与 `proxy` | HTTP/1.1、HTTP/2、HTTP/3、站点绑定、请求上下文、响应和错误分类 | 请求上下文固定站点版本，所有结束路径只记一次，包括本地拒绝、超时和客户端中断 |
| `policy` 与 `security` | 受限规则、限流、防护、正文检查 | 预编译规则。CPU 密集检测使用有界执行队列，按节点和站点限制内存及排队时间 |
| `origin` | 解析、地址校验、源站健康、连接复用与故障切换 | 后台维护健康视图。每次拨号重新校验地址，主动探测也走相同限制 |
| `cache` | 键、变体、读写、填充锁、持久失效、磁盘回收 | 用户清理生效点由本机索引和持久序号决定。磁盘阻塞操作与网络执行线程隔离 |
| `meter` 与 `telemetry` | 已交付量、用量批次、诊断信息、健康与统计 | 分配独立队列和保留空间。采样日志不进入计费流水 |

[Pingora 的 ProxyHttp](https://docs.rs/pingora-proxy/0.9.1/pingora_proxy/trait.ProxyHttp.html) 提供请求、缓存键、上游选择、响应以及日志回调。[Storage 接口](https://docs.rs/pingora-cache/0.9.1/pingora_cache/storage/trait.Storage.html) 提供查找、写入、元数据更新和清除的接入点。当前工作进程在请求和响应回调中使用自有内存与磁盘后端。三个下游协议共享缓存、限流、WAF、日志和计量。

启用 `--http3` 时，Quinn 在 HTTPS 的同地址同端口接收 UDP，按快照配置 rustls 证书。h3 的每个请求流适配为 Pingora 自定义会话。每条连接最多 64 个并发双向流。进程对这一入口限制 512 个连接和 1024 个全局并发请求流。每个流检查 SNI、最新域名归属和站点权限。发布探测验证 HTTP/2 协商和启用的 QUIC 握手，公网可达性需独立检查。

[HTTP/3 回源](../../apps/cdn/src/upstream_h3.rs)按单个源站选择 `scheme=h3`。节点只连接本机许可的固定 IP 和 UDP 端口，校验证书与 TLS 名称，协商 TLS 1.3 和 ALPN h3。关闭 0-RTT，不跟随源站的 Alt-Svc。连接池和探活绑定同一站点版本内的源站。握手失败后只能选择另一个明确配置的源站，已经发送的 POST 不重放。访客使用 HTTP/1.1 或 HTTP/2 时也能走这条回源路径。

### OpenResty 的对照价值

[开源 OpenResty](https://openresty.org/en/) 集成了增强的 NGINX 核心和 LuaJIT。[OpenResty Edge](https://doc.openresty.com/en/edge/overview/) 是商业产品，其概览包含规划中的能力。下面用公开源码分析请求处理，用具体产品文档参考操作流程。安装开源包后，仍需开发租户授权、全网发布、清理回执、WAF 策略分发和计费。

| 源码入口 | 可借鉴的机制 | 在 Edge 的落点 |
| --- | --- | --- |
| [ngx_http_lua_module.c](https://github.com/openresty/lua-nginx-module/blob/95ef1f5ebeaed5d9191efd56532b26169cdfb49f/src/ngx_http_lua_module.c#L904-L990) | 分别挂接 rewrite、access、响应过滤和日志 | 各阶段声明允许读写的字段，提前终止仍走统一响应和计量 |
| [ssl.lua](https://github.com/openresty/lua-resty-core/blob/f3fa980d5037915814e0037bfd52190f7fefa37b/lib/ngx/ssl.lua#L608-L638) | 在握手中选择证书与私钥 | 在 Rust TLS 握手回调读取已校验的本机证书，握手不访问 API |
| [balancer.lua](https://github.com/openresty/lua-resty-core/blob/f3fa980d5037915814e0037bfd52190f7fefa37b/lib/ngx/balancer.lua#L147-L174) 和 [上游选择回调](https://github.com/openresty/lua-nginx-module/blob/95ef1f5ebeaed5d9191efd56532b26169cdfb49f/src/ngx_http_lua_balancer.c#L409-L454) | 每次回源尝试可选择不同目标。[balancer 阶段](https://github.com/openresty/lua-nginx-module/blob/95ef1f5ebeaed5d9191efd56532b26169cdfb49f/README.markdown#L2796-L2810) 对异步调用有限制 | 后台解析、探测，按当前健康快照选地址，连接池单独管理 |
| NGINX [填充锁](https://github.com/nginx/nginx/blob/a6e4d98bcac55fce38eafd4d1541dd56be755a42/src/http/ngx_http_file_cache.c#L405) 和 [Vary 处理](https://github.com/nginx/nginx/blob/a6e4d98bcac55fce38eafd4d1541dd56be755a42/src/http/ngx_http_file_cache.c#L1125) | 合并冷回源，按请求头区分表示 | 限制等待者、对象变体和源站并发，填充完成后重新验键 |

标准 OpenResty 有真实优势。[NGINX 代理模块](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_lock) 已提供缓存填充锁、条件重验证和过期内容策略。但官方把 [proxy_cache_purge](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_purge) 列为商业订阅能力。[slice 模块](https://nginx.org/en/docs/http/ngx_http_slice_module.html) 需要核对构建选项，与后台缓存更新组合还有限制。即使另选清理模块，跨节点进度和离线重放仍要由平台实现。

## 2. 四个项目的源码对照

以下为固定提交的静态分析。四个项目解决的问题不同，不能用仓库数量或宣传性能给语言排名。

| 项目与版本 | 请求由谁处理 | 我们最值得采用的做法 | 需要改变的地方 |
| --- | --- | --- | --- |
| [CDNFoundry · 25a7f01](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/README.md) | 常规模式由 Go 网关分流到 OpenResty 进程组 | 本地不可变版本、清理日志、计量缺口、路由健康信号 | 复用现有 Go 控制面与设备身份，不引入 Laravel 和第二套 Agent |
| [OpenFlare · 59640c4](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/README.zh-CN.md) | Rust 与 Pingora，配套 OFC 块缓存 | 资源清单、快照恢复、近邻读取、DNS 质量调度 | 保留 gRPC。近邻通知只加速失效，客户清理仍需持久回执 |
| [OpenResty Manager · 49a638b](https://github.com/Safe3/openresty-manager/blob/49a638bf26618828eeb56346f95ab25295849030/README_CN.md) | Go 渲染配置，OpenResty 提供服务 | 简单的站点表单、证书、上游模板与配置预检 | 常规站点更新不触发整机 reload。门户不开放终端、原始配置或宿主管理 |
| [Lightpath · 5c9834c](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/README.md) | OpenResty、Lua、Redis，NGINX 负责分片缓存 | 规则分阶段、可选查询参数策略、大对象分片 | 避免在握手和访问阶段依赖外部配置服务，清理不用同步扫盘 |

### CDNFoundry 最接近我们的部署问题

**核心改动核查**　检查提交 `25a7f01` 的公开构建流程，未见它给 OpenResty 或 NGINX 核心打补丁。构建阶段下载同版本源码执行 `make modules`。最终阶段从官方镜像重新开始，复制三个动态模块，在 [nginx.conf 开头](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/nginx/openresty.conf#L1-L3)加载。另有 [ModSecurity 头文件调整](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/Dockerfile#L11-L16)和 [CRS 规则处理](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/Dockerfile#L91-L106)。这意味着升级仍需验证模块兼容性、WAF 结果和 Lua 行为。

它展示了在官方发行版上构建定制数据面的可行路径。[镜像构建](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/Dockerfile#L22-L67) 基于官方 OpenResty 镜像，另编 Brotli 和 ModSecurity 动态模块。[Go 网关](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/edge-gateway/main.go#L476-L541) 按监听地址、Host 或 SNI 转发连接。后端由 [Lua 选择证书和上游](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/nginx/edge-runtime.conf#L28-L110)，[NGINX 原生缓存](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/nginx/proxy-cache.conf) 负责填充锁、后台更新和重验证。这个网关转发连接，没有重复做两次 HTTP 缓存。只有需要多个相互隔离的进程组共享入口时，Edge 才考虑相似的前置分流。

- **更新成本**。Go Agent [发布不可变目录并保留前一份](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/edge-agent/generation.go#L232-L294)，[运行进程观察摘要变化](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/runtime.lua#L1092-L1118)。还可选用 [LMDB 按需加载](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docs/architecture/runtime-store.md)。Edge 应以小清单引用不可变站点资源，更新一张证书时不重新分发其他客户的私钥。验证发布成本时测单个变更导致的下载量、写盘量和峰值内存。
- **清理正确性**。可选的[有序清理日志](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/edge-agent/purge_log.go#L72-L149)和[缓存键失效标记](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/runtime.lua#L3099-L3145)将整站换代与单 URL 清理分开。失效状态不可读时绕过缓存。[跨语言测试向量](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/tests/fixtures/cache_key_vectors.json)尤其值得参考。Edge 应让预览、查找、预热与清理共享同一套键规范。
- **运营与故障**。[用量日志](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/edge-agent/usage_journal.go#L17-L31)将缺失区间显式上报。[可选路由健康接口](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/edge-agent/route_health.go#L31-L48)只发短期健康声明。Edge 由路由模块独立判断管理员批准的前缀，单个客户源站故障不能触发共享前缀撤回。

### OpenFlare 的发布与缓存

**为什么仍有 Go**　[最初的 Pingora 开发方案](https://github.com/Rain-kl/OpenFlare/blob/88ceaf743f363086bb09d009627e2ba6045977e5/docs/design/pingora-edge-design.md)让原 Go Agent 加 OpenResty 和新 Rust 节点接入同一个主控。[v4.0.0 变更记录](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/changelog/index.md#L382-L390)随后移除了 OpenResty 运行时。[Go Server](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/control-plane-architecture-design.md)负责业务状态、编译发布与后台任务，[Rust Edge](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/design/architecture.md#L7-L15)自行处理同步和请求。保留原有业务系统能缩小重写范围，这是从演进过程得出的判断。公开材料没有给出控制面语言对比实验。[项目性能报告](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/docs/reference/pingora-benchmark.md)测试 923 B 本地静态页面上的 WAF 开销与线程配置，无法据此判断反代缓存场景中哪种引擎更快。

[Edge 依赖清单](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/Cargo.toml#L1-L17)确认了 Rust 和 Pingora。它通过 [WebSocket 变更通知](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/control/websocket.rs#L201-L224)唤醒同步，通过[心跳中的清单](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/control/mod.rs#L689-L734)和[资源摘要](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/control/config_sync.rs#L14-L74)核对内容。[快照提交与恢复](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/config.rs#L608-L694)分别处理落盘和内存替换。我们能在现有 `Connect`、`Fetch`、`Reconcile` 上实现同样的职责分离。断线后用实际版本重新核对，单次通知丢失不能阻止收敛。

[OFC](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/shared/ofc/src/lib.rs#L23-L84)采用 64 KiB 块，支持内存和磁盘。[近邻读取](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/shared/ofc/src/peer/mod.rs#L130-L154)限制为一跳并按 RTT 筛选。[HTTP 读路径](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/cache.rs#L321-L348)可按 Range 定位块，但[写入判定](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/cache.rs#L514-L530)排除了 206 和带 Content-Range 的响应。读已有完整对象的片段与按需向源站填充分片应分别验收。[邻居失效队列](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/edge/src/proxy/cache/ofc/invalidation.rs#L1-L47)允许拥塞时丢弃，这是低延迟通知机制，不能单独作为用户清理任务的完成证据。

### 两个更小的 OpenResty 实例

**OpenResty Manager**　[修改站点](https://github.com/Safe3/openresty-manager/blob/49a638bf26618828eeb56346f95ab25295849030/pkg/web/sites.go#L81-L121)时先读取旧站点，再写模板并调用 [ReloadOpenresty](https://github.com/Safe3/openresty-manager/blob/49a638bf26618828eeb56346f95ab25295849030/pkg/ngx/ngx.go#L39-L51)。该函数检查配置测试结果，未检查实际 reload 调用的返回值。对 Edge 而言，写盘、进程加载、业务探测是三项独立证据。专门测试语法通过却未加载、证书仍为旧值和一部分进程仍在接旧配置的情形。

**Lightpath**　[NGINX 配置](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/nginx.conf#L143-L175)把 TLS、访问、响应和日志分开，并设置 1 MiB slice。[缓存键](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/lua/utils/cache.lua#L40-L83)包含查询策略和分片范围。它使用多层缓存，但常规[握手](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/lua/service/ssl.lua#L38-L63)和[访问逻辑](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/lua/service/access.lua#L44-L58)会先尝试连接 Redis，README 说明外部证书服务 Ambassador 未随仓库提供。[清理代码](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/lua/purge/content.lua)同步执行外部命令查找并删除缓存文件。Edge 将证书和规则预置本机，以失效序号使旧内容立即不可读，物理回收限速异步执行。

**复用边界**　[CDNFoundry 的 NOTICE](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/NOTICE)标明 Apache-2.0 并列出独立的第三方组件。[OpenFlare 的 NOTICE](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/NOTICE)标明 AGPL-3.0-only，底层 [Pingora](https://github.com/cloudflare/pingora) 单独采用 Apache-2.0。OpenResty Manager 中文说明写 GPL，仓库 [LICENSE](https://github.com/Safe3/openresty-manager/blob/49a638bf26618828eeb56346f95ab25295849030/LICENSE) 为 AGPLv3。[Lightpath 此版本](https://github.com/taythebot/lightpath/tree/5c9834cea0e96ea1bbc158189584cb54e3ff3a16)未见仓库级许可证，参见 [GitHub 许可说明](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)。当前应用依赖 Pingora，独立实现业务逻辑，未复制上述四个项目的源代码。今后若直接复用，先逐个核对文件来源、依赖和发行方式。

## 3. 站点、分区与进程

<div class="diagram">
<div><b class="control">访客 · HTTP 或 HTTPS</b></div>
<small>↓ 直接连接业务监听端口</small>
<div><b class="agent">Rust edge-cdn · TLS、站点、防护、缓存</b></div>
<small>↓ 本机缓存未命中，按站点选择一种回源路径</small>
<div class="twocol"><b>直连源站</b><b>区域上级缓存 → 源站</b></div>
</div>

默认纯 CDN 节点常驻两个进程。在 `apps/cdn` 独立构建，由 systemd 或 Alpine OpenRC 独立保活，单独限制 CPU、内存、文件描述符和磁盘。EdgeNode 重启不连带重启 CDN。只启用 CDN 时不要求 BIRD 或 WireGuard。可选的[网关接入和区域 Anycast 方案](fabric.md)由运营网络单独授权。运营侧预先发布入口地址，站点变更没有路由写权限。CDN 和代理同时需要 TCP 443 时优先分配独立 IP。

| OpenResty Edge 的公开做法 | EdgePlatform 设计 |
| --- | --- |
| [应用与网关分区](https://doc.openresty.com/en/edge/edge-admin/gateway-cluster/gateway-partitions/) | 一个站点归属一个项目和一条权益，可绑定多个已验证域名。客户选套餐允许的区域，运营把区域映射到机器池与故障域。分区是发布范围，项目是权限边界 |
| [预发布节点](https://doc.openresty.com/en/edge/edge-admin/gateway-cluster/staging-gateway-node/) 和 [进程更新范围](https://doc.openresty.com/en/edge/edge-ops/configuration-process-upgrade/) | 区分站点变更与节点变更。证书、规则、源站按站点热更新。新增监听、协议或升级程序先预留资源，按故障域排空 |
| [规则顺序](https://doc.openresty.com/en/edge/edge-admin/page-rule/execution-order/) 和 [WAF 动作](https://doc.openresty.com/en/edge/edge-admin/waf/app-waf-rule/) | 客户使用表单和受限条件，预览命中规则、最终回源、缓存与防护结果。可选策略先记录，平台强制基线持续执行 |
| [上游与健康检查](https://doc.openresty.com/en/edge/edge-admin/applications/http/proxy-rule/) | 加权源站组、主备、主动探测、被动失败摘除、慢启动恢复。明确区分源站健康与边缘入口健康 |
| [缓存共享](https://doc.openresty.com/en/edge/edge-introduction/) 和 [清理预热](https://doc.openresty.com/en/edge/edge-admin/applications/http/cache-tasks/) | 默认本机缓存。高回源成本的站点可选区域上级。清理、预热按任务显示范围、已完成数、失败原因和重试结果 |

客户从验证域名、填写源站、签发证书到试发布走一条流程。托管 DNS 只改已授权记录，按原值比较并保存变更前后的值。外部 DNS 给出记录和自动复查结果。域名认领同时检查精确名与通配覆盖，同名唯一键不足以处理通配冲突。解绑前先摘流，再排空、撤销授权和清理数据，残留 CNAME 不能被其他项目直接接管。

### DNS 与 BGP 的边界

沿用客户 CNAME 接入或受限 DNS 授权。若平台提供智能调度，先过滤未授权、证书未就绪、健康过期或容量不足的入口，再按地区、运营商、IPv4 / IPv6 的实测质量排序。参考 OpenFlare 的[质量数据回退](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/dns/src/quality.rs#L128-L191)和[选点计算](https://github.com/Rain-kl/OpenFlare/blob/59640c4e25f45913d591938bdd1d9f37328ca916/components/dns/src/engine.rs#L1154-L1235)，样本不足时降低权重并回退到区域策略。提供模拟解析，解释为什么选中或排除某一区域。

按站点摘流只更新相应的应用入口或 DNS 记录。Anycast 共享地址须确保所有仍在宣告的入口都能服务目标域名或安全转发，单靠 DNS 不能指定共享地址背后的某台机器。只有整个入口故障且满足运营侧策略时，路由模块才可经 BIRD 调整已授权宣告。控制 API 失联本身不能证明转发失效。

## 4. 一个请求如何执行

EdgeAPI 把表单编译为有版本的条件和动作。精确匹配用索引，路径前缀用前缀树，正则和正文检查设上限。站点只能引用自己有权使用的源站组和模板，不能提交任意代码、NGINX 配置或本机路径。预览与节点共用规则语义和测试样例，预览不向源站发送请求。

| 顺序 | 决策 | 必须满足的条件 |
| --- | --- | --- |
| 1. 识别站点 | 监听、SNI、Host 或 HTTP/2、HTTP/3 的 `:authority` 绑定域名 | 未知域名拒绝。复用连接上的每个新请求重新确认域名归属，跨站错配返回 [421](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.20) |
| 2. 入口保护 | 校验请求格式、来源、大小、并发和平台访问边界 | 只接受受信代理的转发信息，保存原始请求目标和规范化结果，歧义请求拒绝 |
| 3. 匹配与改写 | 得出路径、上游、缓存和响应动作，保留匹配轨迹 | 同阶段按优先级升序。互斥动作取首个匹配，叠加动作按序应用。同优先级写同一字段且结果冲突时拒绝发布 |
| 4. 访问与 WAF | 校验原始和改写后目标，执行签名、鉴权、限流及防护 | 命中缓存也要通过检查。任何客户动作不能取消平台拒绝。阻断或本地响应跳到第 6 步 |
| 5. 缓存与回源 | 先判断能否共享，再读缓存、合并填充、选上级或回源 | 只缓存允许共享的表示。WebSocket 升级和流式 API 单独处理，默认绕过缓存 |
| 6. 响应与记录 | 应用允许的响应头、压缩、流式输出、记录实际交付量 | 命中、回源、拒绝和客户端中断都要记录结果。按请求生成的头和错误反馈不污染共享对象 |

**示例**　客户希望 `/assets/` 缓存一小时，`/account/` 永不缓存。若一条规则把 `/assets/me` 改写成 `/account/me`，预览应列出改写规则、敏感路径保护及最终的 `BYPASS`。旧的静态缓存即便存在也不能命中。排障页按请求 ID 展示同一条决策链，隐藏 Cookie、凭据和查询参数的敏感值。

回源连接池按租户隔离范围、目标、协议、Host、TLS 名称和信任配置复用，限制活动连接和空闲数量。新连接与故障切换只拨已校验的地址，保留正确的 Host、SNI 和证书校验。默认禁止私网、管理地址、元数据地址以及回到平台自身的循环。探测和重定向执行相同限制，参见 [OWASP 回源地址防护建议](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)。仅对可安全重放的无正文读请求做有界重试，并核对 [Pingora 的重试回调](https://docs.rs/pingora-proxy/0.9.1/pingora_proxy/trait.ProxyHttp.html#method.fail_to_connect) 与业务预算共用一次计数。

当前使用[内置 v1 特征与结构化规则](../../apps/cdn/README.md#waf-规则与生效顺序)，正文检查上限 64 KiB。[统一安全中心设计](security.md)在 Rust/Pingora 进程内提供可选 OWASP CRS 4.25.3，覆盖请求、缓存命中和回源响应。按固定版本验证官方回归、实际阻断、误报与资源成本。规则包按版本签发，站点例外限定规则、路径、参数、原因和期限。限制解压前后字节、处理时间及节点并发。节点本地限流与全局套餐配额分别执行。

## 5. 缓存与清理

### 当前实现

`CDNPlan.cache_limits` 绑定一份完整机器快照。控制面在重新生成站点和区域副本清单、续期时沿用机器额度。工作进程按本机硬上限校验，调整两个 LRU，超额即淘汰。检查点恢复时重载额度，发布探测失败恢复旧额度。磁盘使用专用私有目录和写锁，临时文件也占用额度。

站点需设置正的公共缓存 TTL。仅缓存明确允许共享、提供有效 Date 和唯一 Content-Length 的公开 GET 响应。带认证、Cookie、条件请求头和响应带 Vary 等场景绕过共享缓存。键包含站点的随机分区、域名、原始路径与查询串和允许的请求头。常见浏览器提示、Fetch Metadata 和符合限制的同源 Referer 按原值区分变体，HTTP 版本不参与分区。

- **存储**　正文不超过 64 KiB 的完整 200 可进两层，磁盘命中时可回填内存。较大的完整对象与合格的 206 仅进磁盘，预留完整文件后以 64 KiB 为单位校验并流式写入，成功后原子发布。工作进程会检查实际挂载卷的空间与 inode，写入队列拥堵时可放弃本次填充。并发写入同一键要校验版本，避免旧填充覆盖新结果。
- **区间请求**　支持单个闭区间、开放结尾和后缀。保存 206 需要严格匹配的 Content-Range 和强 ETag。拼接要求校验器、总长度和表示信息一致，参见 [RFC 9111 第 3.4 节](https://www.rfc-editor.org/rfc/rfc9111.html#section-3.4)。覆盖不足时向源站转发原区间。多段 Range、If-Range 由源站处理。流式缓存要求无内容编码。启用 CRS 的站点跳过流式与分片缓存，严格响应检查上限仍为 512 KiB。
- **回源合并**　单个进程内的同变体同区间请求可等待同一次填充，最多 1024 个键，每键 128 个等待者，最长 5 秒。等待者重新查缓存，不能直接获得首个请求的源站响应。未命中或超时仍受回源并发限制。
- **可观测性**　EdgeNode 每 5 秒检查变化的 CDN 数据，30 秒完整采样。员工在「边缘节点 → 系统与资源 → CDN」查看占用、额度、命中率、淘汰、预留、合并和写入状态。命中率排除旁路与预热。进程重启会重置累计值，磁盘文件按配置恢复。详见[缓存配置及运行限制](../../apps/cdn/README.md#按机器配置两级缓存)。

### 后续扩展

**把配置版本和内容失效分开。** 续签证书、调低并发或修改日志采样不会导致整站冷缓存。改变源站内容身份、重写映射、访问边界或缓存键时切换受影响范围的缓存命名空间。回滚配置也不能复活已经清理的内容。

1. **读取**。基础键用无歧义编码组合项目、站点、命名空间、协议、规范化域名和端口、原始路径、查询及选定内容来源。默认保留查询顺序和重复参数。按 [RFC 9111 的 Vary 规则](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.1) 查多份表示，限制单键变体数量。默认对授权头、Cookie 绕过共享读写，对 `private`、`no-store`、`Set-Cookie` 和 `Vary: *` 禁止共享存储。`no-cache` 需先重验证，无法验证则绕过。
2. **再验证与过期**　为允许复用的对象增加有界的条件再验证，明确 304 返回后的元数据更新和变体处理。按站点授权控制过期复用，清理和撤权优先。验证大文件传输超过合并时限后的额外回源成本。
3. **大对象**　对连续播放和随机拖动分别比较原区间回源、只取缺口和按固定窗口拉取。只有源站强校验器一致且确认范围正确时才能继续组合。记录每交付 GiB 的源站字节数、请求数、写入量与首字节尾延迟。
4. **上级缓存**。边缘未命中时可按键一致性哈希选择一台区域上级，最多增加一跳。上级验证节点身份、站点权限和失效序号。上级落后时跳过该层，按预算直连源站或返回受控错误。回源费用和时延实测足以覆盖成本后再启用。纯 CDN 节点间使用独立授权的 mTLS 连接。

**两台机器怎么放**　若两个机房各只有一台 CDN 节点，默认各自缓存、各自回源。避免每次本地未命中都多等一次跨机房往返。同一机房增加节点后，可参考 CDNFoundry 的[按键选择健康节点](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/peer_ring.lua#L8-L27)及[本地保留热点副本](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/peer_cache.lua#L204-L236)。按站点选择同机房共享或区域上级，避免递归转发。观测本机命中、同机房命中、上级命中和实际回源四种结果。

**缓存键验收**　对同一租户、同一站点，`/d/a%2Fb` 与 `/d/a/b` 保持区分，`?id=3&id=5` 与反序参数默认保持区分。签名下载先验证权限，再按明确策略决定能否剥离签名字段。只有源站确认参数顺序无关时，才按规则开放排序。Go 预览和清理目标、Rust 查找和预热必须通过同一组样例。OpenResty 对照组只测语义一致的场景。

### 清理中的旧请求

以清理 `/img/` 为例。每个站点单调分配清理序号，精确 URL、路径前缀和整站都用客户端看到的地址匹配，覆盖所有变体和分片。节点按连续序号保存进度，不能用收到的最大值掩盖缺口。

| 时间 | 发生的事情 | 应有结果 |
| --- | --- | --- |
| T0 | 节点 A 开始回源 `/img/a.png`，当前序号 41 | 填充工作记住 41 |
| T1 | 平台下发第 42 次清理，节点 B 断线 | A 先持久化清理规则，再使旧对象不可读并回执。B 显示待确认 |
| T2 | T0 的回源返回 | 提交对象和发布失效规则按同一顺序串行化。旧填充命中 42 的范围，不能写回，也不能供新请求复用 |
| T3 | B 恢复 | 补齐失效记录，历史不足则丢弃旧命名空间并安装最新基线。追平后才恢复就绪 |

清理承诺针对确认生效后开始的新请求。已经发出的字节无法收回。物理文件异步回收。删除历史清理规则前，必须证明旧对象与在途写入都不能重新进入索引，或先整体换代。断网继续服务与立即全网失效存在冲突。普通任务展示未确认节点，严格失效的站点需使用短期可续的缓存读取授权，过期自动绕过缓存。失联且无法证明已停用的节点不能计作清理成功。

预热走独立任务，只允许已验证站点下的路径，复用实际缓存键和源站限制。按站点及源站限并发和带宽，记录命中、写入、绕过和失败。预热收到 200 不能直接判为缓存成功。

## 6. 发布和恢复

**以站点为客户变更单位，以同一机器上共享监听的 CDN 实例为设备发布单位。** 多个项目共享 TCP 443 时，监听由平台的 CDN 实例独占申请一次。站点分别绑定已验证域名和权益。服务端检查每个站点到实例的授权，不能从平台机器归属推导客户项目权限。

1. 客户提交预期版本。编译器锁定源站、规则、WAF 模板、证书、套餐和基线的具体版本。预览输出差异、影响范围、冲突及摘要。发布复核授权和摘要，依赖已改变则要求重新预览。
2. 平台生成不可变 `SiteVersion` 和按机器封装的 `CDNPlan`。同一实例的变更按 `assignment_id` 串行合并。站点 A、B 同时修改时，后提交的一方在最新实例版本上合并自己的差异，不能用旧全量覆盖另一站点。缺增量基线时重新获取完整计划。
3. EdgeNode 校验会话、操作、版本和制品，经本机 `Workload` 交付。工作进程先准备证书、规则、源站池和监听。无变化的站点共享只读资源。一次原子替换整个站点索引，每个请求持有自己的快照。旧连接排空后释放相关资源，紧急撤权按站点终止访问。
4. 先在预发布节点验证目标 Host、SNI、证书、预期状态与内容、缓存及防护。按故障域扩展，分别记录 `PREPARED → APPLIED → VERIFIED → COMMITTED`。满足目标区域就绪条件后才切入该区域的流量。未通过的节点单独显示。DNS 结果与配置结果分别记录。
5. 未提交的失败候选只恢复对应操作的基线。已提交后的业务回滚生成更高版本，只恢复目标站点的内容，重新校验当前授权、证书与防护下限。节点或 API 重启后根据持久化决定、实际运行摘要和原回执恢复进度，不能根据超时猜测成功。

**可观测与计费**　门户按站点展示请求命中率、字节命中率、源站流量、延迟分位数、错误和 WAF 事件。运营另看每台机器的部署版本、证书期限、磁盘压力、清理进度和未确认用量。日志可采样，计费独立持久化。只按合同选定的客户端交付维度计费，排除上级缓存、重试、探测和预热。按历史站点绑定核对 `assignment_id`、站点、权益和账期，原批次重传去重，采样缺口单独标记。

## 7. 代码复用与缺口

当前仓库已有 [18 个 CDN 模型](../models/cdn.md)，`cdn_releases` 持久化实例版本、续期策略与回执。客户 16 个、员工 14 个 CDN HTTP 操作已在本地接入。员工可显式放置并发布完整快照。以下是对旧 EdgeNode 社区版 `006add4` 的复用建议。

| 旧仓库位置 | 复用结论 |
| --- | --- |
| [internal/httpcache](https://github.com/Starktomy/EdgeNode/tree/006add407774ff9b33d13dcc318d35d64250fcbd/internal/httpcache) | 把缓存控制解析、Vary、条件请求与有限等待转为独立测试向量。收紧显式 public 与敏感凭据并存时的策略，补充多变体和失效并发测试 |
| [http_client_pool.go](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/nodes/http_client_pool.go) 和 [磁盘缓存](https://github.com/Starktomy/EdgeNode/tree/006add407774ff9b33d13dcc318d35d64250fcbd/internal/caches) | 借鉴连接淘汰、原子写入和分片读写。按新租户边界重做键和预算，保留回归样例 |
| [http_request.go](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/nodes/http_request.go) 和 `http_writer.go` | 旧请求对象负责配置继承、响应和统计等多项工作。按第 4 节拆分职责，移除与旧控制面、全局状态的耦合 |
| [上级选择](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/nodes/http_request_ln.go)、[HTTP/3 响应头](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/nodes/http_request_http3.go)、[独立 CC 检查](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/nodes/http_request_cc.go) | 这些 `!plus` 路径是占位实现。需要逐项补做和验收，不能根据文件名宣称支持。旧 WAF 还依赖原生库，直接复制会带入 CGO |

### 最小引擎验证与代码位置

**可重复验收**　运行 `make cdn-smoke`。同一台机器上的两个测试项目共用一个 HTTPS 端口，分别绑定域名、证书和源站。将 A 的源站从 HTTP 切换到 HTTPS，B 继续命中已有缓存。错误证书或越权源站导致整份候选被拒绝。重启时跳过私钥权限错误的站点，修复后重新发布。切换控制副本后继续验证缓存换代、配置回滚和空清单下线。

| 位置 | 当前实现 |
| --- | --- |
| `contracts/proto` | 使用 `CDNPlan` 与 `Workload`，协议定义源站、项目和权益、证书指纹、路径限制及缓存参数 |
| `apps/api/internal/machinestream` | 检查实例基线、记录版本、绑定设备会话、分发制品、持久化验证结果 |
| `apps/node/internal/agent` | 复用机器会话、制品交付和回执恢复，分别校验 CDN 和代理指令 |
| `apps/cdn` | 由独立进程持有 HTTPS 监听。使用本机 UDS，校验并恢复快照，通过 Pingora 请求与响应回调访问两级缓存 |

### Pingora 接入时先验证的行为

下表对应 [ProxyHttp 的回调](https://docs.rs/pingora-proxy/0.9.1/pingora_proxy/trait.ProxyHttp.html)。这些测试需要用真实请求穿过代理。平台开发顺序和跨服务验收见 [全链路设计](cdn-openflare.md)。

| 接入点 | 需要验证的行为 |
| --- | --- |
| `request_filter` 与正文检查 | 必须完整检测的正文在批准前没有任何字节传到源站。仅挂流式 `request_body_filter` 不足以证明此条件，必要时在请求转发前显式有界缓冲 |
| `request_cache_filter` 与 `cache_key_callback` | 鉴权和改写完成后才选择命名空间。未获授权的请求不能通过缓存命中绕过策略 |
| `upstream_peer`、`fail_to_connect` 与 `error_while_proxy` | 切换源站时仍固定同一站点版本和请求预算。区分连接前失败、正文已传输和下游已收到响应三种情况 |
| `response_cache_filter` 与 `response_filter` | 存储允许复用的表示，逐请求生成的头只写入本次响应。验证命中和未命中时的压缩、Vary、Range 与有条件请求 |
| `logging` 和下游实际写入计数 | 异常结束、取消、缓存命中、本地拒绝都只汇总一次。计量点核对部分写入、长流与协议升级后的数据，禁止直接用 Content-Length 或响应过滤前长度计费 |

## 8. 什么证据会改变选型

对照组使用官方 OpenResty、固定 Lua 模块与原生代理缓存。动态证书和选源走本机数据。与 Rust 工作进程比较时，需把 master、所有 worker、缓存管理进程及控制适配器一起计算成本。[Lua 模块状态按 worker 隔离](https://github.com/openresty/lua-nginx-module/blob/95ef1f5ebeaed5d9191efd56532b26169cdfb49f/README.markdown#L684)，[共享字典](https://github.com/openresty/lua-nginx-module/blob/95ef1f5ebeaed5d9191efd56532b26169cdfb49f/README.markdown#L3444) 可以协调版本，仍需验证所有接流 worker 已采用同一版本。

| 同一机器、同一流量回放 | 重点指标 |
| --- | --- |
| 4 KiB 热对象、1 MiB 磁盘对象、1 GiB Range 下载 | 满足相同 P99 和错误率时的吞吐、CPU 秒每 GiB、实际磁盘读写、内存峰值 |
| 低命中动态 API、TLS 新连接与 HTTP/2 复用、带正文 WAF | 首字节 P99、每核请求数、延迟抖动、误报和回源连接复用 |
| 单个冷热点并发、清理时旧请求返回、源站慢响应 | 实际回源次数、回源字节、等待超时、错误内容和失效延迟 |
| 大量站点持续换证、发布、回滚，混合 WebSocket 和下载 | 发布到探测成功的时间、长连接中断、旧配置残留、峰值内存和计费差异 |

分离压测机和源站，固定 CPU、内存、磁盘、TLS、压缩、规则、命中率和日志持久化策略。分别测冷、热缓存，轮换测试顺序，重复多轮，记录各进程和整个 cgroup 的用量。局部微基准只定位瓶颈。先满足隔离、清理、证书和计费正确性，再按真实流量占比估算机器与维护成本。若标准 OpenResty 通过等价验收且持续降低总成本，再评估替换独立工作进程。只有扩展无法解决、且剖析定位到核心代码时才评估补丁。
