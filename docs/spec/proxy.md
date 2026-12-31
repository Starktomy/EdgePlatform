# EdgeProxy 的调用方式、选型和容量

## 谁调用谁

运营在 EdgeConsole 选择协议、传输、客户端要求和撤销策略。EdgeAPI 读取机器上报的构建清单，选择满足条件的工作组，生成按副本签名的配置与访问授权。EdgeNode 用一条 mTLS gRPC 控制流接收期望版本，在本机通过 Unix socket 调用目标工作进程。系统服务管理器独立保活。重启 EdgeNode 时保留已运行的核心及监听。

~~~text
EdgeAPI → MachineControl.Connect / Fetch → edge-node
                                          │ UDS
                                      edge-proxy
                                 ┌────────┴────────┐
                            嵌入 sing-box       Go 正向代理
                            订阅型线路          HTTP / SOCKS5
~~~

当前单个代理分配选择订阅或正向代理一种工作模式。路由、CDN 和一个代理进程都运行时，节点常驻 edge-node、edge-router、bird、edge-cdn、edge-proxy 共五个用户态进程。客户数据直接进入业务监听。

### Go 调用契约

[Adapter 和 Select](../../apps/proxy/internal/engine/engine.go) 定义本仓库的接口和选择规则。[共享准入策略](../../contracts/policy/proxy.go) 供控制面、发布和代理验证。订阅只允许 sing-box。参考固定版本的 [Go 适配器](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/internal/kernel/singbox/singbox.go#L93-L164)，将配置解析为 Options，直接调用 box.New 和 Start，挂载流量及连接跟踪。开发版已链接 Starktomy/sing-box。发行前需要复核目标版本的许可、构建特性和真实热更新行为。

| 调用 | 输入与执行 | 失败时的行为 |
| --- | --- | --- |
| Capabilities / Select | 协议、传输、安全层、flow、UDP、计量和撤销能力与实测构建匹配 | 未通过功能矩阵的组合不发布。禁用的组合不能靠手写模板或运行时自报重新启用 |
| Prepare | 受权的只读文件句柄、基线、目标版本和内容摘要。解析配置，验证端口、证书和用户索引 | 丢弃候选，保留正在服务的实例 |
| Activate / Verify | 新监听优先预绑定。同端口不支持交接时先迁移到健康副本。启动后用允许与拒绝的合成账户分别探测并验证计量 | 单个入口失败禁止更新整体已生效版本，必要时调用 Rollback。高水位撤销信息独立持久化 |
| UpdateAccess | 应用连续授权版本，操作 ID 去重，处理增删、轮换、限速和时间窗 | 基线缺失请求快照，部分失败逐条上报。零用户拒绝所有访问 |
| Revoke | 先登记拒绝代次，再关闭匹配的存量连接并核对剩余数 | 已阻止新建和存量清零分别报状态。没有连接索引的构建不得声明强退能力 |
| Snapshot / Drain / Stop | 计量日志先持久化，停止准入，排空或强退，确认最后一批已转交后释放资源 | 关停超时记录不确定窗口，禁止直接清空待计量队列 |

## 比较结果

本机 5 轮交替顺序，以下为中位数。10,000 个配置用户只开一个 VLESS 入口。先保持 512 条已完成双向握手的连接，再增加 8 条持续下载流。负载 RSS 是采样窗口末端的读数，不能作为峰值。CPU 秒/GiB 指服务端进程消耗的 CPU 时间除以客户端收到的有效字节量。

| 指标 | sing-box | Xray |
| --- | ---: | ---: |
| 1 用户空载 RSS | 25.11 MiB | 30.15 MiB |
| 10,000 用户空载 RSS | 32.68 MiB | 41.33 MiB |
| 10,000 用户初始化时间 | 125.81 ms | 125.78 ms |
| 512 条保持连接 RSS | 42.31 MiB | 62.52 MiB |
| 512 条保持连接 Go 活跃堆 | 8.60 MiB | 21.05 MiB |
| 下载窗口结束 RSS | 51.05 MiB | 91.68 MiB |
| 8 条下载流总吞吐 | 25.653 Gbit/s | 23.056 Gbit/s |
| 5 轮吞吐范围 | 24.633–26.041 Gbit/s | 22.400–23.490 Gbit/s |
| 使用 CPU 核数 | 1.900 | 1.892 |
| 每 GiB 消耗 CPU 秒 | 0.6365 | 0.7086 |

这次保持连接时 sing-box 少约 32% RSS，吞吐高约 11%，每 GiB 少约 10% CPU 时间。两者都接近用满两核。不能据此声称 sing-box 空转节省 10% CPU。万用户的启动时间相近。产品只保留 sing-box 订阅核心和 Go 正向代理处理器。XHTTP、SplitHTTP 及仅另一核心支持的扩展从配置、模板、调度与客户端输出中排除。不接收额外的 VLESS decryption 字段。拒绝策略基于本产品的固定能力清单，未来上游版本变化也不会自动扩权。

### 测试条件和复现

基准测试使用 AMD EPYC 7643、Linux amd64、Go 1.27.4、默认构建标签。固定 Xboard-Node `0a29338e1f102a462363ce3527417029f89bab28`、cedar2025/sing-box `2e665cb7e295` 和 cedar2025/Xray-core `f47935539965`。服务端各固定在相同的 2 个 CPU 上，客户端和本地数据源使用另一组 3 个 CPU。系统其他任务仍可能调度。每次独立启动，用户列表生成完毕后测 Start，不含进程加载。空载与保持连接测量前强制 GC 和释放空闲页。预热 0.5 秒，采样 2.5 秒，读取 /proc 进程 RSS、用户态与内核态 CPU 时间。回环网络无默认出口的日志来自测试命名空间。

[原始 20 行数据](../reference/proxybench/results.csv) 与 [复现脚本](../reference/proxybench/run.sh) 一起保存。在上述固定提交的干净上游检出目录中执行脚本绝对路径。需 Linux、Go、Python、至少五个可用逻辑 CPU、taskset、iproute2 和可创建隔离网络命名空间的权限。脚本用 Go overlay 注入合成用户与本机负载，不修改上游源码。禁止去掉命名空间保护。此测试不属于默认 CI。

结果涵盖定制核心及其默认适配器统计和日志路径，存在适配器开销差异。协议为普通 VLESS/TCP。未测 TLS、REALITY、WS、QUIC、XHTTP、上传、弱网、客户端实际订阅、真实限速和跨机链路。不能据此承诺公网带宽或为生产定容。上线前按每种协议建立 1/100/1000 并发和用户变动压力组合，另测握手 P99、长稳 RSS、峰值、更新抖动、撤权漏放、计量误差和文件描述符。

### 当前开发实现

`apps/proxy/internal/singbox` 按需注册 11 个订阅协议。VLESS、VMess 和 Trojan 支持 TCP、WebSocket、gRPC、HTTP 和 HTTPUpgrade。Shadowsocks、Mieru 支持 TCP 或 UDP 入口。Hysteria、Hysteria2 和 TUIC 走 QUIC。Naive 支持 TCP 上的 HTTP/2 和 QUIC 上的 HTTP/3。AnyTLS 使用 TCP/TLS。ShadowTLS v3 与内层 Shadowsocks 共用一个 TCP 监听端口。

VLESS、Shadowsocks、AnyTLS 和 Naive 支持用户热更新。在混合节点上更新这些用户时，只要静态协议的认证集合和监听配置保持不变，实例就能保留其他用户的连接。移除用户、轮换凭据、授权到期或来源被拒时关闭受影响的连接。Naive 在认证时固定该次请求对应的主体与凭据代次，避免复用用户名时记错流量。静态协议的用户发生变化时会重建实例。AnyTLS 客户端的会话关闭存在已知竞态，真实客户端用例在常规测试中运行。

### sing-box 1.14 升级和选项

升级控制面前请备份数据库，按标准流程执行 `edge-api migrate`。迁移 030 扩展线路组合和订阅协议列表，迁移 031 标记正向代理已建立授权索引的快照。升级 EdgeNode 与 EdgeProxy 后，在节点详情确认 `singbox_v114`。新选项使用版本 2 的加密清单。节点降级后，控制面停止重发相关快照并从就绪线路中排除该节点。普通线路保留版本 1。

节点包已为 EdgeProxy 启用 `-tags=with_utls,badlinkname -ldflags=-checklinkname=0`。手工构建请使用相同参数。后两个设置是当前 sing-box 调用 Go 内部 TLS 接口的要求，升级 Go 或切换依赖版本时需重新验证。内核加速默认关闭。启用前在目标主机检查模块，并对照实际负载测量 CPU 和吞吐量。备有构建支持的节点仍可能缺少内核模块。

| 功能 | 配置与边界 |
| --- | --- |
| ECH | 在 TLS 线路设置 `ech_public_name`。外层名称和用于校验证书的内层名称均使用域名。入口为 IP 时另填 `server_name`。服务端密钥只随加密清单下发，订阅只含 ECH 公共配置。 |
| Naive | `link_transport=quic` 使用 UDP 入口。拥塞控制支持 `bbr`、`cubic`、`reno`。选择 `bbr2` 时，客户端使用 BBR2，当前服务端使用 BBR。 |
| kTLS | VLESS、VMess、Trojan、AnyTLS 的普通 TCP/TLS 可独立开启 `kernel_tx`、`kernel_rx`。请预先加载 Linux TLS 模块。与 Vision 和多路复用互斥。 |
| smux | VLESS、VMess、Trojan、Shadowsocks 和 ShadowTLS 可启用 `multiplex_enabled` 及 `multiplex_padding`。不支持 UDP 入口和 Vision。开启 `brutal_enabled` 还需节点具备 tcp-brutal，并填写客户端方向的 `brutal_up_mbps`、`brutal_down_mbps`。 |
| ShadowTLS v3 | 选择 `shadowtls`、`tcp`、`native`，填写 `shadowtls_handshake_server` 和 Shadowsocks 的 `method`。外层和内层必须认证为同一用户。订阅包含两个相互引用的出站，需一起导入。 |
| TUIC | `zero_rtt_handshake` 默认关闭。启用前确认业务能处理早期数据重放。`udp_over_stream` 仅写入客户端配置，与 `udp_relay_mode` 互斥。 |
| Reality | 支持 VLESS、Trojan 配合 TCP、gRPC 或 HTTP。可设 `reality_max_time_difference`，范围 1 秒至 5 分钟。Vision 仅限 VLESS 的 TCP 入口。Reality 和 ShadowTLS 的握手目标使用受控公网出口及域名的 443 端口。 |

### Hysteria2 的 HTTP/3 回落

省略 `masquerade_type` 和回落字段即可关闭。回落站点面向未认证访问者，内容必须可公开。配置 `obfs=salamander` 后报文需先通过相同的混淆处理，普通 HTTP/3 浏览器不能直接访问该端口。

- `string` 使用 `masquerade_content`、`masquerade_content_type` 和 `masquerade_status`。正文上限为 4096 字节。
- `file` 使用 `masquerade_directory` 指定站点名。先在每台代理的 `--state` 目录下准备 `masquerade/<站点名>/index.html`。站点名只接受 1 至 64 个英文字母、数字、下划线或连字符。仅提供普通文件，禁止隐藏路径、符号链接、硬链接和目录列表。
- `proxy` 使用 `masquerade_url` 指定公开 HTTPS 站点，可带基础路径。节点必须启用 `--public-egress`。回源限域名和 443 端口，按节点出口策略验证解析结果。仅转发 GET 和 HEAD 的路径，丢弃查询参数、原始请求头和请求体，不跟随重定向。

默认测试模式只允许启动参数 `--allow-target` 指定的本机 TCP 目标。公网模式需显式开启 `--public-egress`，支持双栈 TCP 和 UDP 转发。节点可以使用管理员登记的共享出口池。两种代理均支持来源网段、连接数、设备和速率限制，按项目在 MariaDB 预留额度，通过 EdgeNode 申请跨节点设备和连接租约。GPL 依赖和发行义务见 `apps/proxy/THIRD_PARTY_NOTICES.md`。

### 订阅线路的可见性

`min_ready` 是每个订阅服务向该权益开放所需的最少健康节点数。计算时只统计该权益获准使用、已发布、权重为正、当前版本生效且控制会话与节点证书有效的入口。按机器去重，同机多个入口或多个线路组不会增加副本数。未达到门槛时，客户的可用线路数与订阅下载都会排除整个服务，其他服务不受影响。已下载的旧配置仍受节点授权和期限约束。

### 线路授权和撤销

代理员工可以按组织、项目或权益的完整编号查询有效订阅。返回的字段限于业务编号、商品名和截止时间。线路授权按权益与线路组绑定，最多延续到当前合同截止时间。到期可重新授权，撤销使用授权本身的编号。重复提交撤销不会撤回后续新建的授权。同一入口还可能获其他线路组授权。

线路组变化递增权益版本，并在同一事务内推进所有已部署节点的期望版本。撤销后，订阅下载会重新计算可用入口。已下载的配置需要等节点收到新版本或旧快照过期才会失效。重新授权可以继续使用同一身份。节点会持久化权益版本、身份代次、凭据摘要和显式撤销记录。仍需升级 EdgeProxy 才能处理同一身份的线路变更。旧版本已经移除且未记录权益版本的身份需要轮换一次。

### 订阅和授权的合同期限

创建订阅或线路授权时，留空截止时间表示跟随合同。合同已经处于生效状态后，付费续期会把活跃身份、链接和线路授权的期限延长到新的合同截止时间，并推进已有代理配置的期望版本。对应续费订单退款后，期限恢复为退款前的时间。原购买全额退款时撤销相关权益，并让已有节点更新为拒绝访问的结果。

用户指定的截止时间保持固定，不随续费或续费退款改变。续费只调整仍未撤销且尚未过期的身份和授权，不会恢复已撤销的凭据、已轮换的链接或已经到期的独立授权。旧版本的订阅和账号默认使用固定期限，升级后新建的对象才默认跟随合同。该更新不直接连接设备，节点仍通过原来的控制流取得新配置。

### 客户访问限制

拥有账号管理权限的客户成员可以为订阅和正向代理账号分别设置来源 CIDR、并发连接数、活跃来源设备数和单连接速率。来源网段会规范化并去重，IPv4 映射到 IPv6 的地址被拒绝。零值和空列表表示不增加限制。账号权限只在原授权范围内收紧访问，不能扩大套餐、入口或目标范围。正向代理沿用组织所有者或管理员权限。订阅还允许具备写权限的项目管理员和开发者管理。

每次有效变更创建新的策略版本和 ID，并推进该账号所在代理配置的期望版本。前置版本使用带双引号的 `If-Match`，首次设置从 `"0"` 开始。幂等键重放返回已保存的同一策略。内容相同的重复提交不会产生新版本或断开连接。节点确认新快照后使用新策略接入新连接，并关闭旧策略下的存量连接。来源拒绝、连接与设备限制以及速率限制均由 EdgeProxy 执行。数据库中的 `protocols` 和 `destinations` 列为后续策略能力保留，当前不用于放宽或拒绝协议与目标。

## Public egress

The node process remains the controller for signed proxy snapshots. The
standalone `edge-proxy` worker must be started with `--public-egress` on a
host approved for outbound service. Without that flag, forward accounts can
only reach the configured loopback origin. Public mode resolves a hostname
once, rejects any answer outside the allowed global-unicast set or mixed
private/public answers, and passes only numeric addresses to the dialer. A
host-owned `proxy.json` can bind IPv4 and IPv6 source addresses for an
egress-policy ID. It supports HTTP CONNECT, SOCKS5 TCP and authenticated
SOCKS5 UDP association. UDP associations are tied to the authenticated TCP
connection and reject packets from a different source address.

## Managed shared egress

The proxy operator creates a named pool with a region label. Each machine
in that pool contributes one IPv4 source, one IPv6 source, or one of each.
Adding a member has no effect on routing. A separate assignment request
selects the immutable member ID for that machine under an `If-Match`
precondition. An empty member ID explicitly restores the host default or
legacy mapping. The active version advances only after a verified receipt.
When no proxy snapshot exists yet, the first publication uses the selection.

All accounts on the machine use the selected pair. There is no per-account
exclusive allocation in this workflow. If a family is absent the worker
rejects destinations of that family. Unapproved or unbindable pairs reject
the candidate before listener changes. The previous snapshot can continue
only until its own lease expires. A rejected revision is retried until a
valid selection is deployed. Do not retire an address on the host until the
replacement has been acknowledged.

The host must allow both sources in its private settings. Operator actions
cannot add interface addresses, open listeners or enable public forwarding.
For local integration the worker accepts loopback sources only, and public
mode refuses them. The two modes cannot be mixed in a member. Verify
the actual peer with `make proxy-egress-integration` on Linux. This creates
two private network namespaces joined by a veth pair with no default route.
