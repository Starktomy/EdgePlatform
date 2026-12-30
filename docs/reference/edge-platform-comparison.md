# EdgePlatform 与参考项目对照

**评审基线为 2026-12-30 的 [54fc7f7](https://github.com/Starktomy/EdgePlatform/commit/54fc7f7805ce5dc0bea72c49174ccc1184e741b9)。** 本文把已交付功能、隔离试验和建议分开。外部仓库链接固定在本次阅读的提交，商业产品仅引用公开手册。没有在同一硬件上对各项目跑横向基准，无法据此排名吞吐、内存或成本。

## 一页决策

| 业务问题 | 当前可用 | 主要限制 | 优先投入 |
| --- | --- | --- | --- |
| 同一台机器承载多业务 | 一个设备身份，多份模块任务。控制、代理、CDN、路由、BIRD 和可选主机防护独立管理 | 机器在线、模块就绪、站点对外可用属于不同状态 | 把配置版本、模块状态、业务探测和历史趋势放在同一机器详情 |
| 多节点代理 | 订阅和账号密码两条入口，统一权益、额度与跨机租约 | 连接准入依赖控制面和写库。IP 只能近似表示设备 | 验证多区域准入延迟、断线回收、实际双栈出口与独立客户端 |
| CDN 下载 | HTTP/3 双向可独立开启。大文件流式写盘、单段 Range、强校验器分片拼接、本机回源合并 | 仅显式可共享的响应。长下载可能超过合并等待时间，跨机无合并 | 实测磁盘尾延迟、视频拖动回源放大、预热和回源成本 |
| Alpine | 原生 musl 包、OpenRC、独立防护服务、缓存挂载检查 | 磁盘可能由内存承载，系统日志链存在丢弃窗口 | 按小内存节点设置额度，监测日志丢弃，保留 SSH 救援 |
| 区域入口 | BIRD 和内核 WG 执行已审批的网络计划。站点可按部署状态调度 DNS | 部分互联与 RR 是规划和隔离验证。区域 Anycast 联动仍是预览 | 先建立真实宣告证据、站点可达性与撤路排空流程 |
| 客户隧道和 IPv6 Transit | 仅在本文记录约束 | 未提供产品、API、自动开通或路由权限 | 留待地址授权、反滥用和结算策略确定后另立项目 |

## Machine 和代理

### 从 Xboard 借鉴什么

| 环节 | 参考项目的可核对做法 | EdgePlatform 的取舍 |
| --- | --- | --- |
| 机器和服务实例 | Xboard [ServerMachine](https://github.com/cedar2025/Xboard/blob/d826a3b32f73bde24acce2a3ab033c6538ce121d/app/Models/ServerMachine.php) 将机器与多个逻辑节点、负载历史关联。[机器管理](https://github.com/cedar2025/Xboard/blob/d826a3b32f73bde24acce2a3ab033c6538ce121d/app/Http/Controllers/V2/Admin/Server/MachineController.php) 提供安装、重置、绑定清单和历史查询 | [机器登记](../../apps/api/internal/fleet/service.go)与[设备证书](../../apps/api/internal/machineauth/certificate.go)属于统一身份。已补齐 `capacity_samples` 历史曲线、`drain`/`undrain` 排空生命周期、零 Python `install-node.sh` 与受限 Discovery Token |
| 配置同步 | Xboard-Node [HTTP 客户端](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/internal/panel/client.go) 用 ETag 拉取配置和用户，[WebSocket 客户端](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/internal/panel/ws.go) 接收更新与设备状态。[部署模式](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/README.md)包括单机多实例 | [Connect](../../apps/api/internal/machinestream/connect.go) 采用设备主动连接、mTLS、双向 gRPC 和会话代次。[待下发记录](../../apps/api/internal/machinestream/pending.go)与本机状态支持重连核对。一个控制协议减少了两套同步状态，代价是设备入口必须可靠承载 HTTP/2，跨地区需测网络抖动、证书轮换和故障接管 |
| 设备数 | [Xboard 设备状态](https://github.com/cedar2025/Xboard/blob/d826a3b32f73bde24acce2a3ab033c6538ce121d/app/Services/DeviceStateService.php) 归一化 IP、按节点写入 Redis 并通知更新。[事件处理](https://github.com/cedar2025/Xboard/blob/d826a3b32f73bde24acce2a3ab033c6538ce121d/app/WebSocket/NodeEventHandlers.php) 同步状态，[节点限额](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/internal/limiter/limiter.go)维护用户和 UUID 索引 | [连接租约](../../apps/api/internal/machinestream/proxy_leases.go)按主体串行准入（已移除 `machines` 与 15 表 `FOR UPDATE` 行锁，改为非阻塞会话校验），[节点租约客户端](../../apps/proxy/internal/worker/lease.go)使用单后台定时器管理续租，并在仅限制设备数时按账号、来源 IP 与绑定共享单一租约 |
| 流量和出口 | 参考 [Report 与 PushTraffic](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/internal/panel/client.go) 将在线信息、流量和系统状态分开处理 | [额度周期](../../apps/api/internal/metering/quota.go)、[授权](../../apps/api/internal/metering/grant.go)与[节点扣减](../../apps/proxy/internal/limits/quota.go)分离，避免让多机各花一份总额度。[出口池](../../apps/api/internal/proxycontrol/egress.go)受机器地址和本地限制约束，管理台已支持拆分展示周期总额、节点已预留未回收、已实耗与当前可用额度 |
| 代理实现 | [Xboard-Node](https://github.com/cedar2025/Xboard-Node/blob/0a29338e1f102a462363ce3527417029f89bab28/README.md)允许 sing-box 和 Xray 双内核 | [订阅渲染](../../apps/api/internal/subscription/render.go)和[协议适配](../../apps/proxy/internal/singbox/protocols.go)围绕 sing-box。[HTTP 与 SOCKS5](../../apps/proxy/internal/worker/forward.go)支持账号密码，[UDP](../../apps/proxy/internal/worker/udp.go)独立验证关联。内核升级矩阵较小，但仅 Xray 的传输不在支持范围 |

**当前建议**保留一套 Go 控制面和 MariaDB。设备租约的主要成本来自跨区往返、数据库事务和热点账号争用。先按账号采集准入 P95/P99、排队时长、续租失败、过期归还与撤销传播时间。将分布式缓存用于可重建的统计视图之前，先用指标证明它能降低瓶颈。额度和账务保留可追溯的持久化记录。

**代理验收**按 VLESS、VMess、Trojan、Shadowsocks、Hysteria、Hysteria2、TUIC、Naive、AnyTLS 和 Mieru 逐项记录可用客户端版本、系统、TCP/UDP、IPv4/IPv6、切换出口、撤权和重连。账号密码入口另验 HTTP CONNECT、SOCKS5 UDP 和源地址选择。仓库的[协议风险评审](protocol-security-review.md)和[全流程记录](../review-2026-12-29.md)可作为用例起点。通过本机协议测试无法证明第三方客户端全部兼容。

## CDN 项目逐项对照

| 参照 | 读到的实现 | 可借鉴的部分与代价 |
| --- | --- | --- |
| GoEdge 的 EdgeAPI、EdgeAdmin、EdgeNode | [API 指标任务](https://github.com/Starktomy/EdgeAPI/blob/3e50db7417f527bb1ce104f5f539ff320d379a7b/internal/rpc/tasks/cache_task_manager.go)按集群、节点和站点查询，[管理端](https://github.com/Starktomy/EdgeAdmin/blob/719231de722bda100994e5b4f008a5110d7bd1ad/web/views/@default/servers/components/cache/stat.js)可按集群查缓存，[节点](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/caches/writer_partial_file.go)按区间写入并调整扩展步长 | 已补齐站点 24 小时请求/字节命中率汇总与全网 CDN 节点缓存汇总，保留单机私有目录和被动磁盘检查；跨节点同区共享与历史图表仍可按规模演进 |
| OpenFlare 的 Rust / Pingora | [入站 QUIC 会话](https://github.com/Rain-kl/OpenFlare/blob/33aa929335f2ae2d563e147d5bafe53b8f5816df/components/edge/src/proxy/http3/session.rs)、[OFC 64 KiB 块和填充](https://github.com/Rain-kl/OpenFlare/blob/33aa929335f2ae2d563e147d5bafe53b8f5816df/components/shared/ofc/src/lib.rs)、[同卷预留](https://github.com/Rain-kl/OpenFlare/blob/33aa929335f2ae2d563e147d5bafe53b8f5816df/components/shared/ofc/src/volume.rs)、[近邻选择](https://github.com/Rain-kl/OpenFlare/blob/33aa929335f2ae2d563e147d5bafe53b8f5816df/components/shared/ofc/src/peer/fill.rs)分别处理协议与存储 | 我们复用 Pingora 策略和 Rust 工作进程，额外支持独立选择 h3 源站，并已按 `st_dev` 引入 [VolumeLedger](../../apps/cdn/src/disk/volume.rs) 同卷在途空间预留。增量清单同步（突破 4 MiB 整机上限）、独立 `edge-cdn` UID 与跨节点近邻读取留待后续规模化阶段 |
| OpenFlare 的 HTTP 缓存 | [此版缓存写入判定](https://github.com/Rain-kl/OpenFlare/blob/33aa929335f2ae2d563e147d5bafe53b8f5816df/components/edge/src/proxy/cache.rs#L688-L721)拒绝 206 和 Content-Range，同时实现 304 校验处理，读取可定位 Range 首块 | 我们在严格约束下直接保存 206，且已按 RFC 9111 放行 `Vary: Accept-Encoding`、`s-maxage`/无字面 `public` 的 `max-age`、`Age` 扣除、有界 chunked 响应及 `304 Not Modified` 条件再验证 |
| CDNFoundry | [缓存键](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/cache_key.lua)强调清理和读取的一致性。[同 PoP 缓存](https://github.com/CDNFoundry/CDNFoundry/blob/25a7f01864dd6cb1ab0268efe3ad5bb82c5c2bd4/docker/openresty/peer_cache.lua)按键找归属节点，用双向 TLS 探活、限制转发跳数并在本机保留热点副本 | 已吸收路径规范化缓存键（保持 `%2F` 与 `/` 区分、拒绝 `.`/`..`/`//`）及规范化 `Accept-Encoding`，不再把浏览器头哈希进缓存键。现阶段各机房各自填充，避免小集群引入额外跨机跳数与计费复杂度 |
| Safe3/openresty-manager | [站点保存与重载](https://github.com/Safe3/openresty-manager/blob/49a638bf26618828eeb56346f95ab25295849030/pkg/web/sites.go)和[证书申请](https://github.com/Safe3/openresty-manager/blob/49a638bf26618828eeb56346f95ab25295849030/pkg/web/certs.go)把配置、挑战和失败处理串到管理操作中 | 客户站已补充 4 步建站进度指引，多节点下继续保持不可变版本和独立回执，局部失败可定向定位 |
| lightpath | [Nginx 配置](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/nginx.conf#L152-L164)使用 1 MiB slice，[缓存键](https://github.com/taythebot/lightpath/blob/5c9834cea0e96ea1bbc158189584cb54e3ff3a16/src/lua/utils/cache.lua)包含范围 | 固定分片让相邻请求复用更容易估算，也可能放大短区间回源。我们按源站实际响应区间存储，避免强制扩大首请求。大量错位的小区间可能产生重复文件 |
| OpenResty Edge | 官方手册公开[规则执行顺序](https://doc.openresty.com/en/edge/edge-admin/page-rule/execution-order/)和[缓存任务](https://doc.openresty.com/en/edge/edge-admin/applications/http/cache-tasks/) | 边缘响应已支持输出 `X-Edge-Cache-Reason` 旁路原因，管理台已补充交互式请求规则与缓存决策预览 |

### 当前缓存能解决哪些请求

1. 站点授权和 WAF 先执行。[缓存键](../../apps/cdn/src/cache.rs)保留站点分区、域名、原始路径和查询顺序，并按允许的请求头区分变体。HTTP 版本可共享同一表示。小对象进入内存和磁盘，大文件只走磁盘，每次按 64 KiB 校验块读写。机器额度包括磁盘文件头和摘要。
2. [Range 解析](../../apps/cdn/src/cache/range.rs)支持单个闭区间、开放结尾和后缀。[媒体文件](../../apps/cdn/src/disk/media.rs)只有完整提交后才可读。跨请求拼接要求相同强 ETag、总长度和表示元数据，遵循 [RFC 9111 第 3.4 节](https://www.rfc-editor.org/rfc/rfc9111.html#section-3.4)。例如已缓存 0–119999 和 120000–250000 字节，读取 110000–160123 可以直接拼接。版本变化时淘汰不兼容分片。覆盖不足会透传原请求，后续可试验只取缺口。
3. [冷请求合并](../../apps/cdn/src/cache/flight.rs)只在本机同变体、同区间生效。首个请求填充，跟随者等待最多 5 秒再读缓存。不能从源站共享的响应不会分发给等待者。长下载、未命中不同区间以及多节点同一时刻过期仍可能造成集中回源。
4. [HTTP/3 回源](../../apps/cdn/src/upstream_h3.rs)使用固定源站地址、TLS 名称、证书验证和 h3 协商。下游 QUIC 监听与此独立。源站切换到同 IP 同端口的 h3 会换代缓存，失败不会自行降级到该端口的 TCP。运营应分别记录用户侧与回源侧协议、握手失败和受影响站点。
5. 当前跳过 Cookie、授权、未知长度、Vary 等不确定响应。启用 CRS 的站点不使用媒体缓存。严格模式的 512 KiB 响应检查上限仍然有效。业务选择独立的下载域名并单独审核访问规则。详细预算和故障行为见[CDN 手册](../../apps/cdn/README.md)。

**下一个缓存实验**固定相同内容、客户端分布和限速，分别测完整文件、连续播放、随机拖动、只读前 4 KiB 和覆盖缺口。记录每交付 GiB 所需源站字节、首字节 P99、磁盘写入 P99 和临时文件峰值。再决定是否使用固定对齐窗口、后台再验证、同机房一跳上级。计量要区分访客字节、回源字节和节点间传输。

### 本轮隔离验证

[代码基线的九项 CI](https://github.com/Starktomy/EdgePlatform/actions/runs/52701306631)全部通过，包含 Linux 和 Alpine 的 amd64、arm64 包构建。另在本地通过 67 个 Rust 单元测试、MariaDB 集成测试及浏览器界面检查。使用模拟的机器采样验证命中率计算、自动刷新、过期与离线标记和 390 像素宽度布局。构建通过的架构与实际运行过大文件用例的架构分别记录。

- **仓库回归**　在[开发环境](../development.md)中使用隔离的 MariaDB，运行 `make cdn-check` 与 `make cdn-smoke`。[隔离拓扑](../../tests/cdn_netns.sh)不设默认路由，[媒体用例](../../tests/cdn_smoke.py)包含 4 MiB 完整对象、跨协议命中、重启后范围读取和跨片拼接。[HTTP/3 并发用例](../../tests/cdn_http3.py)的 16 个相同请求中，1 个 MISS、15 个 HIT。独立 QUIC 源站校验了证书不匹配、POST 和禁止自动降级。两副本全流程覆盖 199 个本地 HTTP 操作。
- **额外大文件试验**　从上述 CI 下载两份 amd64 节点包并核验归档和包内摘要。在临时测试副本增加一个 256 MiB 公开响应，缓存目录预算设为 384 MiB。源站依次写入 4096 个 64 KiB 块。每块重复写入该块从零开始的 4 字节大端序号，客户端逐块检查长度、内容和顺序。先用 HTTP/1.1 获取并确认 MISS，再用 HTTP/2 确认 HIT。重启工作进程后执行 `Range: bytes=-131073`，核对 206、HIT 和跨三个块的末尾字节。此扩展不属于默认 CI。

| 工作进程包 | 4096 块首读与重读 | 重启后续传 | 试验前后的进程常驻内存高水位 |
| --- | --- | --- | --- |
| Linux amd64 · glibc | 全部匹配 | 131073 字节匹配 | 22928 → 30036 KiB |
| Alpine amd64 · musl | 全部匹配 | 131073 字节匹配 | 21764 → 23048 KiB |

两次试验都使用同一台 Linux 主机的隔离网络和 tmpfs。Alpine 包使用 Alpine 3.25.1 的动态库。高水位取自工作进程的 `/proc/PID/status` 里记录的 VmHWM，不包含整个系统用于缓存文件的内存。一次测量无法比较发行版性能，也不能证明物理盘吞吐、真实网络上的 QUIC 可达性或持续负载下的容量。尚未在公网切换服务。

## Alpine 节点的两项选择

### 磁盘测速用来决定什么

GoEdge 的 [disk.go](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/utils/fs/disk.go)向系统临时目录写 16 MiB，执行同步和关闭，计算 MiB/s 后向上取整至 10 的倍数。代码按大于 60、150、1000 分档，运行中保留较高记录。[status.go](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/utils/fs/status.go)恢复历史状态，历史测试次数较少时启动重测和每小时复测。分档用于[内存落盘并发](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/caches/storage_memory.go#L102-L124)、[磁盘清理批量](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/caches/storage_file.go#L1140-L1165)和[分片扩展步长](https://github.com/Starktomy/EdgeNode/blob/006add407774ff9b33d13dcc318d35d64250fcbd/internal/caches/writer_partial_file.go#L122-L145)。这是给缓存调度提供粗略参考。

**建议默认被动观测，安装时不做强制写入测速。** [OpenRC 启动器](../../deploy/openrc-launch.py)把服务的 `/tmp` 放在独立 tmpfs 中，测速可能只反映内存。短时顺序写还会受到虚拟盘突发额度、页面缓存和邻居负载影响。视频拖动、小文件频繁同步以及慢盘尾延迟需要分别测量。

- 已实现的[磁盘保护](../../apps/cdn/src/disk.rs)在实际缓存目录检查可用块和 inode，预留 2% 容量，最低 1 MiB、最高 256 MiB。挂载为 tmpfs 或 ramfs 时提示占用内存。低空间会停止本次写入，保留客户端交付。正在下载的对象按完整计划长度预留，并发判断偏保守。
- 首批 Alpine 节点建议将缓存放在独立持久卷。OpenRC 的状态目录使用非递归绑定，嵌套挂载需要从工作进程自己的挂载视图核实。更简单的做法是把独立卷挂在状态树之外，使用专用的 0700 子目录。检查根盘、缓存卷与计量队列分别有多少可用空间。见[安装说明](../../deploy/edge-node.README.md)。
- 对 [BuyVM 上次验收](../live-alpine-2026-12-30.md)记录的 1 vCPU、467 MiB 小机，可先试 8–16 MiB 对象内存，磁盘按实际余量设置，未确认持久盘前用 0。这个数值只作小流量试验起点。另测 BIRD 路由表、TLS、CRS、连接、磁盘索引和系统页缓存，避免在小机同时开启高并发下载与全表 FIB。
- [当前遥测](../../apps/node/internal/agent/telemetry.go)单独检查变化的缓存数据，间隔约 5 秒。空闲时沿用 30 秒全量采样。运营页面约每 4 秒刷新，统计取工作进程启动以来的累计值。平均写入耗时包含校验和同步，不能直接换算为带宽。
- 若要采购比较或定位异常，把短测设计成可选维护任务，只在实际缓存卷使用独占临时文件，设定最大写入量、超时、空闲门槛和自动清理。分开记录顺序读写、随机范围读、同步 P95/P99 和排队。先给出建议，再经批准调整写入并发。单次峰值不能提高机器额度。

### SSH 日志采集和自动封禁

**Alpine 首选现有的 rsyslog 到 Unix 数据报套接字。** [转发配置](../../deploy/edge-security.rsyslog.conf)已经主动推送。日志抵达后由独立 OpenRC 服务持续收包，[执行循环](../../apps/node/internal/security/openrc.go)通常每 10 秒处理一次。无需让 SSH 跟随 EdgeNode 重启。

`sshd → /dev/log → rsyslog imuxsock → omuxsock → /run/edge-node-security-log.sock → edge-node-security → nftables`

要缩短自动处置时间，先分别测日志投递、等待检测和防火墙提交耗时。若等待检测占主导，可在达到阈值时唤醒处理循环，同时保留批处理、速率限制和定时校验。更换日志入口无法缩短既有定时循环的等待。

| 方案 | 事件来源和可靠性 | 维护与故障影响 | 建议 |
| --- | --- | --- | --- |
| rsyslog + Unix `SOCK_DGRAM` | [imuxsock](https://docs.rsyslog.com/doc/configuration/modules/imuxsock.html)采集进程可信属性，[omuxsock](https://docs.rsyslog.com/doc/configuration/modules/omuxsock.html)发送一条一报文，接收端校验中继身份 | 转发队列与接收信号队列各有 2048 个位置，另有往返探测。过载、停机或上游限流时可能丢事件，没有逐条确认 | 作为默认。数据报已满足持续推送和逐条解析的需求 |
| rsyslog + [omprog](https://docs.rsyslog.com/doc/configuration/modules/omprog.html) | 可启用消费者确认、重试、专用队列 | 多一个子进程和协议。要处理重复、确认超时、磁盘积压和历史消息过期。原始日志落盘扩大隐私范围 | 对离线审计有硬要求时单独评估，在实时处置中优先持久化脱敏事件 |
| [sshd -e](https://man.openbsd.org/sshd.8) 接管道 | 标准错误输出，前台监管另需 `-D`。共享字节流没有逐条内核发送者身份，现有 PID 去重依据会变化 | [管道](https://man7.org/linux/man-pages/man7/pipe.7.html)写满可能阻塞，消费者退出需要处理写端错误、审计分流和重启次序。SSH 救援依赖项增加 | 仅适合受控试验。省去 rsyslog 的同时要自己承担监管和审计 |
| eBPF [uprobe](https://docs.kernel.org/trace/uprobetracer.html) 观察 sshd | 探针依附用户态程序，依赖实际安装的二进制、版本与执行路径。它和网卡收包点的 XDP 用途不同 | [OpenSSH 发行记录](https://www.openssh.org/releasenotes.html)显示 9.8 拆出 sshd-session，10.0 又拆出 sshd-auth。发行版更新、权限和观测范围都要复核 | 不作为自动封禁的唯一依据。若有诊断需要，只评估最小化的结果事件并避免接触凭据 |

[SSH 用户认证](https://www.rfc-editor.org/rfc/rfc4252.html)运行在[加密传输层](https://www.rfc-editor.org/rfc/rfc4253.html)之上。网络层可观察连接和报文，无法从加密包可靠判断认证失败。现有 [XDP](../../apps/node/bpf/README.md)只覆盖明确授权的 TCP 80/443 初始 SYN 与 UDP 443。SSH 限制由 nftables 执行。

1. [接收器](../../apps/node/internal/security/rsyslog.go)在权限为 0600 的 Unix 数据报套接字上用 `SO_PASSCRED` 校验中继的 root 身份，再核对 imuxsock 提供的本机 UID、PID 与 sshd 系列进程名。每轮经 `/dev/log` 做往返检查。只有允许的字段参与判断。
2. [检测器](../../apps/node/internal/security/detect.go)按来源统计 60 秒内至少 8 个不同 PID 的失败事件，重复 PID 不累加。识别范围包括符合当前日志格式的 password、publickey 和 keyboard-interactive 失败。要在主机上显式启用日志、防火墙和 `automatic_ssh`，并排除救援地址、豁免和已有决策。满足条件时限制新 SSH 连接 600 秒，保留原有会话。事件和回执经 EdgeNode 上报，原始认证消息不进入业务遥测。
3. [既有隔离测试](../live-alpine-2026-12-30.md)使用真实 rsyslog 和合成 SSH 失败记录。往返成功只能证明管道可用。仍需按发行版检查脱敏的实际日志样本、事件发生到生效的 P99、rsyslog 限流丢弃、接收队列溢出与解析失败。当前只有部分丢失来源计入合计。
4. 确须去除 rsyslog 时，在[本机配置](../../deploy/security.md)中关闭 `journal` 和 `automatic_ssh`，可保留独立的 nftables 和 XDP。会失去该路径的 SSH 认证失败及内核端口探测上报。按安装版本核对 OpenSSH 的 [PerSourcePenalties](https://man.openbsd.org/sshd_config.5)与救援豁免，避免叠加处罚。不要让外围日志服务成为远程救援的单点。

## BGP、WireGuard 和虚拟骨干网

### 路由与组网项目

| 参考 | 值得采用的机制 | 在 EdgePlatform 中的落点 |
| --- | --- | --- |
| [Peering Manager 的 AS 模型](https://github.com/peering-manager/peering-manager/blob/4f26d929644491365afe35448aaebbcd4cab95d3/peering/models/__init__.py#L90-L134)和 [NetBox 集成](https://github.com/peering-manager/peering-manager/blob/4f26d929644491365afe35448aaebbcd4cab95d3/docs/integrations/netbox.md) | 把自治系统、会话、机房、策略、IRR AS-SET、v4/v6 最大前缀数和数据来源分别管理，降低手工录入漂移 | 扩展[网络资产](../../apps/api/internal/routing/inventory.go)，外部数据作为带来源、时间与差异的候选。审批绑定快照摘要，外部变化不得直接覆盖正在宣告的配置 |
| [bgpq4](https://github.com/bgp/bgpq4/blob/8435fd6a51c8b2b76ad21b7295e858208312657a/README.md)、[BGP 运维建议](https://www.rfc-editor.org/rfc/rfc7454.html)和 [BIRD](https://bird.nic.cz/doc/bird-2.17.1.html) | 从指定 IRR 来源生成前缀集，结合邻居关系、最大前缀数、RPKI 和进出口策略 | 复用[计划编译](../../apps/node/internal/routing/compile.go)。记录 IRR 快照、RPKI 数据时效与授权来源。外部源异常、结果突增或意外清空先暂停并告警。IRR 成员、ROA 和实际商业授权分别核对 |
| [WireGuard](https://www.wireguard.com/)、[NetBird 的网络更新通道](https://github.com/netbirdio/netbird/blob/597d4c398161878de018532d5b606aa02fc29fc4/management/internals/controllers/network_map/update_channel/updatechannel.go) | 内核处理转发，控制端按设备生成视图。慢节点使用有界通道，记录丢弃，避免拖累所有设备 | 继续由 EdgeNode 协调[内核 WG](../../apps/node/internal/routing/wireguard_linux.go)。将设备相关子图、密钥代次、依赖版本和过期时间固化在任务中。通知丢失要靠当前版本核对恢复，不能以通知发出作为完成证据 |
| [Headscale 的路由授权](https://github.com/juanfont/headscale/blob/fe073de1c621ce3f729145a1271c8c2d70d42fb4/docs/ref/routes.md) | 路由通告与批准使用分离，可用策略限定哪些主体可以发布哪些网段 | 纯 CDN/代理叶节点只得到许可的服务地址与有序网关。网关只允许该叶节点的地址和服务。缺省路由、控制入口和 SSH 救援保持独立 |
| [Akvorado](https://github.com/akvorado/akvorado/blob/e9c17ac2aecfa4cb821524cc9031f645cdffeea6/README.md) | 结合接口、网络和地理信息分析 NetFlow、IPFIX 与 sFlow | [现有观察](../../apps/node/internal/routing/observations.go)适合持续记录协议状态和计数。下一步补入口 PoP、外部来源网络、出口成本和跨区回程的采样分析。汇总数据先验证价值，暂不引入独立分析集群 |

### 两层拓扑分开选择

- 两台核心路由器用一条 WG 链路和一组 iBGP 邻接即可。全互联的设备对数量为 n(n−1)/2。四台为 6 对，十台为 45 对。扩容时先看区域间 RTT、带宽、可用路径与故障域，再选传输图。
- WG 提供链路，iBGP 分发路由。按 [RFC 4456](https://www.rfc-editor.org/rfc/rfc4456.html) 引入 RR 可以减少会话，仍需确保任意被反射的下一跳可达。建议每个关键域有两条独立路径，RR 跨故障域。验证 RR 单点失效、链路分区、下一跳环路和回程，单独核对 ECMP 实际内核下一跳及负载分布。
- [现有联动发布](../../apps/api/internal/routing/linked.go)能在一个数据库事务中检查关联成员、审批与摘要并创建发布。各节点实际切换有时间差，必须看双端回执、握手、BFD、BGP 和业务探测。失败时优先保留已验证的旧路径，再协调回退。
- [骨干预览](../../apps/api/internal/routing/fabric.go)已经能分别计算全互联或部分互联传输、全互联或 RR 会话，列出割点、桥和叶节点网关。[业务接入原型](../../apps/node/internal/routing/attachment_linux.go)支持 1 至 8 个有序网关。当前可发布的骨干仍要求两端启用 BGP。纯业务接入要补独立授权、网关回程、双端任务和探测驱动切换。[验证边界](../spec/fabric.md)
- 真机记录需要按时间读取。[12 月 29 日联合验收](../live-routing-2026-12-29.md)记录了隧道与双侧 eBGP 验证及后来发生的上游超时。[Alpine 重装后验收](../live-alpine-2026-12-30.md)验证了隔离环境。公网对等状态、完整路由表和真实宣告需要新证据，不能把历史成功当作当前在线。

## 区域 Anycast 与 GeoDNS 如何配合

**GeoDNS 选一组可用的服务地址，BGP 决定访客实际抵达的宣告点。** 假设欧洲组和美洲组各有两台独立入口，按下面的方式设计。路由可见性由外部网络共同决定，地理分区是服务目标，不能保证所有访客都落在当地。[RFC 4786](https://www.rfc-editor.org/rfc/rfc4786.html)

| 解析来源 | DNS 首选 | 哪些入口必须能服务该站点 | 备选 |
| --- | --- | --- | --- |
| 欧洲线路或近欧洲的递归解析器 | 欧洲 VIP 1 | 所有仍在宣告欧洲前缀的入口 | 经站点授权的美洲 VIP 2 或独立单播 |
| 美洲线路或近美洲的递归解析器 | 美洲 VIP 2 | 所有仍在宣告美洲前缀的入口 | 经站点授权的欧洲 VIP 1 或独立单播 |
| 未识别线路 | 预设健康默认组 | 当前默认组的全部实际入口 | 该地址族无可用组时保留原记录并告警 |

若两个 IPv6 VIP 仅在同一条对外宣告的 /48 内变更末位，公网路由仍指向同一组入口。需要独立落点时，准备各自有传播能力和宣告授权的非重叠前缀，分别核对运营商策略、ROA、IRR 与外部可达性。若只有一条前缀，每个宣告点都要能服务这两个 VIP 或具有可验证的转发路径。DNS 无法从同一地址的多个宣告点中删掉某一台。

### 已经接通的部分

- [站点调度](../../apps/api/internal/cdn/steering.go)核对放置、权益、合同、证书关联的部署、有效控制会话、版本摘要、回执与近期工作进程状态。[GeoDNS](../../apps/api/internal/cdn/geodns.go)按 DNSPod 线路或 Bunny 经纬度生成目标。真实托管区、解析器位置偏差、线路回退和外部 ACME 仍需独立验收。
- [Anycast 预览](../../apps/api/internal/cdn/anycast.go)接受运营人员给出的宣告点与就绪集合，拒绝跨区域前缀重叠。只有全部宣告点就绪的 VIP 才参与候选。A 和 AAAA 分别回退，某一族没有健康备选时保留该族。预览结果不会写入 DNS 或自动撤路。
- 机器服务状态与[BIRD 汇总](../../apps/node/internal/routing/observations.go)分别存在。BGP 会话已建立与已导出条数无法证明某条前缀在指定上游、地域和时间确实可达。

### 下一步按依赖建设

1. **建立入口资产。** 单独记录 PoP、故障域、调度区、VIP、地址族、可宣告前缀、批准的上游和预期宣告点。当前调度使用机器故障域表达地区，扩容前要允许一个调度区含多个机房。
2. **采集可用证据。** 为每个实际入口关联站点、证书期限、授权截止、工作版本、源站就绪、BIRD 对外宣告、内核下一跳和多地 HTTP/2、HTTP/3 探测。业务探测用真实 SNI 和指定 VIP，同时记录实际落点。缺失证据按未知处理，禁止自动扩大入口范围。
3. **先发布服务，再引入流量。** 用隔离地址核验新站点及回源，确认同一前缀内其他站点可用。由运营网络角色审批并核验宣告，待观测收敛后开放 DNS。针对同一 VIP 的 A 和 AAAA 分开判定。入口就绪状态短期波动用连续样本与冷却时间抑制反复切换。
4. **分开处置两类故障。** 单站证书错误时先切该站点的解析并修复所有仍可能承载旧流量的入口。机房不可用时，检查受同一前缀影响的全部站点，必要时协调撤回该入口的宣告。旧 DNS 缓存及存量 TCP/QUIC 连接可能继续访问原地址。计划维护应先准备备用路径、逐步排空和观察，再释放资源。保留独立控制和救援通路。
5. **演练异常。** 同时覆盖一台入口仍在宣告但证书已过期、单上游看不到路由、仅 IPv6 黑洞、UDP 443 不通、跨区回程异常、DNS 写入失败、数据库切换与控制面失联。验收记录包括每个地址族的不可用秒数、错误率、受影响连接、DNS 变化、撤路耗时与恢复顺序。

### 以后开放隧道与 IPv6 Transit 时的约束

内部业务接入、客户专用隧道、对外 Transit 分开授权。将来需要明确客户归属、前缀使用权、地址冲突、租户隔离路由表、可达服务边界、最大前缀数、路由过滤、源地址校验、速率、流量账单、投诉处置和撤销时限。先在书面服务定义中说明提供单地址、路由子网或 BGP Transit 的区别。客户永远不能通过站点发布或购买操作获得运营骨干的任意宣告权限。本轮未新增这些产品的模型、接口或执行路径。

## 建议的验收顺序

| 顺序 | 要做的工作 | 如何判断可以进入下一步 |
| --- | --- | --- |
| 1 · 生产前提 | 迁移至 025，演练空库恢复、写库切换、双控制入口、设备身份续签与回退。用目标 Alpine 包验证持久盘、日志链、独立救援和服务重启 | 恢复后账务与授权可对账，控制切换无重复发布，BIRD 和业务进程不跟随控制进程退出 |
| 2 · CDN 和网络 | 公网 CDN 先用单播验收域名、证书、UDP、CRS 和下载。核对每条外部 BGP 会话、授权前缀、实际 FIB、链路故障及恢复 | 真实外部客户端按协议和地区有可复现结果。记录缓存命中率、字节命中率、回源峰值、磁盘尾延迟和每机容量 |
| 3 · 代理 | 完成独立客户端、双栈出口、UDP、跨机额度和租约验证，确认同一账户跨地区行为 | 重连和退出可回收，轮换可撤权，额度不重复消费，控制面故障的拒绝范围清晰 |
| 4 · 骨干与调度 | 把预览转成可审核的网络版本，引入入口宣告证据、多地健康和故障演练 | 任何 DNS 变更均能追溯到有效版本和真实入口。单站故障不会误撤共享前缀 |
| 5 · 规模和成本 | 对齐分片、304、区域共享、冷热分层、流量分析逐项试验 | 相同正确性与错误率约束下，能测得回源费用或尾延迟改善再扩大使用 |

对外收费还需独立完成商户支付、退款、自动续费、对账、客服处置及通知送达验收。以上顺序用于安排工程和验证，不代表已完成这些公网操作。
