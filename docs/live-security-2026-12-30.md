# BuyVM 与 DartNode 安全功能真机验收

**2026-12-30 · 北京时间 · Linux amd64 · 逐台验证**

两台机器都通过了主机防护、SSH 救援、CDN WAF 和代理名单的隔离验收。在线业务经 WireGuard 互通。**BuyVM 的公网 IPv6 eBGP 在验收前已超时，结束时仍未建立。** 这条公网路径仍需单独验收。

## 版本与范围

使用 [89ffe85](https://github.com/Starktomy/EdgePlatform/commit/89ffe859d30344eb1675839733ae607a8501350f) 的 [CI 产物](https://github.com/Starktomy/EdgePlatform/actions/runs/52653982610)。检查了 GitHub 产物摘要、归档校验和、包内 SHA256SUMS 及两端传输后的文件摘要。最终一轮使用同一包中的 EdgeNode、BPF 对象、Rust CDN 和 Go 代理。两台均为 Debian 12、Linux 6.1.0-54-cloud-amd64、nftables 1.0.6 和 systemd 252。

- `edge-node-linux-amd64.tar.gz` 的 SHA-256 为 `37efc8447a2236ab38afeb29eae0d4506dd2435a530c632ba9c176cbb532b65a`。
- 先在 BuyVM 验收并清理，重新建立管理连接并确认无残留后，再在 DartNode 执行同一套检查。下表只统计修复后使用 CI 包的最后一轮。
- 新版本运行在真机的独立网络、挂载和 PID 命名空间内。测试通过 veth、独立 bpffs 和临时目录完成，无默认路由。线上仍运行 `4e2f332`。未安装新服务，未向公网网卡挂载 XDP，未修改在用防火墙、SSH 配置或路由宣告。

## 在线链路

| 项目 | BuyVM 发起 | DartNode 发起 |
| --- | --- | --- |
| 最终窗口 | 09:30:04 至 09:30:39 | 09:30:52 至 09:31:27 |
| WireGuard 隧道地址 | 70/70，平均 67.288 ms | 70/70，平均 68.454 ms |
| 对端业务 IPv6 地址 | 70/70，平均 67.313 ms | 70/70，平均 68.441 ms |
| 隧道 iBGP、BFD、RPKI | Established、Up、Established | Established、Up、Established |
| 上游 IPv6 eBGP | Active 与 Connect 之间重试 | Established，结束时接收 256,844 条、发布 3 条 |
| 独立 SSH 连接 | 测试中及清理后均成功 | 测试中及清理后均成功 |
| 业务测试期间最低 MemAvailable 采样 | 282 MiB | 340 MiB |

每条路径先指定源地址并查验下一跳，再每 500 ms 向对端发送一次 ICMPv6。两条路径都走现有 WireGuard。每台约每秒读取一次 BIRD 和控制连接，共 35 次。两端隧道 iBGP 与 BFD 的建立时间未变化，BFD 间隔 400 ms、超时 2 秒。DartNode 的全部 7 个 BGP 会话保持 Established，OSPF 进程保持 Running。每次采样都能看到一条 EdgeNode 已建立的 TCP 连接。内存数字是整机可用量的定时采样。

## 隔离环境中的实际执行结果

| 项目 | 两台均通过的检查 |
| --- | --- |
| BPF 内核执行 | 每台使用 BPF_PROG_RUN 检查 52 个报文用例，其中观察和丢弃计数各 4。覆盖双栈 TCP 和 UDP、异常长度、分片、过期策略与非目标流量 |
| XDP 与 nftables | 在隔离 veth 上加载通用 XDP。IPv4 TCP 与 IPv6 UDP 各触发一次观察和一次丢弃。整机拒绝下保留 SSH 救援、TCP 179、BFD 和指定的 UDP 隧道端口。错误事务保留原规则，显式撤销和内核独立到期后可新建连接 |
| 权限与恢复 | 静态校验临时路径下的 systemd 单元。按配置的能力集运行实际恢复命令，读取本机 journal，恢复测试快照和内核对象。重复恢复成功，竞争挂载和缺失映射被拒绝。无效网卡使恢复失败，修正后成功。普通命令行不能直接执行 apply |
| SSH 与清理 | 临时 OpenSSH 服务仅监听隔离地址。整机拒绝时，救援来源使用临时公钥登录成功，另一来源的 TCP 连接超时。连续两次 reset 后仍能登录，专属表和固定对象已移除，另一张 nft 表保留 |
| CDN | 使用临时证书和无外网通路的源站，通过本机 gRPC 发布测试站点。拒绝 5 个不合规源站配置。HTTP/1.1 与 HTTP/2 正常请求通过，请求体标记被阻止。CRS PL1 拦截测试目录列表响应，客户端收到 403，未收到原始内容 |
| 代理与业务名单 | 本机 gRPC 发布测试账号。HTTP 和 SOCKS5 认证转发成功。CDN 与代理分别读取服务专用名单并回执。被拒来源无法继续新建业务请求，另一来源正常。撤销后两者恢复，无需重启工作进程 |

测试前后比对了 EdgeNode、edge-router、BIRD 和 SSH 的进程与 systemd 启动标识、当前版本路径、主机网卡和 XDP 清单、nft 表名，以及主机防护文件和套接字状态。两端均一致。复核时两台主机均无本次测试目录、主机防护表或 XDP 挂载。

## 真机发现与修复

1. Debian 12 的 nftables 1.0.6 不识别 `destroy table`。改用同一事务内的幂等添加、删除和重建，保留其他表。见 [586738b](https://github.com/Starktomy/EdgePlatform/commit/586738b)。
2. 防火墙启用前按 SSH 监听地址族校验救援网段。只有另一地址族的监听时回报部分覆盖。恢复命令在组件失败时返回错误。见 [77cd8ce](https://github.com/Starktomy/EdgePlatform/commit/77cd8ce)。
3. 原 BPF 对象在 Linux 6.1 上未通过校验。改为比较剩余报文长度，增加异常长度回归。见 [97a90ca](https://github.com/Starktomy/EdgePlatform/commit/97a90ca)。
4. 按全局 ID 重新打开 BPF 程序在受限能力集下失败。改为从 root 专用目录加载程序、映射和链接，检查对象归属，保留原权限上限。见 [ed091a6](https://github.com/Starktomy/EdgePlatform/commit/ed091a6)。

## 上线前还要验证什么

- BuyVM 上游报告 TCP 连接超时。结合[上次路由验收](live-routing-2026-12-29.md)，需要上游协查邻居状态、TCP 179 入站与回程。待会话恢复后重新核对接收路由、单前缀发布和外部可达性。
- 系统日志读取使用实际 journal。认证失败、端口探测、去重和自动限制使用合成事件。本次没有在公网触发扫描、认证失败或压测。
- 签名校验使用测试密钥，恢复使用本地测试状态，业务名单通过临时工作目录下发。仍需端到端验证生产 EdgeAPI 的 mTLS 同步、systemd 套接字激活、设备事件入库和运营台回执。
- 真实公网网卡的驱动模式、在用防火墙链的组合效果、冷启动、带外救援、生产误报率和抗压容量仍需单独验证。此次 WAF 覆盖指定的 PL1 用例，代理覆盖账号密码 HTTP 和 SOCKS5。

可按[内核回归说明](../apps/node/bpf/README.md)复现隔离内核用例。正式开启主机保护前请先阅读[安全中心部署与恢复](../deploy/security.md)。
