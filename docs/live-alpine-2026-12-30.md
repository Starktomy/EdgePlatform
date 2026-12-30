# Alpine 节点与 EdgeAPI 容器验收 · 2026-12-30

提交 `81b6ac7` 的 9 项 CI 检查全部通过。复核了 amd64 和 arm64 的 6 份归档，包括下载摘要、包内文件清单、ELF 架构和安装入口。两个架构均在原生 runner 上启动了 OpenRC 节点和 EdgeAPI 容器。BuyVM 真机使用其中的 `edge-node-alpine-amd64.tar.gz`。[基础 CI 运行记录](https://github.com/Starktomy/EdgePlatform/actions/runs/52670636138)

## BuyVM 节点

主机运行 Alpine 3.25.1 和 Linux 7.3.11-0-virt，配置为 1 vCPU、467 MiB 内存。四个公网 IPv6 地址分别作为源地址发起 HTTPS 请求，均返回 200。一个地址首次 ICMPv6 探测超时，随后对网关和两个公网目标的复测各收到 4/4 个回应。

节点使用临时 Alpine 文件系统和独立的网络、进程、挂载命名空间。OpenRC 0.64.3 分别监督 EdgeNode、BIRD 2.20.1、路由、代理和 CDN。注册和心跳使用本地 mTLS 测试控制端。检查了发行版 BIRD 服务冲突时保留注册令牌、注册响应丢失恢复、工作进程权限与目录隔离、CDN 监听 IPv6 以及回滚后的控制连接。

在隔离环境内创建第二个路由端点，以 IPv6 承载内核 WireGuard，通过 `birdc configure` 加载临时对等配置。两端交换测试前缀，确认内核查询命中隧道，再执行控制进程重启、仅升级控制进程、故意使 HTTPS 就绪探测失败并自动回退。各版本目录使用同一份归档，用于验证进程生命周期。

| 观测项 | 最后一次连续采样结果 |
| --- | --- |
| 工作进程 | BIRD、路由、代理、CDN 四个 PID 前后一致 |
| 双栈 BGP | 126 组采样中两条会话均为 Established，建立时间及内核 TCP 套接字 inode 一致 |
| BFD 与 WireGuard | 126 组采样中两条 BFD 会话均为 Up，隧道有握手记录 |
| 隧道业务探测 | IPv4 收到 110/110 包，IPv6 收到 106/106 包 |

一次早期复测的 `birdc` 文本比较失败，诊断代码重新查询后打印了两份相同结果，首次差异未能保留。补充原始采样和套接字标识后连续两轮通过。另一次隔离路由测试覆盖 BFD 撤路、双栈网关切换、路由反射、ECMP 和测试 RPKI 数据。注入 10,000 条合成路由后，内核安装 10,000 条，耗时 4.957 秒，接收端 BIRD RSS 约 4 MiB。

测试结束后已移除临时文件系统并复核 SSH、双栈默认路由和 OpenRC 服务。公网 eBGP、真实前缀宣告、控制面下发生产路由计划及全表容量尚待这台重装主机单独验收。[节点安装说明](../deploy/edge-node.README.md#alpine-linux-and-openrc)

## OpenRC 主机防护

后续增加了独立的 `edge-node-security` 服务。测试使用私有网络、临时 bpffs 和专用 veth，控制端通过 mTLS 下发签名名单。真实 rsyslog 接收合成 SSH 失败记录，八个具有可信进程元数据的会话触发十分钟 SSH 限制。普通用户用同名进程和相同标签提交的记录未触发限制。单独以 `edge-node` 账号连接控制套接字的请求也被拒绝。[本机授权和恢复](../deploy/security.md#alpine-openrc)

本地升级演练从 `81b6ac7` 的旧 Alpine 包开始。首次升级后 BIRD、路由、代理和 CDN 继续运行，主机防护保持待授权状态。启用后，控制进程重启、同包切换和故意触发的就绪失败回退均保留防护进程。手动停止防护再做完整升级，服务保持停止。强制终止防护进程后，OpenRC 重新启动服务并替换残留套接字。执行端持锁时拒绝重置，停止后可定向清理，再次启动可离线恢复。

## EdgeAPI Docker

在本地 amd64 构建机上用同一份 EdgeAPI 包构建两个镜像。`docker image inspect` 的 `Size` 从 Debian 镜像的 334,825,184 字节降至 Alpine 镜像的 118,120,939 字节，减少约 64.7%。此值衡量本地镜像大小。用最终 CI 包重建的 Alpine 镜像同样为 118,120,939 字节。

直接运行生产镜像验证了 UID/GID `10001:10001`、只读根文件系统、清空 Linux capabilities、系统 CA、时区数据、MariaDB 客户端及转储工具。集成测试在派生镜像中增加 Python 和 OpenSSL，通过本地套接字连接独立的 MariaDB 11.8 实例。备份恢复、迁移、MFA、数据库故障恢复、双副本切换和 EdgeNode 重连均通过。[容器部署说明](../deploy/docker/edge-api/README.md)
