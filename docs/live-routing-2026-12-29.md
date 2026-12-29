# BuyVM 与 DartNode 联合验收

2026-12-29，两个路由节点通过公网 mTLS 连接同一台控制机上的两套对等 EdgeAPI。数据保存在 MariaDB 11.8。每台节点运行 EdgeNode、edge-router 和系统 BIRD 2.0.12，转发和 WireGuard 由 Linux 内核负责。测试没有启用代理或 CDN 监听。

## 实测范围

| 项目 | 结果 |
| --- | --- |
| 接管 | 停用旧测试控制面和 BuyVM 旧 GoBGP 服务。DartNode 改由 edge-bird 管理系统 BIRD。保留已有第三方邻居和主机上的其他隧道。新控制面不依赖管理隧道 |
| 公网 | 两端原有 IPv6 上游与 RPKI 会话已建立。BuyVM 只发布本节点前缀，DartNode 保留本节点及原有两个 Anycast 前缀 |
| 双端发布 | 经控制面发布 WireGuard、iBGP 和 BFD。版本 3 遇到 BIRD 异步重载时两端回退。修复后版本 4 双端验证通过。测试使用自动化审批账号，正式双人审批流程仍需现场确认 |
| 故障恢复 | 仅阻断新隧道的 BFD 报文。调整重连退避后，2.026 秒撤路，2.087 秒恢复。隧道内和公网业务地址均通过 ICMPv6 检查 |
| 控制切换 | 停止一个 EdgeAPI 进程后两端约 0.303 秒接入另一个进程，会话代次增加 |
| 滚动升级 | 分别更新 EdgeAPI 两个实例到 `030c26a`，四个站点探测均返回 200。节点包 `4e2f332` 逐台安装，BIRD 持续运行，公网和节点间 BGP 会话保留原建立时间，两台控制会话均恢复在线 |
| 升级后快照 | BuyVM 上游接收 259,684 条，BIRD 与内核 FIB 均为 1。DartNode 上游接收 256,265 条，BIRD 与内核 FIB 均为 256,288。前缀数随上游更新变化 |
| 数据库 | 两副本、两路由节点，升级前后各取 30 秒。MariaDB 全局 Questions 增量从 2,351 降至 1,153，Com_rollback 增量从 244 降至 5。包含驱动语句及其他后台任务，不能作为吞吐上限 |

## 17:20 复测（北京时间）

两台主机仍运行 `4e2f332`，使用 `edge-node`、`edge-router` 和 `edge-bird` 三个 systemd 服务。通过核对主机指纹的 SSH 会话读取 BIRD 控制口、Linux 路由和 WireGuard 握手时间。两边的 eBGP 和隧道 iBGP 都处于 Established，BFD 为 Up，收发间隔 400 ms，超时 2 秒。

| IPv6 现场快照 | BuyVM | DartNode |
| --- | ---: | ---: |
| 上游接收 | 260,047 | 256,595 |
| 向上游发布 | 1 | 3 |
| RPKI 导入 | 243,480 | 243,478 |
| BIRD `edge_kernel6` 导出 | 1 | 256,618 |
| Linux `ip -6 route show proto bird` 行数 | 1 | 256,618 |
| 隧道地址 ICMPv6 成功次数、平均 RTT | 4/4，73.454 ms | 4/4，70.745 ms |
| 业务地址 ICMPv6 成功次数、平均 RTT | 4/4，93.140 ms | 4/4，105.133 ms |

各列代表发起端。两端指定本机地址为源，分别探测对端的隧道地址和业务 `/128`。`ip -6 route get` 确认业务包双向经 `edgewg3188d884` 转发。BuyVM 只向上游发布本机 `/48`，DartNode 发布本机 `/48` 与原有两个 Anycast `/48`。上游路由和 RPKI 记录在持续更新，表中为逐台采样值。

隔离网络命名空间中，`make routing-integration` 通过双栈对等、内核 ECMP、RPKI 和 WireGuard 测试。`make routing-full-table` 注入 1,000,000 条合成路由，18.801 秒完成收敛，内核安装 1,000,000 条，接收端 BIRD RSS 103 MiB，发送端 263 MiB。该耗时仅对应本次本机测试拓扑。

## EdgeNode 独立重启

在 `4e2f332` 的多服务部署上，先确认 `edge-node.service` 与 `edge-router.service`、`edge-bird.service` 的启停关系独立，再依次在 BuyVM 和 DartNode 执行 `systemctl restart edge-node.service`。每次从本机业务地址向对端业务地址每 200 ms 发一个 ICMPv6 包，持续约 8 秒，覆盖重启前、重启中和重连后。

| 重启端 | 业务包 | 平均 RTT | 控制会话代次 |
| --- | ---: | ---: | --- |
| BuyVM | 40/40 | 96.046 ms | 7 → 8 |
| DartNode | 40/40 | 90.841 ms | 7 → 8 |

两次检查中，BIRD 和 edge-router 的 PID、业务下一跳、IPv6 eBGP、隧道 iBGP 和 BFD 的建立时间均一致。BIRD 时间按秒核对，BuyVM 上同一上游会话的毫秒显示相差 1 ms。`make routing-delivery-smoke` 另在双网络命名空间内逐台停止控制进程，在停机期间通过 WireGuard 新建 TCP 连接、双向收发数据，再启动控制进程并复核路由和会话。

## 后续链路异常（北京时间）

两台 EdgeNode 在 17:29 先后恢复控制连接。约 25 分钟后，BuyVM 出现控制流中断，IPv6 上游会话随后超时。下列时间来自控制进程日志、BIRD 协议状态与接口采样。

| 时间 | 观测 |
| --- | --- |
| 17:54:01 | BuyVM 开始重试两个 EdgeAPI 地址，DartNode 的控制会话持续在线 |
| 17:55:06 | BuyVM 上游 eBGP 进入重连，报告 TCP 连接超时 |
| 17:58:20 至 17:58:42 | Edge 隧道 BFD、双端 iBGP 和 BuyVM 控制流相继恢复。两边的 BIRD 和路由进程 PID 与 17:29 的记录一致 |
| 18:14 至 18:17 | BuyVM 用已配置的 IPv6 源地址、跳数限制 2 可到达上游。对该邻居 TCP 179 的 38 秒接口采样记录 10 个发出的 SYN，入站 TCP 为 0。仅重试该上游会话后仍在 Connect。DartNode 上游在线，隧道业务地址复测成功 |

重启窗口的业务探测通过，公网长稳验收仍待完成。需由上游核对邻居状态、TCP 179 入站和回程情况。恢复后应再次确认上游接收路由和单前缀导出、RPKI、内核 FIB 和外部可达性。隧道内业务地址互通只能验证节点之间的路径。

## 剩余验证

- 两个 EdgeAPI 仍共享主机与单个写库。跨主机切换、旧主隔离、独立备份恢复和入口故障需要单独演练。
- 继续沿用现有 IPv6 宣告范围。未接入真实 IPv4 上游全表，未在公网制造无效 ROA 或新增等价下一跳。百万条合成 IPv4、RPKI 拒绝和 ECMP 只在隔离拓扑中验证。
- 这次采用核对摘要后的手动滚动更新。签名更新由隔离测试验证，主机未启用自动更新定时器。
