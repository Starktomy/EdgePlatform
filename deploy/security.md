# 安全中心部署与验收

EdgeConsole 中的「安全中心」只对拥有全局 `superadmin` 授权的员工开放。普通网络管理员和客户不能查询全平台的安全事件。只启用 CDN 或代理的机器也能使用安全中心，无需开通 BGP 和 WireGuard。

## 交付范围

| 功能 | 启用条件 | 验收依据 |
| --- | --- | --- |
| OWASP CRS 4.25.3 | 在 WAF 模板末尾选择 PL1 至 PL4 之一，绑定站点并发布 | HTTPS 请求、预热、缓存、响应拦截及安全中心的阶段和规则编号 |
| CDN 与代理拒绝名单 | EdgeNode 和对应工作进程均为支持安全过滤的版本 | 机器收到目标版本且工作进程显示已加载 |
| SSH 失败、端口探测、整机与 SSH 名单 | 安装下方的可选主机执行单元，分别启用日志和防火墙 | 日志、防火墙状态和脱敏事件 |
| 本地容量保护 | 配置专属入口和预算。XDP 单独授权 | nftables 计数、XDP 观察与丢弃计数、业务探测和控制面心跳 |
| 运营复核 | 超级管理员登录员工域名 | 24 小时趋势、命中、误报、操作原因、到期与撤销状态 |

先备份 MariaDB 和密钥，按[升级说明](README.md#滚动更新与回退)迁移至 026。021 记录机器安全策略、目标、事件、复核和回执，022 增加 CRS 阶段、规则编号与查询索引。先升级所有对等 EdgeAPI，再升级 EdgeNode 和业务工作进程。签名公钥由控制密钥派生，轮换控制密钥时须同步核对每台主机固定的公钥。

## 业务层

1. 登录运营台，检查当前机器是否有新鲜回执。EdgeNode 约每 10 秒通过设备 mTLS 和当前控制会话调用 `SyncSecurity`。服务端核对证书、机器、会话代次、持有该会话的副本以及租约期限。失联时本机保留有效规则，过期后停止执行。
2. 输入单个来源 IP 或规范 CIDR。每次选择 1 至 64 台具体机器，服务可以多选，整机单独选择。系统接受最短 IPv4 /16 和 IPv6 /64，每台最多 256 条有效规则。有效期为 60 至 604800 秒。核对范围、重叠拒绝和缺失的执行器，填写原因并确认。写请求需要 CSRF、版本号及幂等键。
3. 「拒绝」优先于「豁免自动处置」。豁免只作用于本机 SSH 自动限制和内核单来源预算。没有启用这些自动动作时豁免不会改变访问结果。豁免不会跳过显式拒绝、站点 WAF、登录、配额、设备数或总容量限制。
4. EdgeNode 只向业务目录原子写入本服务所需的拒绝网段及绝对到期时间。工作进程启动及运行中加载，写入带机器标识和版本号的回执。超过 45 秒没有更新的回执按待确认处理。HTTPS 在每次请求及 HTTP/2 新流上检查传输对端。HTTP、SOCKS5 在认证前检查，sing-box 在可取得来源的 TCP 和 UDP 会话准入时检查。工作进程在加载新规则时会关闭来源命中拒绝网段的现有代理连接，包括可识别来源的 sing-box TCP 和 UDP 会话。规则生效前应评估存量客户的断线影响。
5. 撤销后核对目标版本与各机器回执，再验证独立重叠规则。主机和应用分别生效，跨机器没有原子切换。普通业务规则按传输对端生效，负载均衡器后不得直接封禁共享对端。当前没有逐租户、逐账号或单站点的动态名单。
6. 公网 Web 业务先使用 CRS PL1 观察。检查命中后再切换为执行。严格检查的请求体上限 64 KiB，未压缩响应上限 512 KiB。每进程最多 32 个在途 CRS 事务、4096 个活动请求和 256 个回源请求。超限、超时和编码限制见[CDN 手册](../apps/cdn/README.md)。误报标记只修改复核记录。没有自动排除规则或放行来源的副作用。

## 仅在本机授权主机防护

主机防护由本机 root 授权。两个发行包均含 EdgeNode 二进制、预编译的 `edge_filter.bpf.o` 和配置样例。EdgeNode 控制进程使用普通用户和空能力集，BIRD、CDN 和代理各自独立运行。防火墙要求 nftables 支持原子批处理、带超时集合和 meter。XDP 还需要内核 BPF Link、已挂载的 bpffs 以及专属业务接口。

先在本机 root 会话中准备文件，已有配置应备份并逐项对照。

~~~bash
cd /opt/edge-node/current
test -e /etc/edge-node/security.json || install -m 0600 security.example.json /etc/edge-node/security.json
~~~

在 [security.example.json](security.example.json) 的副本中填入本机注册 ID 和安全中心显示的 64 位十六进制公钥。通过可信管理渠道核对公钥。配置和二进制需由 root 持有，禁止普通用户改写。先仅开启 `journal`，保持 `firewall`、`automatic_ssh` 关闭，`xdp` 为 `off`。

### Alpine OpenRC

使用 Alpine 节点包和支持 `SO_PEERPIDFD` 的 Linux 内核。防护服务检查控制进程的 UID、内核对端 PID 与存活状态，以及 OpenRC 记录的子进程和监督进程 PID。服务单独运行 `edge-node security serve`，能力上限为 `NET_ADMIN`、`BPF` 和 `PERFMON`。控制进程断开时，服务每 10 秒按本机快照刷新，启动时自动恢复。

~~~sh
apk add --no-cache iproute2-ss nftables rsyslog
cd /opt/edge-node/current
install -m 0755 edge-node-security.openrc /etc/init.d/edge-node-security
install -d -m 0755 /etc/rsyslog.d
install -m 0644 edge-security.rsyslog.conf /etc/rsyslog.d/40-edge-security.conf
~~~

日志采集使用以 root 运行的 rsyslog。在 `/etc/rsyslog.conf` 中给现有的 `imuxsock` 模块加上两个参数，每个模块只加载一次。保留内核输入 `imkmsg` 和对 `/etc/rsyslog.d/*.conf` 的引用。转发规则应在丢弃相应日志的 `stop` 之前。已有其他日志服务时，先迁移原有输出，确保只有 rsyslog 接收 `/dev/log`。仅使用内核防火墙和 XDP 时可关闭 `journal` 和 `automatic_ssh` 并省略 rsyslog。

~~~text
module(load="imuxsock" SysSock.Annotate="on" SysSock.ParseTrusted="on")
module(load="imkmsg")
include(file="/etc/rsyslog.d/*.conf" mode="optional")
~~~

~~~sh
rsyslogd -N1
rc-update add rsyslog default
rc-service rsyslog restart
rc-update add edge-node-security default
rc-service edge-node-security start
rc-service edge-node-security status
rc-service edge-node-security ready
~~~

核对安全中心的日志状态。防护服务每次采集向 `/dev/log` 发起一次往返验证。缺少可信元数据、转发中断或日志服务离线时，日志状态为 `error`。私有套接字只接收 root 发送的数据报，SSH 判定依据 rsyslog 从本机取得的 UID、进程名和 PID。核对 sshd 的日志级别能否记录所需的 `Failed` 事件。内核采样还需核对 rsyslog 能读取内核日志。原始数据报队列有上限，服务停机期间的原始日志不会补读。[rsyslog 可信属性](https://docs.rsyslog.com/doc/configuration/modules/imuxsock.html)

启用 XDP 前，确认 `stat -f -c %T /sys/fs/bpf` 返回 `bpf_fs`。需要创建挂载时使用 `mount -t bpf bpf /sys/fs/bpf`，并通过本机持久挂载配置保证 `localmount` 在开机时建立挂载。首次收到可信快照前 XDP 显示 `pending`。防护服务加入默认运行级别后，控制进程等待它校验新策略。升级时，防护程序、服务定义或 BPF 对象有变化应走常规升级，核对日志转发配置和实际固定的 BPF 版本。

### systemd

本地执行端从 [systemd 套接字](edge-node-security.socket) 读取对端的内核凭据，只接受默认 `/system.slice/edge-node.service` 的普通用户进程。执行任务按需运行后退出。启用日志时需要可读的本机 journal。

~~~bash
cd /opt/edge-node/current
install -m 0644 edge-node-security.socket edge-node-security@.service edge-node-security-restore.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now edge-node-security.socket
systemctl enable edge-node-security-restore.service
systemctl status edge-node-security.socket
~~~

### 日志与事件

执行端只解析受信任的 sshd 认证失败和带有固定标识的内核采样。60 秒内至少 8 个不同 SSH 进程的失败会话生成一次事件。启用自动处置后仅限制该来源到本机 SSH 的新连接 10 分钟。30 秒内同一来源、目的地址和协议的 12 个不同端口产生探测告警。端口采样依赖防火墙规则，探测信号不会自动触发来源封禁。

主机队列最多保留 1024 个事件，每批至多 64 个。失联期间继续本地采集，恢复连接后确认已入库的事件。控制面只保存来源的 IPv4 /24 或 IPv6 /48 网段和带密钥的摘要。主机事件按 30 天滚动清理，业务证据沿用原有访问日志保留期。主机状态文件包含待处理单地址，仅 root 可读。遇到采样缺口应同时检查日志覆盖与服务健康。

## 防火墙与 XDP

变更前保留带外管理通道和独立救援会话。先核对本机真实监听、地址、救援来源、控制端口、BGP、BFD、WireGuard 和自定义路由端口。完成隔离测试后再逐台启用。

- `listeners` 只能填写由本机独占的地址、协议和端口。共享入口留给业务层。每个服务只能授权其真实入口，部署对应地址后再启用。防火墙要求至少一个 SSH 入口。每个配置了 SSH 的地址族都必须有对应的救援网段。救援例外只保护登记的 SSH 目的地址和端口。
- `protected_tcp`、`protected_udp` 追加本机不能中断的端口。默认保留 TCP 179 及 UDP 3784、3785、4784、51820，保留回环、已建立与关联连接、非 TCP/UDP 和所有转发流量。控制和隧道端口若采用自定义值需显式列入保护范围。未列入保护范围的普通本机 TCP/UDP 新连接受整机名单约束。Docker 转发路径不在本表范围内。
- `firewall` 启用后只管理自有表 `inet edge_node_guard_v1`。该表和 `/sys/fs/bpf/edge_node_guard_v1` 专供 Edge 使用。XDP 将链接、程序和三张映射固定在该 root 私有目录中。旧版若在同名路径只固定了链接，先按下文停止激活并重置，再启用新版本。不要增加 `CAP_SYS_ADMIN`。规则先处理显式拒绝，再执行总量上限、自动豁免和单来源上限。每条自动 SSH 限制也有独立的内核超时。判断预算时使用连接跟踪状态为 new 的包数，可能包含重传。每秒总预算 `rate` 和单来源预算 `source_rate` 设为 0 表示关闭。单来源表每个入口最多 4096 个键，60 秒空闲回收。按正常业务基线设值，样例值没有生产容量保证。
- `automatic_ssh` 仅在日志和防火墙都开启时可用。关闭 `automatic_ssh` 后，下一次成功刷新会撤销已有的自动 SSH 限制，保留历史事件和显式拒绝。发生误报时先确认管理通道，添加有时限的 SSH 自动豁免，再检查仍有效的显式拒绝。需要同时保护两个地址族时，分别登记两个监听与对应救援网段。
- `interface` 只选择独占入口。还须在具体监听上打开 `xdp`。全局模式先用 `observe`，核实计数和业务连通性后才考虑 `enforce`。通用 XDP 只对精确的 /32 和 /128 拒绝条目处理初始 TCP 80/443 SYN 和 UDP 443。UDP 会影响存量数据报，隧道、共享入口和路由过境接口不得启用。网段规则继续由后续层执行。观察模式只改变 XDP，nftables 和应用层仍执行自己的策略。
- EdgeNode 重启时已加载内核规则继续有效。XDP 监听授权最多 60 秒，由本机执行端刷新。控制面离线时执行端仍可按本地有效期刷新，防火墙的限时条目由内核独立过期。主动撤销应核对两个执行层。没有上游清洗、自动撤路或自动改变 DNS。入口链路已经饱和时需要额外容量。

配置保存后，使用安全中心核对每项回执，包括错误、未启用、部分覆盖和待确认。某项拒绝策略缺少同地址族的服务监听时，防火墙回报部分覆盖。开机恢复时组件出错会让 systemd 恢复单元返回失败，OpenRC 服务会记录失败并继续重试。已成功的组件继续生效。通过新的救援连接、已授权业务请求和控制心跳验证。紧急停用时先停止激活入口，再移除 Edge 专用规则，业务层拒绝名单仍须在控制台撤销。

Alpine 在防护服务停机期间修改本机授权，重新启动服务时也会清理已停用的内核防护。单独停止服务会保留已安装的规则。紧急停用时退出默认运行级别并释放防护进程持有的状态锁。长期停用时一并移除专用的 rsyslog 转发配置并重启 rsyslog。

~~~sh
rc-update del edge-node-security default
rc-service edge-node-security stop
/opt/edge-node/current/edge-node security reset
~~~

systemd 停用时同时停止套接字和执行单元。

~~~bash
systemctl disable --now edge-node-security.socket edge-node-security-restore.service
systemctl stop 'edge-node-security@*.service'
/opt/edge-node/current/edge-node security reset
~~~

重新启用前先修改配置并核对当前生效的控制面名单。重置保留本机证据队列和已知版本，重新启用会重新计算尚未过期的规则。

## 验证边界

[离线规则校验](../tools/crs/README.md)和[内核用例](../apps/node/bpf/README.md)分别覆盖规则语义和数据面。隔离联调使用本地 MariaDB、两个 EdgeAPI 实例、真实 EdgeNode、Rust CDN 与无默认路由的虚拟网络。

[BuyVM 和 DartNode 逐台验收](../docs/live-security-2026-12-30.md)覆盖 Debian 12 真机内核、受限权限恢复、SSH 救援、WAF 和代理名单。测试使用独立网络，在线路由与管理连接只做连续性检查。实际 journal 读取已验证，认证失败和探测事件使用合成记录。上线前还需核实目标主机的真实事件格式、生产驱动、实际流量误报率、压力容量、带外救援和冷启动。当前缺少基于业务负载的自适应预算、独立超时回退和跨节点事件通知。
