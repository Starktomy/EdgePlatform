# EdgePlatform

EdgePlatform 是一个多租户边缘服务平台，统一管理订阅代理、HTTP / SOCKS5 正向代理和 CDN。客户在 **EdgePortal** 购买服务、配置资源、查看用量。运营人员在 **EdgeConsole** 核对收款、管理机器和发布站点。BGP 与 WireGuard 仅向获授权的网络管理员开放。

一台机器可以同时运行代理、CDN 和路由服务。**EdgeNode** 用同一份机器身份接收配置，交给本机工作进程执行，再把回执和用量送回 **EdgeAPI**。代理连接和网站请求直接到达边缘节点。

[本轮审查与验收](docs/review-2026-12-29.md) · [快速启动](#快速启动) · [系统架构](#系统架构) · [多副本部署](deploy/README.md) · [功能与限制](#功能与限制) · [自动化验收](#自动化验收) · [代码与文档](#代码与文档)

> **EdgeAPI 已支持持久化部署和完全对等的多副本。** 两站、设备和后台任务可由不同副本接续处理。数据库和入口的跨主机自动切换仍需按环境部署与演练。模拟支付仅在开发环境启用。Stripe 结账、回调、退款和自动续费已通过本地模拟渠道测试，真实商户与持卡人授权流程仍待验收。代理默认转发到指定的本机 TCP 目标。公网出口需要在节点上显式启用，监听入口仍限本机。

## 快速启动

在 Linux 上准备 Bash、GNU Make、Go 1.27.5、Node.js 22.12+、npm、OpenSSL、MariaDB 客户端和**独立的 MariaDB 测试实例**。体验两个网站无需安装 Rust、BIRD 或 WireGuard。

在仓库根目录执行以下命令。请将 `TEST_DB_SOCKET` 改为测试实例的 Unix socket 路径。启动脚本需要创建和删除临时数据库，**请勿连接业务实例**。

```bash
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
npm --prefix apps/portal ci
npm --prefix apps/console ci
make dev
```

默认以 `root` 通过 socket 登录数据库。可用 `EDGE_DEV_DB_USER` 指定开发账号，用 `MARIADB_BIN` 指定客户端的绝对路径。

`make dev` 构建两个前端，启动一个完整的 EdgeAPI 副本。需要演练进程故障时用 `make dev-ha` 启动两个完整副本。所有入口只监听本机回环地址。两个网站使用不同的主机名隔离会话，请按日志中的完整地址访问。开发证书为本次生成的自签证书，可在临时目录中核对 `cert.pem`。

| 入口 | 默认地址 | 首次使用 |
| --- | --- | --- |
| EdgePortal 客户站 | [https://localhost:28443](https://localhost:28443) | 用测试邮箱注册，选择组织和项目 |
| EdgeConsole 员工站 | [https://127.0.0.1:29443](https://127.0.0.1:29443) | 用预置的员工账号登录并完成二次验证 |
| 设备控制服务 | 日志 `Node endpoints` 后的地址，每个副本一个随机端口 | 供 EdgeNode 注册、续签和建立控制连接 |

### 验证第一笔订单

在日志的 `Local test files` 后找到本次临时目录。验证码只写入其中的 `mailbox.jsonl`，不会对外发信。目录还包含临时密码和私钥，请勿分享。

1. 在客户站选择“注册新账户”，输入测试邮箱和密码，点击“获取验证码”，再从信箱中读取该邮箱最新的 `register` 验证码。登录后选择个人组织和默认项目。
2. 选择套餐，获取报价并下单。点击“去支付”，选择“本地模拟支付”，再点击“确认模拟付款”。订单完成后，核对合同、项目权益和交易流水。
3. 在员工站使用 `finance@example.test` 和 `staff-password` 文件中的密码登录。从信箱读取 `staff_mfa` 验证码，按订单号核对金额和入账状态。

**订单完成表示合同和项目权益已就绪。** 验证实际转发还需要接入节点、发布配置并检查回执。`make dev` 会编译 `edge-node` 和 `edge-proxy`，这两个进程需要单独启动。

- 手动接入时，用 `machine@example.test` 和 `machine-password` 文件中的密码登录员工站，创建机器并签发一次性令牌，然后按[节点注册与代理验收](docs/development.md#本地接入一个-edgenode)操作。
- 自动验收时，按[测试指引](#自动化验收)运行 `make smoke`。脚本会创建独立的测试环境并启动节点和代理。

完成体验后按 `Ctrl+C`。正常退出会删除本次临时库和测试文件。下次启动会生成新的设备 CA，需要重新注册测试节点。

## 系统架构

```mermaid
flowchart TB
    Portal["EdgePortal · 客户"] -->|HTTPS| LB["冗余网站入口"]
    Console["EdgeConsole · 员工"] -->|HTTPS| LB
    LB --> A["EdgeAPI A · 两站、gRPC、任务"]
    LB --> B["EdgeAPI B · 两站、gRPC、任务"]
    A <--> DB[(MariaDB 写入口)]
    B <--> DB
    Agent["edge-node"] -->|双向 gRPC · mTLS| A
    Agent -.->|断线可切换| B
    Client["代理客户端"] ==> Proxy
    Agent <-->|Unix socket| Proxy["edge-proxy · Go / sing-box"]
    Agent <-->|Unix socket| Router["edge-router · Go"]
    Agent <-->|Unix socket| CDN["edge-cdn · Rust / Pingora"]
    Visitor["网站访客"] ==> CDN
    Router --> Bird["BIRD · BGP / BFD"]
    Router --> WG["Linux · WireGuard"]
    Bird --> Kernel["Linux 路由表"]
    classDef control fill:#e6f0ff,stroke:#4876ba,color:#12376c
    classDef worker fill:#e1f6f1,stroke:#30957e,color:#0d4b41
    classDef endpoint fill:#f6f8fa,stroke:#94a3b8,color:#26354b
    class A,B,LB,Agent control
    class Proxy,Router,CDN,Bird worker
    class Portal,Console,DB,Client,Visitor,WG,Kernel endpoint
```

- **两个网站**均使用 Vue 3 和 TypeScript，独立构建，可分域名部署。业务接口统一使用 `/api/v1`，员工接口位于 `/api/v1/admin/`。订阅客户端通过 `GET /s/{token}` 下载配置。
- **每台 EdgeAPI** 运行一个 Go 进程，处理两个域名的 HTTPS、设备 gRPC、订单履约、ACME 和 CDN 续期。网站会话和设备状态写入共享的 MariaDB，后台任务通过数据库事务和租约协调。
- **设备控制**以 `Machine` 为单位。EdgeNode 主动连接控制服务，首次注册使用一次性令牌，后续用设备证书认证。连接中断后可切换到另一台 EdgeAPI，重发已落盘但尚未确认的回执。
- **节点进程**按需启用。纯 CDN 节点只运行 `edge-node` 和 `edge-cdn`。同机再启用代理和路由时，会增加 `edge-proxy`、`edge-router` 和 `bird`，共五个常驻用户态进程。Linux 内核负责路由转发和 WireGuard。

### 多副本部署

在安装好前端依赖的 Linux 构建机上运行 `make api-bundle`。发布包为 `dist/edge-api-linux-<架构>.tar.gz`，包含 Go 二进制、两站静态文件、`schema.sql`、密钥脚本、配置样例、systemd 单元和 HAProxy 模板。节点单独运行 `make node-bundle`，生成 `dist/edge-node-linux-<架构>.tar.gz`，包含 EdgeNode、路由、代理、Pingora 和五个 systemd 单元。[节点安装脚本](deploy/edge-node.README.md)按主机选择工作进程，升级失败会还原程序和单元。

1. 准备同一个 MariaDB 写入口，使用 `edge-api migrate` 初始化空库或应用编号迁移。当前数据库版本为 018，旧版本升级前先做备份并核对[升级注意事项](deploy/README.md#滚动更新与回退)。服务启动和恢复都会核对每条迁移的源摘要与实际结构摘要，拒绝结构漂移、未完成迁移和无迁移记录的非空库。
2. 在不同主机上部署至少两个 `edge-api serve`。两台使用相同的应用主密钥、设备 CA 和网站域名，各自持有独立的设备服务证书。通过 `edge-api create-staff` 创建员工账号，配置 TLS 邮件中继投递验证码。
3. 两个网站分别按 `/readyz` 分流，设备直连各副本公开的控制地址。为网站入口和数据库分别配置冗余，逐台演练故障与恢复。

完整步骤见[部署与恢复手册](deploy/README.md)。长期运行的服务不会预置示例账号、商品或付款渠道。需要体验模拟下单时使用上方的本地开发环境。

## 功能与限制

[接口清单](contracts/http/routes.csv)按受众、权限和实现状态列出各项操作。标为“本地已实现”的接口可以在开发环境调用，部分功能还需通过 API 操作。AI、Pages、SmartDNS、Wasm 和 Tunnel 仍为预留能力。

### 组织与权限

客户可从登录页选择“忘记密码”，使用注册邮箱的六位验证码重置密码。登录后可在“账户安全”查看并撤销其他会话，或验证当前密码后改密。重置和改密都会注销所有旧客户会话并发送安全提醒。客户可在“账户安全”开启邮箱二次验证。开启和关闭均要求当前密码和本次会话申请的验证码，成功后退出所有会话。找回密码保留二次验证设置。员工账户独立认证且强制验证。开发环境的找回验证码保存在临时信箱的 `recover` 记录中。

客户门户可以管理组织成员、创建项目并分别设置组织角色与项目角色。只有已注册的客户账户可以按邮箱加入组织。组织写操作要求所有者或管理员权限，只有组织所有者能变更所有者身份。最后一个组织所有者和项目的最后一名所有者不能被移除或降级。成员移除只撤销组织及项目授权，不删除账户、订单或合同。成员邀请邮件和完整运营后台仍待实现。

客户管理员使用独立的 `customers` 角色，能按完整邮箱或 ID 查询客户、维护资料、撤销网站会话、暂停和恢复登录。可指定暂停截止时间，省略时需手动恢复。每次操作都检查账户版本，详情可查最近 20 条变更。暂停只影响该客户的网站登录，不会停掉组织合同、代理账号和 CDN 站点。开发账号为 `customers@example.test`，使用 `staff-password` 和员工 MFA。

### 代理

- **订阅代理**使用 [EdgeProxy 锁定的 sing-box 版本](apps/proxy/go.mod)作为内嵌核心，支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria、Hysteria2、TUIC、Naive、AnyTLS 和 Mieru。客户可分别轮换下载链接和连接身份。下载只返回已授权、已发布且有健康副本的线路。
- **账号密码代理**支持 HTTP、CONNECT 和 SOCKS5 TCP，允许公网出口时也支持 SOCKS5 UDP。客户可以签发账号、换密和撤销。节点应用新配置后会断开失效凭据的旧连接。

每次向节点分配代理服务时需选择一种模式。节点可绑定管理员批准的来源地址，并按账户执行连接数、来源网段、设备、方向和字节速率限制。额度余量按授权和计量代次持久落盘，重启或继续读取服务端分配量都不会重置已用流量。默认测试模式只允许连接启动时 `--allow-target` 指定的 `127.0.0.1:端口`。公网出口已提供显式 `--public-egress` 模式。它校验 IPv4、IPv6 和 DNS 目标，支持双栈源地址、TCP 及 SOCKS5 UDP 目标转发，并默认拒绝私网、链路本地、元数据和保留地址。EdgeNode 管理的代理使用 MariaDB 短租约跨节点统一限制连接数和来源设备数，租约通过本地 Unix socket 与当前 mTLS 控制会话申请、续期和释放。设置了连接或设备上限的账号必须通过 EdgeNode 获取租约，失联时拒绝新连接。续租被拒时立即断开，临时失联最多保留到当前租约到期。设备按活跃来源 IP 去重，共享 NAT 的客户端会被视作同一设备。指定访问策略 ID 的快照必须携带相应的策略定义。升级前需要重新发布只含策略 ID 的旧快照。同一 ID 下的策略变更也会断开受影响的旧连接。

客户管理员可在门户为订阅或正向代理账号设置来源 CIDR、并发连接数、活跃来源设备数和单连接速率。留空或零表示不增加限制。设置只在既有授权范围内收紧访问。每次修改生成新的策略版本与节点期望版本，节点确认后关闭按旧策略接入的连接。当前策略状态随账号列表返回，旧策略记录保留在数据库中。

**线路运营**见 [EdgeConsole 操作说明](apps/console/README.md#代理运营)。代理管理员可登记十种订阅协议的服务和节点入口、创建线路组、管理客户权益授权、发布节点配置、查看回执与计量批次。服务的最少就绪节点数按该权益可用的不同机器统计。撤销线路组后，后台更新订阅目录并重新下发受影响的节点。凭据被明确撤销后，重新授权线路组也不能恢复旧凭据。

**共享出口池**用于选择代理访问目标网站的源 IP。客户使用的代理入口地址保持不变。单出口节点可以直接沿用本机默认。用 `proxy` 角色登录 EdgeConsole 的“代理出口”管理池和查看回执。开发账号为 `proxy@example.test`，使用 `staff-password` 和员工 MFA。每台机器可在多个池中登记各自的 IPv4、IPv6 或双栈源地址，选择一个池应用到整机的代理配置。启用前按[节点部署手册](deploy/edge-node.README.md)在本机授权地址。变更会触发已有代理配置重新下发，首次订阅发布仍需单独操作。后台按节点回执显示实际状态。独占 IP、每用户选池和按线路负载自动切换仍待实现。

**多节点额度**由 MariaDB 按项目和 UTC 月份预留。节点停止使用到期额度后，先保存末批用量，再经 EdgeNode 上报余量。只有数据库确认授权到期、批次连续且账面余量与节点一致后，才允许重新分配。未收到归还消息、计量有缺口或数值不符时继续保留原额度。进程重启后会重传已经落盘的批次。重启前未能封账的授权不自动归还，仍需对账。

### CDN

客户创建站点、验证域名、配置源站，并可自助发布、回滚和提交预热。配置会合并到每个已放置节点的机器快照中，不影响其他站点。运营人员可以查看副本、WAF、证书、统计、区域和回执状态。各节点独立维护缓存，运行中的 API 副本会根据健康节点自动维护多区域 DNS 地址记录，跨节点缓存同步仍待实现。

- **请求处理**支持 HTTPS、HTTP/2、结构化 WAF、内存与磁盘缓存、按路径或前缀清理。每站可配置 1 至 8 个固定 IP 源站，按权重选源，支持健康探测和故障切换。
- **预热**只向尚未完成任务的副本发送路径。Rust 工作进程通过各已发布域名的 HTTPS 入口填充缓存，再请求一次确认命中。预热覆盖匿名 `Accept: */*` 且无 User-Agent 的请求。其他请求头组合可能使用不同缓存键。内部预热不计入客户交付量和访问日志。
- **证书与 DNS**支持 Cloudflare、DNSPod、Bunny DNS、RFC 2136 和单主机名 ACME DNS-01 签发与续签。DNSPod 使用 `login_token`，Bunny 使用 `AccessKey`，两个令牌都只在加密凭据中保存。配置快照可单独启用自动续期。公网 DNS 和外部 CA 尚未实测。`EDGE_ACME_DIRECTORY` 默认指向正式 CA，联调时请显式指定测试 CA 的目录 URL。
- **多区域调度**为已验证域名托管 A 和 AAAA 记录，只纳入当前发布已确认、租约有效、控制会话存活且 CDN 工作进程最近报告就绪的节点地址。配置、健康变化和手动核对都会按去重摘要更新 DNS，多个 API 副本通过数据库锁串行执行。停用时清理两类记录，失败后由后台继续重试。可选 GeoDNS 规则把站点的故障域映射到 DNSPod 线路或 Bunny 经纬度。DNSPod 保留默认线路，Bunny 按地址族使用健康位置，无可用位置时回退到健康地址集合。具体命中效果需要在真实服务商和递归解析器上验证。
- **用量**按站点记录请求数、交付字节和带宽样本。计量数据可查询，正式账单结算仍待接入。
- **访问日志**由 Rust 工作进程记录真实请求方法、路径、状态码、缓存命中、交付量和耗时，先经 `fsync` 批次落盘，再由 EdgeNode 和 EdgeAPI 按机器历史发布版本逐层校验、去重入库。客户和运营界面读取这些流量记录，控制面审计日志不再混入查询结果。

日志只记录路径，排除查询串和片段。每批最多 512 条，崩溃前尚未落盘的记录和队列满时的新记录可能丢失。访问日志的保留期限、导出和跨区域汇聚仍待实现。

### 运营网络

[BuyVM 与 DartNode 联合验收](docs/live-routing-2026-12-29.md)覆盖 IPv6 上游、双端 WireGuard、iBGP、BFD、实际 FIB、控制进程切换与滚动升级。

网络管理员授权前缀、预览计划，经两名独立审核人批准后发布。WireGuard 要求同一组相连计划在一个数据库事务中发布，避免只更新一端。双端回滚会生成新草案，重新绑定并审批。多链路需要重新构建完整计划，当前双端回滚入口会拒绝截断其他链路。`edge-router` 检查配置并协调 BIRD 重载。只有显式列入 `export_prefixes` 的前缀才可向邻居宣告，内核路由安装策略支持 `full`、`filtered`、`default` 和 `none`。WireGuard 只随获批的 BGP 骨干链路启用，无需单独的管理隧道。

计划可显式启用 ECMP、限制每条路由的等价下一跳数，并指定最多四个字面地址的 RPKI RTR 缓存。节点读取 Linux 实际安装的 BIRD FIB 数量与多路径路由数，和 BIRD 导出计数对账。不一致时报告未就绪。隔离测试已验证真实 RTR ROA 入表、无效 origin 拒绝、两个下一跳的 Linux ECMP 路由和实际内核 FIB。本轮向隔离 BIRD 注入 100 万条合成 IPv4 前缀，18.599 秒后 Linux FIB 达到 100 万条，接收端 BIRD RSS 为 104 MiB。这个结果只描述本机该次测试，真实上游的路径属性、双栈规模和更新压力需要单独测量。

隔离双节点测试已从员工双人审批走到加密制品下发、两台 EdgeNode 交回真实执行结果、内核 WireGuard 上的 IPv4 iBGP、跨前缀 TCP、API 故障切换和 BFD 撤路。双栈 eBGP 在独立的协议测试中验证。普通 `make smoke` 的回滚用例仍使用模拟回执。真实上游的完整双栈全表和 ECMP 性能仍需单独验收。

### 商品与定价

正式环境通过 `edge-api create-staff --role catalog` 授予商品管理权限。商品管理员可以创建草稿、保存新的价格与权益组合、上架、下架和重新上架历史版本。支持人民币月价及订阅代理、HTTP / SOCKS5、CDN 三类权益，每个套餐最多各一项。定价按分入库。发布只面向全局新购，节点、线路和站点仍需单独配置。

上架新版或下架会令未下单的旧版新购报价失效。已下单的订单仍按快照支付，存量有效合同按原版本续费。地区专价、其他周期和库存控制尚未接入。开发环境商品管理员为 `catalog@example.test`，使用 `staff-password` 和员工邮箱验证码。

### 支付与运营

客户可选 Stripe 托管结账。支付渠道通过 `file:` 引用服务账号私有配置和密钥。API 验证回调签名、时间窗、订单、金额和渠道交易号后入账，重复回调不会重复履约。客户可申请部分或全额退款，财务审核后通过原渠道提交。处理中退款会保留可退额度，再次核实时按退款编号查询。自动续费和等待渠道确认的超时支付在两站显示为“等待支付确认”，客户不能再开一笔结账。财务控制台可以按渠道核对净额并记录差异。

项目具备财务权限的客户成员可以取消尚未付款且没有进行中外部支付请求的新购订单。取消会填写原因并保留审计记录，同时让本地模拟支付尝试失效。已付款订单须走退款流程。进行中的 Stripe 支付或自动续费订单须等待渠道结果或完成对账，不能直接取消，避免外部仍扣款。取消后该订单无法再发起支付，也不会创建合同或权益。

手动和自动续费都延长原合同。当前只支持人民币月付续费。客户在门户提交 Stripe `pm_` 支付方式引用，确认本合同的月价为每期扣款上限。后台按授权与账期创建唯一订单，通常在到期前三天处理。实收金额与订单不符的 PaymentIntent 留待核对。全额退回续费订单时扣回本次实际增加的时长，退回原始订单时撤销对应权益，两者均会停止自动扣款。旧续费单缺少时长记录时须先人工核对。当前使用本地测试渠道验证，正式的支付方式绑定、追加验证、异常单处理和商户联调仍待完成。

客户可创建项目工单，客户和客服均可查询、回复和关闭工单。开发账号 `support@example.test` 使用 `staff-password` 中的临时密码和员工 MFA 流程。正式环境通过 `edge-api create-staff --role support` 创建客服身份。客服还可发布公告、维护公开知识库和向指定客户发送站内信。公告和知识库支持立即修订，旧版本随修订撤回并保留在员工记录中。三类内容均支持定时发布、过期隐藏和手动撤回。客户收到的工单回复提醒不含工单正文，可自行关闭。已读回执按客户和内容版本保存。业务邮件、外部消息渠道、营销和完整的运营后台仍待实现。

## 自动化验收

使用 Python 3.11+，在仓库根目录创建虚拟环境。仅运行 `make check` 时无需启动数据库或安装前端依赖。

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
make check
```

**首次联调推荐运行 `make smoke`。** 沿用快速启动中的两个网站依赖和 `TEST_DB_SOCKET`，无需保持 `make dev` 运行。测试会注册真实节点，强制停止一个完整的 EdgeAPI 副本，验证网站会话、订单接续和节点重连，并通过 HTTP、SOCKS5 和 VLESS 访问本地目标。

| 命令 | 验证范围 | 额外条件 |
| --- | --- | --- |
| `make check` | HTTP 路由与 OpenAPI、状态图、模型、Protobuf、Go vet 和单元测试 | Go 与上述 Python 环境 |
| `make test` | Go 竞态检测 | CGO 和 C 编译器 |
| `make schema` | 空库建表、唯一键、外键和检查约束 | 隔离 MariaDB 测试实例 |
| `make integration` | `schema`、`smoke` 和 API 数据库竞态测试 | 快速启动环境、测试库 root 权限、CGO |
| `make replica-smoke` | 两个持久副本、TLS 邮件、跨副本注册与 MFA、并发找回、改密通知、会话撤销和恢复、设备重连 | 两站依赖、OpenSSL、隔离 MariaDB 测试实例的 root 权限 |
| `make ingress-smoke` | 两站经真实 HAProxy 分流、后端接连退出、数据库中断与恢复 | 同上，另需 HAProxy |
| `make database-restart-smoke` | 独立 TLS 数据库只读、停机与重启，两站和节点恢复 | 两站依赖、OpenSSL、完整 MariaDB 安装。自行创建临时实例 |
| `make database-failover-smoke` | 两个 MariaDB 进程经 TLS 复制，旧库停写、追平、提升备库，API 和 EdgeNode 持续运行 | 同上，自建两套隔离实例 |
| `make node-restart-smoke` | 同时强停节点和 API，验证回执在入库前重发、入库后去重 | `replica-smoke` 环境 |
| `make restore-smoke` | 跨库导入、吊销与注销保留、原设备完成排队任务 | `replica-smoke` 环境和 mariadb-dump |
| `make api-bundle-smoke` | 构建、解压、校验清单和模板，启动包内两套服务 | `replica-smoke` 环境、Python 3.11.4+ 和 sha256sum |
| `make node-bundle-smoke` | 构建独立 EdgeNode 包，校验清单、权限、安装升级脚本和 systemd 单元 | Go、Python 3.11+、systemd-analyze |
| `make release-scripts-smoke` | 执行包内安装和升级脚本，模拟 systemd 和就绪响应，检查目录权限与失败回退 | 两站构建环境、Bash、GNU coreutils、flock |
| `make backup-smoke` | 验证增量迁移、私有逻辑备份、SHA-256 清单和空库恢复 | 隔离 MariaDB、`TEST_DB_SOCKET`、mariadb 客户端 |
| `make key-rotation-smoke` | 两个运行副本对 web、control 和重叠机器 CA 执行 stage、观察校验、commit、热切换和 retire | 隔离 MariaDB、`TEST_DB_SOCKET`、mariadb 客户端、OpenSSL |
| `make proxy-egress-integration` | 在两套网络命名空间中验证 IPv4、IPv6 的指定源地址和 HTTP CONNECT、SOCKS5 UDP、VLESS TCP/UDP 的双向收发 | Linux、iproute2、unshare、Python 3 和创建网络命名空间的权限 |
| `make routing-full-table` | 在隔离网络中以可配置条数测试 BIRD RIB、Linux FIB、收敛时间和进程 RSS | BIRD 2、`birdc`、iproute2、util-linux；默认 100 万条 |
| `make browser` | 客户下单、员工二次验证、节点接入等浏览器操作 | 先执行 `npm --prefix tests/browser ci`，用 `CHROME_PATH` 指定 Chromium |
| `make portal-steering-smoke` | 在浏览器中验证 DNSPod 和 Bunny 的凭据录入、区域规则、移动端布局及停用清理 | 使用本地模拟接口，依赖门户和浏览器测试包，通过 `CHROME_PATH` 指定 Chromium |
| `make cdn-check` | Rust 格式、Clippy 和单元测试 | Rust / Cargo 1.93+ 及 [CDN 构建依赖](apps/cdn/README.md) |
| `make cdn-smoke` | 真实 Rust 进程、HTTPS 回源、缓存、WAF、清理、预热、用量和访问日志回传 | `smoke` 环境、CDN 构建依赖、支持 HTTP/2 的 curl |
| `make routing-delivery-smoke` | 真实双端路由审批、发布、回执、WireGuard 上的 iBGP、转发、API 接管与 BFD 撤路 | `replica-smoke` 环境和下方隔离网络条件 |
| `make routing-integration` | BIRD 配置、双栈 eBGP、BFD 撤路和内核 WireGuard | 仅限隔离实验环境，需要网络命名空间权限、BIRD 2、birdc、iproute2 和 util-linux |

## 代码与文档

仓库通过 [Go workspace](go.work) 管理 API、节点、代理和共享契约。CDN 使用 Cargo，两个网站分别使用 npm。生成的 Go 代码已随仓库提交，首次构建无需手动生成。

| 任务 | 主要代码与资料 |
| --- | --- |
| 理解产品和部署边界 | [目标架构](docs/architecture.md) · [部署与恢复](deploy/README.md) · [实施顺序](docs/spec/implementation.md) · [2026-12-29 审查记录](docs/review-2026-12-29.md) · [2026-12-28 审查记录](docs/review-2026-12-28.md) |
| 修改客户站或员工站 | [EdgePortal](apps/portal/README.md) · [EdgeConsole](apps/console/README.md) · [共享组件](packages/ui/README.md) |
| 开发业务接口 | [EdgeAPI](apps/api/internal) · [OpenAPI](contracts/http/openapi.json) · [工程规范](docs/spec/standards.md) |
| 修改数据模型 | [模型字典](docs/models/README.md) · [建表 SQL](db/schema.sql) · [字段词典](db/fields.tsv) · [状态转换](apps/api/internal/lifecycle/states.json) |
| 接入机器或工作进程 | [EdgeNode](apps/node/internal/agent) · [本地运行与验收](docs/development.md) · [控制流](contracts/proto/control.proto) · [本机通信](contracts/proto/local.proto) · [授权](contracts/proto/access.proto) · [配置制品](contracts/proto/artifact.proto) |
| 维护代理 | [EdgeProxy](apps/proxy) · [代理设计](docs/spec/proxy.md) · [协议评估](docs/reference/protocol-security-review.md) · [第三方声明](apps/proxy/THIRD_PARTY_NOTICES.md) |
| 维护 CDN | [运行手册](apps/cdn/README.md) · [引擎设计](docs/spec/cdn.md) · [OpenFlare 对照](docs/spec/cdn-openflare.md) |
| 维护运营网络 | [计划与审批](apps/api/internal/routing) · [路由执行与隔离测试](apps/node/internal/routing) |
| 追溯 Xboard 需求 | [路由映射](docs/reference/xboard-routes.csv) · [设置映射](docs/reference/xboard-settings.csv) |

数据库 v1 基线已锁定，后续结构变更需要新增版本化迁移并运行 `make generate`。修改 `contracts/proto` 后运行 `make proto`，再用 `make check` 校验。运行 `make docs` 可生成离线手册 `dist/edge-platform.html`。
