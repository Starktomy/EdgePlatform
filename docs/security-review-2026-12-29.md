# EdgePlatform 上线前安全审查 · 2026-12-29

**结论为暂缓全量上线。** 本轮从 `b29e023` 审查至 `4159874`。CDN 私网回源问题成立，已经修复并通过隔离回归。未发现客户能够绕过节点的显式地址和端口许可表。代码检查和测试不能判定旧环境是否发生过滥用。

本轮没有部署到生产机、变更上游凭据、重启生产 BIRD、创建 Tag 或发布 Release。候选代码与在线版本需分开核对。各模块可以分别验收，未验收的支付、DNS 写入、ACME、代理公网出口及路由发布保持关闭。

## 1. 上线决策

| 范围 | 上线前需要完成 | 验收证据 |
| --- | --- | --- |
| 全平台 | 备份并在隔离空库恢复。排空旧副本，迁移到 `019`，部署同一批次的 EdgeAPI、EdgeNode 和相关工作进程 | 校验制品来源和摘要，所有副本双站就绪，原会话权限、注销、设备撤销和新回执均符合预期 |
| CDN | 清点主备源站、旧快照、节点许可表、本机地址和实际出口路由。要求公网固定 IP，移除不合规条目后重新发布 | 每个节点返回对应版本的验证回执，逐站核对缓存、回源、证书及调度。确保没有 `cdn_origin_blocked` |
| 运营网络 | 通过安全通道协调两家上游轮换已在历史沟通中出现的会话口令。单独处理 BuyVM IPv6 上游异常 | 确认预期邻居持续 Established，核对收发前缀、RPKI、FIB 以及 BFD 和隧道状态 |
| 代理 | 核准双栈出口、防火墙、源地址和流量策略。以实际客户端验证要销售的线路 | 核对连接、额度、断线、撤权和跨节点重连。未验证的协议组合先不售卖 |
| 商业及第三方 | 按项目隔离 DNS 凭据，使用真实供应商的测试区、预发布 CA 和支付测试商户验收 | 验证证书续期、DNS 撤回、签名回调、退款及对账，核对真实 SMTP 投递 |
| 高可用 | 在目标主机和网络演练入口切换、单写主库隔离及恢复 | 记录恢复时间和数据恢复点。当前本地演练只覆盖同机独立进程和受控主备切换 |

## 2. CDN 回源与 SSRF

**风险等级为高，取决于节点许可配置。** 原站点输入允许回环或私有 IP。原有工作进程要求运营方用 `--allow-origin` 指定实际目标，发布时也使用数字地址。如果把敏感服务的地址和端口加入许可表，客户配置的主源、备源及相关回源请求就有机会从节点访问该服务。既有许可表缩小了暴露范围。未对真实内网、云元数据地址或客户源站进行主动探测。

| 环节 | 修复后行为 | 代码 |
| --- | --- | --- |
| 创建、编辑和发布 | 每站 1 至 8 个固定公网 IP，校验端口、权重、主机名和 HTTPS 的 SNI。排除监听地址，不受端口区别影响 | [站点输入](../apps/api/internal/cdn/service.go) · [发布编译](../apps/api/internal/cdn/releases.go) |
| 跨语言策略 | Go 和 Rust 读取同一份排除表。拒绝回环、私网、共享地址、链路本地、特殊用途、文档网段、IPv4 映射、转换地址和作用域标识。IPv6 只接受 `2000::/3` 内合规地址 | [地址表](../contracts/netpolicy/excluded.cidr) · [Go 实现](../contracts/netpolicy/public.go) · [Rust 实现](../apps/cdn/src/origin.rs) |
| 快照和重放 | 逐项复核旧版单源字段和所有备源。下发前隔离违规快照，取件再次校验，迟到回执不能使其重新生效。处理其他模块的控制会话继续运行 | [协议约束](../contracts/policy/origins.go) · [下发与回执](../apps/api/internal/machinestream/cdn.go) · [节点复核](../apps/node/internal/agent/proxy_worker.go) |
| 进程启动与冷恢复 | 即使手工放行，非法目标也会使工作进程拒绝启动。加载快照时排除当时本机所有接口地址，恢复时再次检查 | [启动参数](../apps/cdn/src/main.rs) · [快照验证](../apps/cdn/src/snapshot.rs) |
| 请求、探测和切换 | Pingora 连接批准的数字地址，Host 与 SNI 不参与拨号解析。HTTPS 校验证书及主机名。健康检查使用相同的已批准目标。回源响应重定向不会被节点自动追随 | [请求处理](../apps/cdn/src/proxy.rs) · [健康检查](../apps/cdn/src/health.rs) |
| 续期与调度 | 只有已经验证且允许自动续期的有效快照可以生成过滤后的后继版本。移除违规站点，重新核实其余站点的合同、域名和证书。调度排除不合规的完整副本 | [续期](../apps/api/internal/cdn/leases.go) · [调度](../apps/api/internal/cdn/steering.go) |

修复提交为 `fb43c39`、`40a37cd` 和 `0fd1e51`。策略参考 [OWASP SSRF 防护指南](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)、[IANA IPv4 特殊地址表](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)、[IANA IPv6 特殊地址表](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml)和 [Azure 平台虚拟地址说明](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16)。项目选择了较保守的公网子集。

### 运营方仍需控制的边界

- 许可范围按节点的 IP 和端口划分。不同租户共用同一地址时，客户选择的 Host 和 SNI 可能指向其他虚拟主机。避免用节点源地址作为唯一授权条件。不同信任级别使用独立节点池，源站应自行验证访问权限。
- 公网 IP 可能通过 NAT、策略路由或隧道进入管理网络。防火墙需限制最终出口，覆盖 IPv4 和 IPv6，并排除节点管理服务与云平台保留地址。增删接口、VIP 或路由后重新加载配置并复测。
- 公网 HTTP 回源仍允许明文。承载登录、会话或个人数据的站点应使用 HTTPS 并匹配证书。旧进程的内存快照可能在租约内继续工作，应先收紧出口，再升级并核实新版本。
- 复查旧快照及回源记录时，重点核对许可表修改、异常 Host、主备切换、探测和预热。发现敏感服务曾被放行时，保留受控日志，核查访问及凭据使用，按影响范围轮换。避免把认证头、订阅链接或私钥写入审查材料。

## 3. 其余发现与修复

等级按本系统中的权限条件和影响范围评估。加固项未确认存在可直接利用的攻击链。

| 优先级 | 发现与影响 | 处理及证据 |
| --- | --- | --- |
| 高 | 路由发布曾可能沿用已失去权限的审核票，影响 BGP 和 WireGuard 单端与双端变更 | `15804cd` 在发布事务中按计划摘要重核两名不同且非作者的有效全局网络审核人。撤权、停用、过期即失效，原始票据保留供审计。[审批逻辑](../apps/api/internal/routing/changes.go) |
| 高 | 旧代理依赖命中解压内存耗尽与异常退出公告。静态可达性无法证明外部请求能直接触发 | `709d9d7` 升级 brotli、compress 和 chi，复扫通过。[依赖版本](../apps/proxy/go.mod) · [GO-2026-6888](https://pkg.go.dev/vuln/GO-2026-6888) · [GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865) |
| 中 | 多副本之间缺少同一邮箱的共享请求计数，可能放大登录尝试及邮件发送 | `6cc572d` 以数据库时间计 60 秒，按受众每邮箱 10 次登录、按用途 4 次验证邮件、6 次密码确认。未知账号同样计数，找回密码另有限制。[实现](../apps/api/internal/identity/budget.go) · [迁移 019](../apps/api/internal/migrations/sql/019_auth_request_budgets.sql) |
| 中 | RFC 2136 地址和 ACME 动态端点需要在出站时复核 | `d86e4e8` 将 DNS 更新限制到非本机公网 IP 的 53 端口，ACME 对每个请求要求 HTTPS、拒绝重定向并限制响应为 4 MiB。CA 目录仍需由可信运营人员配置。[DNS](../apps/api/internal/cdn/dns.go) · [ACME](../apps/api/internal/cdn/acme.go) |
| 中 | 支付网关跳转和不安全返回地址可能造成凭据或结账流程暴露 | `4e8fb06` 禁止带凭据的 Stripe 客户端跟随跳转，拒绝 URL 用户信息，生产 HTTPS 网关要求安全的结账与返回地址。[支付适配器](../apps/api/internal/commerce/stripe.go) |
| 中 | 旧代理目录中的非本机、无 TLS 的 VLESS 或 VMess 入口可能进入订阅。可选 REALITY 握手有独立拨号器 | `bb3e6d9` 在创建、编译、就绪计算和输出处复核字面回环地址。`e500a9a` 将可选握手限制到匹配的 DNS 名和 443 端口，并强制使用受控公网出口。默认包未启用 `with_utls`，不将 REALITY 计为已验收能力。[订阅](../apps/api/internal/subscription/render.go) · [握手](../apps/proxy/internal/singbox/build_helpers.go) |
| 中 | 正向代理和 sing-box 在传输尚未记账时可能提前归还余额。全量回归曾观察到双向计量只记录一侧 | `4159874` 先禁止新的额度扣减，待在途传输记录实际字节、退还未用部分后，再生成结算凭证。修复短写重复退回速率额度。[额度](../apps/proxy/internal/limits/quota.go) · [阻塞短写测试](../apps/proxy/internal/worker/returns_test.go) |
| 加固 | 同机工作进程可见过多控制或相邻状态文件 | `02d95d2` 用 systemd 挂载命名空间缩小直接可见目录，BIRD 只读配置，路由进程保持必要写权限。进程仍共享 Unix UID，不能视为互不信任进程之间的强隔离。[部署边界](../deploy/edge-node.README.md) · [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) |
| 加固 | 浏览器 HTTPS 策略、表单目标和写接口媒体类型不够一致 | `c59c5c4` 生产站点对匹配 Host 的 TLS 请求设置 1 天 HSTS，不扩展到子域。CSP 限制表单为同源。POST、PUT、PATCH 要求单一 JSON 类型。[HTTP 层](../apps/api/internal/httpapi/http.go) · [OWASP HSTS](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html) |

## 4. 审查与验证记录

本轮覆盖源码、配置模板、依赖、Git 历史、隔离数据库、Linux 网络命名空间及两台已授权路由主机的只读状态。测试环境为 Linux amd64、Go 1.27.5、Rust 1.93.1、MariaDB 11.8.6。本轮没有开展生产攻击测试、调取客户数据、对公网进行容量压测或完整复核每条生产防火墙规则。

| 边界 | 已通过的验证 |
| --- | --- |
| 合同、身份与租户 | `make check docs schema`，设置各模块隔离数据库 socket。核对严格 JSON、门户与后台隔离、CSRF、挑战一次性消费、重置密码、注销、权限撤销、幂等和账本。全 API、节点控制、共享策略与代理限额、sing-box、工作进程的 Go 竞态测试通过 |
| 客户站与员工站 | 在断开外网的 Chromium 环境中完成桌面和移动端回归。覆盖找回密码、撤销会话、员工 MFA、公告与私信、节点注册与撤销、套餐、订阅轮换、账号代理、出口池及退款。支付使用沙箱和模拟 Stripe 响应 |
| CDN 数据面 | `make cdn-check cdn-smoke`，Rust 格式、Clippy 和 36 项测试通过。隔离拓扑用断开外网的两个网络命名空间，无默认路由。验证拒绝回环、私网、链路本地和本机许可项、TLS、HTTP/2、双站缓存隔离、切源、WAF、预热、清理、计量、租约及冷恢复。综合验收覆盖 189 个 HTTP 操作 |
| 节点与代理 | 验证机器证书注册续期、撤销、会话代次、分发摘要、回执去重、断线续传和控制进程丢失。执行 `make proxy-egress-integration` 验证 IPv4、IPv6 和 TCP、UDP。额度归还与部分写入测试连续 12 轮通过 |
| 运营网络 | `make routing-integration routing-delivery-smoke` 覆盖双端审批拒绝与发布、BIRD、内核 WireGuard、RPKI、双栈、ECMP、BFD 撤路，以及两端控制进程分别停机期间的业务连通。百万路由容量用例本轮未运行 |
| 运行隔离 | `bash tests/worker_isolation.sh` 在临时 systemd 单元中验证四个工作进程的状态目录可见性和写权限。测试使用临时目录，没有替换在线单元 |
| 副本与恢复 | `make ingress-smoke replica-smoke node-restart-smoke database-restart-smoke database-failover-smoke backup-smoke restore-smoke key-rotation-smoke` 通过。覆盖 HAProxy 前后端 TLS、伪造来源头覆盖、数据库只读与重启、错误写库身份拒绝、两库受控切换、恢复后的设备撤销和新探测、密钥轮换 |
| 构建与安装 | `4159874` 的 [GitHub CI](https://github.com/Starktomy/EdgePlatform/actions/runs/52509825714) 五项全部通过，包含 amd64、arm64 的原生安装包和 EdgeAPI 镜像。下载并核对四个安装包的内外摘要、ELF 架构与权限。用 amd64 包中的 `edge-cdn` 重跑隔离回归，189 个 HTTP 操作通过。arm64 只核验了构建产物，未做现场安装 |
| 签名升级与回退 | 在本地临时目录运行 `tests/node_bundle_smoke.py`、`tests/api_bundle_smoke.py` 和 `tests/release_scripts_smoke.sh`。覆盖签名验收，拒绝过期、错误架构、组件不匹配、篡改和重放，验证控制器升级、失败回退及工作进程连续性 |

### 依赖和历史凭据

- Go 以发行配置 `CGO_ENABLED=0` 逐个进入 `apps/api`、`apps/node` 和 `apps/proxy`，用 govulncheck 1.9.0 分别扫描 `./cmd/...` 的符号和包，修复后均未命中。工具报告的漏洞库更新时间是 2026-12-16。正式发布时应复扫最新数据库。
- 两套前端分别运行 `npm audit`，本次报告均为零。Cargo Audit 对锁文件未报告已知漏洞，列出 3 项停止维护提示。[chrono 0.4.46](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)、[derivative 2.2.0](https://rustsec.org/advisories/RUSTSEC-2024-0388.html) 和经 serde_yaml 引入的 [unsafe-libyaml 0.2.11](https://rustsec.org/advisories/RUSTSEC-2024-0449.html) 均来自 pingora-core 0.9.1。跟踪上游变更，升级后重跑缓存、TLS 和跨版本快照测试。
- Gitleaks 8.30.1 以完整脱敏模式检查截至代码提交的 240 个本地可达提交。8 条规则命中全部位于 Stripe、DNS 和调度测试文件，逐条确认是测试数据。扫描范围不包含外部聊天、构建平台密钥、服务器备份和独立仓库。
- 自动更新采用固定公钥、组件、架构、通道、到期时间和递增序号检查。保留签名密钥与设备 CA 的独立保管，首次安装通过独立可信渠道核验摘要。详见[签名升级手册](../deploy/updates.md)。

### 真机复核

北京时间 2026-12-29 19:26，通过校验过主机指纹的 SSH 会话只读确认。两台主机均运行 `4e2f332`，管理、路由与 BIRD 三个服务独立运行，CDN 及代理均未运行。节点状态目录权限为 `0700`，机器状态、BIRD 配置和路由工作进程套接字为 `0600`，BIRD 控制套接字为 `0660`。

| 主机 | 节点间与验证状态 | IPv6 运营商会话 |
| --- | --- | --- |
| BuyVM | 隧道 iBGP 和 RPKI 已建立，BFD 为 Up，有近期 WireGuard 握手 | 本次为 Active，较早为 Connect，仍未建立 |
| DartNode | 隧道 iBGP 和 RPKI 已建立，BFD 为 Up，有近期 WireGuard 握手 | Established |

当前证据无法确定 BuyVM 异常原因。由服务商和本方共同核对会话、认证参数与回程，恢复后复核实际收发前缀和外部可达性。另见[历史联合验收](live-routing-2026-12-29.md)。两台主机均未验证本批制品的现场运行效果。

## 5. 升级与回退清单

1. 固定待安装的提交、制品和可信摘要，核对主机架构及系统依赖。将管理员站点置于受限入口，确认前端覆盖来源头，后端只信任明确列出的入口地址。限制连接、请求总量及订阅接口访问频率，日志对 `/s/{token}`、邮件验证码、认证头、Cookie 和支付内容脱敏。
2. 受控清点各站点的历史源站与待发布版本，按[排除表](../contracts/netpolicy/excluded.cidr)检查 IPv4 与 IPv6，并逐节点核对 `cdn.env` 中的 `--allow-origin`、监听地址和实际接口。清理前保留审计记录。不要直接改写数据库中的不可变快照。旧版本无法通过检查时，在控制台修正并重新发布。
3. 暂停自动升级和外部写任务。备份数据库、CA、Web 与控制主密钥、签名验证材料及节点状态。隔离恢复环境与真实外部服务，完成一次空库恢复。数据库迁移账号仅用于迁移，应用账号仅保留运行所需权限。
4. 排空旧 API 副本，使用候选版本执行一次 [MariaDB 迁移](../deploy/README.md#初始化-mariadb)。核对版本 `019` 和结构摘要，启动对等副本。确认门户和后台的 `/readyz` 均返回 200，验证 MFA、注销、设备证书、故障切换及新回执。
5. 按[节点升级手册](../deploy/edge-node.README.md)逐台执行完整升级。仅升级控制器无法带入本次工作进程和单元变更。EdgeNode 重启保持 BIRD 独立运行。已运行 BIRD 的新挂载限制需在下次计划维护重启后才会生效。上线前按实际主机角色验证监听端口、密钥权限、健康报告和出口限制。
6. 发生失效回执、流量异常、权限异常或错误写库时，先摘除对应入口并停止相关写入。保留已生效的出口隔离，避免恢复可访问私网的旧源站。按兼容性回退程序和单元。旧程序拒绝新库结构时，使用独立恢复库和匹配密钥，核对恢复点之后的交易、授权与撤销后再恢复流量。切勿在原库直接删除迁移记录。
