# 本地运行与验收

`make dev` 启动一个完整的 EdgeAPI 进程，提供客户和员工两个 HTTPS 网站、设备 gRPC 及后台任务。`make dev-ha` 额外提供本地故障演练，两个完整副本由一个测试父进程启动。父进程准备数据和监听端口，随后只管理子进程生命周期。两个副本分别处理请求、设备连接和任务，共用一套临时 MariaDB、设备 CA 和应用密钥。退出会清理本次数据。

长期运行的部署使用 `edge-api serve`。请按[对等副本部署与恢复](../deploy/README.md)准备持久数据库、独立证书和邮件中继。

## 运行

使用 Linux、Go 1.27.5、Node.js 22.12+、npm、Bash、GNU Make、OpenSSL 和隔离的 MariaDB 测试实例。本轮实测数据库版本为 MariaDB 11.8.6。只使用本地 Unix socket。数据库账号需要有创建和删除测试库的权限，默认使用 socket 认证的 root。不要使用业务数据库、真实密码或真实邮箱。

在仓库根运行以下命令。将示例路径改为本机测试实例的 socket。MariaDB 客户端不在 PATH 中时用 `MARIADB_BIN` 指定其绝对路径。

~~~bash
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
npm --prefix apps/portal ci
npm --prefix apps/console ci
make dev
~~~

两个启动目标都会构建网站。已有两个 `dist` 目录且前端未变时，可运行 `bash tools/dev.sh` 或 `bash tools/dev.sh dev-ha` 跳过前端构建。开发证书为当天生成的自签证书。服务仅监听 IPv4 回环地址。浏览器需要识别这次启动的证书。

| 入口 | 默认地址 | 端口变量 | 用途 |
| --- | --- | --- | --- |
| EdgePortal | https://localhost:28443 | `EDGE_PORTAL_PORT` | 注册、报价、模拟付款与项目权益 |
| EdgeConsole | https://127.0.0.1:29443 | `EDGE_CONSOLE_PORT` | 员工二次验证、平台查账与设备管理 |
| 设备控制 | 每个副本各占用 127.0.0.1 的一个随机端口 | `EDGE_CONTROL_PORT_1`，双副本另有 `EDGE_CONTROL_PORT_2` | 注册、续签与双向控制流 |

两个站点使用不同主机名，Cookie 不互通。请按启动日志中的完整主机名访问。可设置端口变量为 `0` 自动选择空闲端口。每个入口都有独立的路由表、会话受众、验证码和游标签名密钥。默认每次开发启动生成一份临时密钥。同一次 `make dev-ha` 中，两个副本继承同一对 HTTPS 监听端口并按相同受众派生密钥，连接可由任意副本处理。设备连接使用各自的 gRPC 地址。

## 手工验收

1. 在启动日志的 `Local test files` 后找到本次私有临时目录。它包含 `cert.pem`、`staff-password`、`machine-password`、临时 CA 私钥和代替邮件投递的 `mailbox.jsonl`。不要上传或转发这个目录。程序不会向外部发送邮件。
2. 在客户站选择“注册新账户”。输入测试邮箱，设置至少 12 个 Unicode 字符且不超过 72 个 UTF-8 字节的密码。点击“获取验证码”。从临时信箱读取对应邮箱最新的 `register` 验证码，完成注册并登录。
3. 选中自动生成的个人组织和默认项目，选择套餐和数量，获取报价并确认下单。刷新后订单仍为待付款。示例月价为订阅代理 29 元、HTTP / SOCKS5 代理 49 元、CDN 69 元。它们只是开发测试数据。
4. 点击订单记录中的“去支付”，选择“本地模拟支付”，核对金额后点击“确认模拟付款”。订单完成后核对合同、项目权益和交易流水。核对凭据为订单编号与合同编号。刷新页面后数据应当保留。模拟支付不会操作真实账户。
5. 在员工站用 `finance@example.test` 和本次 `staff-password` 登录。使用信箱中 `staff_mfa` 对应的验证码。核对客户和员工界面的订单号、金额、状态及入账时间。两站分别退出后刷新，均应要求重新登录。
6. 验证网络审批时，使用 `superadmin@example.test` 和 `staff-password` 登录。进入「BGP 与 WireGuard → 网络变更审批」，取消一次关闭操作，再确认关闭并刷新。换用 `network@example.test` 确认能直接发布且无权切换审批。用超级管理员恢复双人审批，核对未发布计划重新受限。两名测试审核人为 `reviewer-one@example.test` 与 `reviewer-two@example.test`。
7. 如需验证设备，请先完成下节操作。最后在服务终端执行 Ctrl+C，启动脚本会删除本次 `edge_dev_<随机十六进制串>` 数据库以及临时目录。强制杀死脚本或机器异常退出会绕过清理。请根据本次启动记录核实残留资源，避免批量删除相似名称的数据库。

## 本地接入一个 EdgeNode

在员工站以 `machine@example.test` 登录。使用 `machine-password` 中的临时密码和测试信箱中对应的 `staff_mfa` 验证码。财务账号无权操作设备，设备管理员无权读取账务数据。

1. 填写节点名称与故障域，创建节点。如果要验收正向代理，创建时为该节点启用本地正向代理。一个测试栈可分配给一台节点。
2. 点击“签发令牌”，下载一次性的 `enroll-<节点编号>.token` 文件。界面签发的令牌有效期为 10 分钟，重新签发会使该节点原有的未用令牌失效。服务端仅保存令牌摘要。
3. 在运行 `make dev` 或 `make dev-ha` 的同一台机器打开新终端。设置 `DEV_DIR` 为日志中 `Local test files` 后的目录，`TOKEN` 为下载文件的绝对路径。全部控制地址也可在日志的 `Node endpoints` 后查看。

~~~bash
DEV_DIR=/path/to/edge-dev.XXXXXXXX
TOKEN="/path/to/enroll-<节点编号>.token"
STATE="$(mktemp -d)"
ENDPOINTS="$(cat "$DEV_DIR/control-1.addr")"
if [[ -f "$DEV_DIR/control-2.addr" ]]
then
    ENDPOINTS+=",$(cat "$DEV_DIR/control-2.addr")"
fi
chmod 600 "$TOKEN"
"$DEV_DIR/edge-node" enroll --endpoints "$ENDPOINTS" \
  --ca "$DEV_DIR/machine-ca.pem" --token-file "$TOKEN" --state "$STATE"
~~~

确认命令输出与页面一致的节点编号后删除本次下载的令牌。如果注册请求发出后响应丢失，在令牌有效期内使用同一状态目录、令牌、CA 重试。不要把新的令牌覆盖到上一次未完成的注册中。

~~~bash
"$DEV_DIR/edge-node" run --state "$STATE"
~~~

4. 设备页每 4 秒刷新一次。显示“在线”后点击“链路探测”，核对任务编号、回执编号、会话代次与收到时间。探测只在控制连接内往返一次随机挑战值，不会执行命令或改动转发。已注册但离线的节点可以排队，任务期限为 2 分钟。
5. 可用 Ctrl+C 停止节点，执行 `"$DEV_DIR/edge-node" renew --state "$STATE"` 后重新运行。每个状态目录同时只允许一个节点命令使用。开发证书通常有效 24 小时，到一半时节点自动申请换钥续签，新旧凭据最多重叠 5 分钟。
6. 在页面点击“撤销”并填写原因后确认。节点凭据和租约随即失效，未完成的探测将被取消或标记为失败。撤销后无法续签。停止本次节点进程，清理本次创建的私有状态目录。`state.json` 权限为 0600，其中含私钥和待确认回执。开发服务重启会创建新的库和 CA，原身份不能沿用。

节点主动发起 TLS 1.3 连接，首次注册验证服务端证书、一次性令牌及节点密钥持有证明。续签和控制流要求 mTLS。开发环境每 2 秒心跳一次，租约为 8 秒。连接中断后节点尝试其他控制地址，新会话增加代次，旧会话不能再写入。节点先持久化回执，再发送并等待服务端确认，断线重连时可重发。单副本停止期间节点需等待控制服务恢复。双副本下节点会尝试另一地址，接管后可在员工站重新发起探测。

## 正向代理验收

1. 在控制台为一台新节点启用本地正向代理，再按上一节注册。代理默认入口为 `127.0.0.1:18080` 和 `127.0.0.1:18081`，可在启动前用 `EDGE_FORWARD_HTTP_PORT` 和 `EDGE_FORWARD_SOCKS_PORT` 指定其他端口。
2. 用临时目录启动本地 HTTP 测试目标。通过独立终端启动 `edge-proxy` 和 `edge-node`，使用同一个私有代理状态目录和同一个本机用户。

~~~bash
ORIGIN_DIR="$(mktemp -d)"
printf '%s\n' 'Edge forward proxy check' > "$ORIGIN_DIR/index.html"
python3 -m http.server 18090 --bind 127.0.0.1 --directory "$ORIGIN_DIR"
~~~

~~~bash
PROXY_STATE="$(mktemp -d)"
"$DEV_DIR/edge-proxy" --state "$PROXY_STATE" --allow-target 127.0.0.1:18090 &
PROXY_PID=$!
"$DEV_DIR/edge-node" run --state "$STATE" --proxy-state "$PROXY_STATE"
~~~

3. 客户购买“HTTP / SOCKS5 代理”套餐并完成模拟付款，随后在项目创建账号。保存一次性密码，等待账号显示“可用”。将 `PROXY_USER` 设置为测试用户名，按提示输入密码。若调整过代理端口，以页面显示为准。

~~~bash
curl --noproxy '' --proxy http://127.0.0.1:18080 --proxy-user "$PROXY_USER" http://127.0.0.1:18090/
curl --noproxy '' --proxy socks5://127.0.0.1:18081 --proxy-user "$PROXY_USER" http://127.0.0.1:18090/
~~~

4. 换密后等待新版本显示可用，验证旧密码和既有连接失效。撤销账号会排队下发，节点收到新快照后拒绝原凭据。验收结束后停止节点、用 `kill -TERM "$PROXY_PID"` 停止本次代理进程，再停止本地测试目标并清理临时目录。

EdgeAPI 在数据库内保存每个版本的加密快照和操作编号。同一版本重连后可继续下载和回执。控制端校验设备证书、会话和请求目标，节点校验摘要并通过 Unix socket 调用代理。代理快照有效期为 2 分钟，控制面提前刷新。失联时已有授权保留至快照或权益到期，撤销需要等下发或到期才会在离线节点生效。

## CDN 验收

[CDN 运行手册](../apps/cdn/README.md)提供构建、私有目录、测试证书、开发命令和回源示例。单独构建用 `make cdn`，完整本地链路用 `make cdn-smoke`。普通 `make dev` 不会自动启用 CDN。已注册的机器可通过 `edge-node run --state "$STATE" --cdn-state "$CDN_STATE"` 启用，在同一条控制连接上同时交付代理和 CDN，使用不同的工作进程和目录。

## 可重复测试

使用 Python 3.11.4+ 创建虚拟环境，包验收脚本依赖 `tarfile` 的 `data` 提取过滤器。Go 竞态检测需要 CGO 和 C 编译器。

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
make check test
make integration
~~~

- `make check` 同时校验 Go 路由、OpenAPI 的 `x-implementation: local` 和权限清单中的“本地已实现”标记。当前共有 202 个本地已接入操作。HTTPS 验收也覆盖权限拒绝和无效输入分支。
- `make smoke` 在临时端口启动两站，校验证书并对照 OpenAPI 检查响应，覆盖客户和多个员工角色、跨租户拒绝、6 个并发下单请求、6 个并发付款请求、组合订单履约、合同、权益、交易流水、分页、会话隔离及注销。设备测试启动实际的 EdgeNode，覆盖令牌重签、注册、换钥、离线探测、心跳、撤销和回执。脚本核对进程路径与参数后终止持有会话的完整 EdgeAPI 副本，验证另一副本继续处理原会话、分页、重复付款和新订单，节点重连并完成新探测。
- 同一次验收通过真实的 HTTP 和 SOCKS5 连接检查正向代理。覆盖项目隔离、控制进程重启期间的 SOCKS5 租约、重连后 HTTP 接入、换密后切断旧连接和撤销后拒绝访问。公网出口集成测试额外覆盖 IPv4/IPv6 TCP、SOCKS5 UDP、VLESS TCP/UDP 和指定源地址。
- `make integration` 包含建表与约束检查、`make smoke`、身份、订单、设备证书和控制会话的真实数据库竞态测试。测试通过 `TEST_DB_SOCKET` 连接隔离实例，使用可建库的本地 root。每组测试使用独立的随机库并清理。
- 持久部署测试包括 `make replica-smoke`、`make ingress-smoke`、`make database-restart-smoke`、`make database-failover-smoke`、`make node-restart-smoke`、`make restore-smoke` 和 `make api-bundle-smoke`。各自的环境要求与验证范围见[部署手册](../deploy/README.md)。
- `make routing-integration` 需要 Linux 网络命名空间权限、内核 WireGuard、BIRD 2、birdc、iproute2 和 util-linux。仅在隔离的测试环境执行。测试先检查子进程位于独立且只有回环接口的网络，再验证内核握手、配置重载、双栈 eBGP、BFD 撤路、RPKI RTR 与 ECMP。`make routing-full-table` 单独注入 100 万条合成 IPv4 前缀，检查 BIRD 和 Linux FIB，运行前请预留足够内存。无需真实节点地址或上游口令。
- `make routing-delivery-smoke` 使用相同的隔离网络条件，另需两站依赖、OpenSSL 和隔离的 `TEST_DB_SOCKET`。两个持久 EdgeAPI 副本处理设备注册、变更预览、独立审批和加密发布。两个 EdgeNode 通过各自的本机 socket 调用独立命名空间中的 edge-router 和 BIRD。测试核对真实回执、WireGuard 上的单跳 IPv4 iBGP、内核下一跳和跨前缀 TCP 收发。逐台停止 EdgeNode，在停机期间通过已学习的前缀建立 TCP 连接，重连后核对 BGP、BFD 和内核路由。强停当前 API 后再次验证节点接管和转发，最后暂停远端 BIRD，检查本端在 10 秒内撤掉路由。没有向公网宣告前缀。
- `make node-bundle-smoke` 构建独立 EdgeNode 包，校验清单、权限、摘要和 hardened systemd 单元。EdgeNode 包不包含任何 CA、令牌或节点状态。
- `make backup-smoke` 在两个隔离数据库中运行生产 `backup` 和 `restore` 命令，验证编号迁移、私有输出、清单摘要和空库恢复。测试不会覆盖非空目标。
- `make browser` 可选。使用本地 Chromium 运行客户注册、下单、取消与确认模拟付款、合同与权益展示、会话恢复、员工二次验证和退出。还会以设备管理员身份在页面下载令牌，用它启动实际节点，等待自动刷新后完成探测和撤销。截图写入 `dist/screenshots/`。只在本次回环测试中允许自签证书。

~~~bash
npm --prefix tests/browser ci
CHROME_PATH=/path/to/chromium make browser
~~~

## 已实现的约束

- 注册事务一起创建身份、组织、成员、默认项目和项目所有者。`identities.password_hash` 存放 bcrypt 哈希。邮箱挑战 5 分钟有效，最多 5 次错误尝试，验证成功后不可重放。客户会话有效 24 小时，员工会话有效 8 小时。
- 同源写操作验证 Origin。登录后写操作还要求 CSRF 和幂等键。当前只支持退出本人当前会话，要求 `If-Match: *`。会话令牌只经 Secure、HttpOnly、SameSite=Strict 的主机 Cookie 返回。
- 组织 owner、admin 或 finance 可报价或下单。当前支持人民币新购与按合同月付续费。新购每次合计 1 至 512 份，报价有效期为 15 分钟。服务端根据价格条目计算金额，提交前再次核对上架状态、价格和快照。相同用户和组织重复提交相同键及内容会复用原订单，更换内容会返回冲突。不同键无法重复消费一份报价。
- 客户按组织查询订单，员工须持有平台级 finance 角色。分页默认 25 条，最多 100 条，按订单 ID 递增。游标绑定受众、主体和路径。创建订单、行项目和审计记录同事务提交，订单审计关联创建请求的 `X-Request-ID`。
- 订阅令牌只存 SHA-256 摘要，原始链接在创建或轮换时返回一次。客户端 UUID、密码等由服务主密钥确定性派生。仅在开发环境中，`tools/dev.sh` 可用 `EDGE_CONTROL_SECRET` 设置密钥；未设置时自动生成。持久部署用 `control_secret_file`、`web_secret_file` 两份独立的文件，并通过 `edge-api keys` 分阶段轮换。公开下载入口只输出通过授权、已发布且具有在线健康副本的线路。

## 模拟收款与自动履约

1. 客户端从组织的 `payment-methods` 获取已启用的本地模拟渠道。向订单的 `checkout` 提交 `method_id` 和幂等键，金额、币种及交易结果由服务端生成。用户输入的付款金额或成功状态会被拒绝。只有开发进程的客户回环入口启用模拟支付。Stripe 使用独立渠道配置与签名回调。默认开发库只预置模拟渠道。
2. 同一笔订单复用未过期的付款尝试。有效期为 15 分钟。同一幂等键可在响应丢失后重试。回执若为 `checkout_expired`，用户重新确认后才用新键发起。已入账的订单无法再次付款。
3. 服务按商户、事件编号和渠道交易号去重。入账、两条金额相反的分录、订单转为 `paid`、审计和 `order.paid` 事件同事务提交。借记本地渠道清算科目，贷记递延收入科目。客户流水每笔收款只显示一次。客户余额不变。
4. 后台任务按数据库行锁领取待办，核对订单金额、报价摘要、购买份数、套餐条款和权益明细。改写既有版本会导致核验失败。已付款订单的履约不受后来调价或下架影响。每份新购明细获得一份合同，每个合同按套餐行生成项目权益。有效期从入账时间起算一个自然月，遇到不存在的日期取次月末日。
5. 订单从 `paid` 经 `fulfilling` 进入 `completed`。合同、权益、履约记录、去重记录、审计和事件确认同事务提交。履约失败保留已入账事实，撤销本次履约写入，5 秒后开始重试，最长退避 5 分钟。先修复根因再恢复处理，不应手工重复收款。页面最多自动等待 20 秒，随后仍可刷新查询。

`make integration` 还会验证同一渠道交易被重复通知、并发领取任务、入账冲突回滚、套餐内容被改写、重复消费、项目与账务权限隔离以及月末日期。恢复测试在保留同一临时数据库的前提下重新创建服务对象。正常退出开发脚本会删除临时数据库。

## 开发边界

`make browser` 还验证首次退款响应丢失后的重试、财务审批列表中的金额和对账日期。自动续费弹窗用模拟渠道测试缺少原订单页的情况。MariaDB 集成测试使用本地 HTTP 替身验证 Stripe 下单、回调、自动续费和退款。外部商户环境仍需单独验收。

订单“已完成”表示合同和权益已就绪。代理需要独立的配置发布和节点回执。开发模式仍只放行指定回环 TCP 目标，显式公网出口模式已覆盖双栈 TCP、SOCKS5 UDP 和 VLESS UDP 的隔离测试。CDN 支持站点、放置、发布、到期控制和用量回传。已可独立部署 EdgeAPI。真实域名与 CA 验证、商业结算和跨机房切换仍待完成。BGP 与 WireGuard 只对获授权的网络管理员开放。本轮测试边界见[2026-12-29 全流程审查](review-2026-12-29.md)。

## 测试命令索引

| 命令 | 验证内容 | 环境 |
| --- | --- | --- |
| `make check` | HTTP 路由与 OpenAPI、状态图、模型、Protobuf、Go vet 和单元测试 | Go 与上述 Python 环境 |
| `make test` | Go 竞态检测 | CGO 和 C 编译器 |
| `make schema` | 空库建表、唯一键、外键和检查约束 | 隔离 MariaDB 测试实例 |
| `make api-db-test` | 运行 API 的 MariaDB 集成测试和竞态检测，包含证书交付、自动续费及节点回执 | 隔离 MariaDB 的 `TEST_DB_SOCKET`、CGO |
| `bash tests/mariadb_ci.sh` | 自建临时实例，验证建表、API 数据库并发及备份恢复，退出后清理 | MariaDB 服务端和客户端、CGO，可用 `MARIADB_BASEDIR` 指定安装目录 |
| `make integration` | `schema`、`smoke` 和 API 数据库竞态测试 | 快速启动环境、测试库 root 权限、CGO |
| `make replica-smoke` | 两个持久副本、TLS 邮件、跨副本注册与 MFA、并发找回、改密通知、会话撤销和恢复、设备重连 | 两站依赖、OpenSSL、隔离 MariaDB 测试实例的 root 权限 |
| `make ingress-smoke` | 两站经真实 HAProxy 分流、后端接连退出、数据库中断与恢复 | 同上，另需 HAProxy |
| `make database-restart-smoke` | 独立 TLS 数据库只读、停机与重启，两站和节点恢复 | 两站依赖、OpenSSL、完整 MariaDB 安装。自行创建临时实例 |
| `make database-failover-smoke` | 两个 MariaDB 进程经 TLS 复制，旧库停写、追平、提升备库，API 和 EdgeNode 持续运行 | 同上，自建两套隔离实例 |
| `make node-restart-smoke` | 同时强停节点和 API，验证回执在入库前重发、入库后去重 | `replica-smoke` 环境 |
| `make restore-smoke` | 跨库导入、吊销与注销保留、原设备完成排队任务 | `replica-smoke` 环境和 mariadb-dump |
| `make api-bundle-smoke` | 构建、解压、校验清单和模板，启动包内两套服务 | `replica-smoke` 环境、Python 3.11.4+ 和 sha256sum |
| `make managed-control-smoke` | 两个 HTTP 副本、后台控制域名、邮件 MFA、注册令牌、TLS 过渡域名、停用与重启 | 隔离 MariaDB 的 `TEST_DB_SOCKET`、两站依赖、OpenSSL、Linux 回环地址 `127.220.0.1:7443` 和 `127.220.0.2:7443` |
| `make onepanel-smoke` | 独立数据库容器与临时网络，验证 TCP 3306、TLS 主机名拒绝、已有账号、Unix Socket、迁移和两站 HTTP 回源 | 隔离的 Linux 主机、root、Docker Compose v2、OpenSSL、curl、本地 `mariadb:11.8` 和[当前源码构建的 `edgeplatform-api:local`](../deploy/docker/1panel/README.md) |
| `make node-bundle-smoke` | 构建独立 EdgeNode 包，校验清单、权限、安装升级脚本和 systemd 单元 | Go、Python 3.11.4+、systemd-analyze、CDN 构建依赖 |
| `make alpine-node-smoke` | 构建 musl 节点包，在无外网的 OpenRC 容器中验证注册、权限、主机防护、独立重启与失败回滚 | Linux、Docker、Go、Python、readelf、Clang BPF 后端和 libbpf 头文件，使用原生 amd64 或 arm64 |
| `make systemd-setup-smoke` | 用两个实际发布包、临时 MariaDB 和模拟的 systemctl 验证单机、双副本、权限、员工 MFA、节点注册和跨副本审批开关 | Linux root、可创建挂载、PID 和网络命名空间，Python 3.11.4+、本机完整 MariaDB 环境及两包构建依赖 |
| `make release-scripts-smoke` | 执行包内安装和升级脚本，模拟 systemd 和就绪响应，检查目录权限与失败回退 | 两站构建环境、Bash、GNU coreutils、flock、iproute2 |
| `make backup-smoke` | 验证增量迁移、私有逻辑备份、SHA-256 清单和空库恢复 | 隔离 MariaDB、`TEST_DB_SOCKET`、mariadb 客户端 |
| `make key-rotation-smoke` | 两个运行副本对 web、control 和重叠机器 CA 执行 stage、观察校验、commit、热切换和 retire | 隔离 MariaDB、`TEST_DB_SOCKET`、mariadb 客户端、OpenSSL |
| `make proxy-egress-integration` | 在两套网络命名空间中验证 IPv4、IPv6 的指定源地址和 HTTP CONNECT、SOCKS5 UDP、VLESS TCP/UDP 的双向收发 | Linux、iproute2、unshare、Python 3 和创建网络命名空间的权限 |
| `make routing-full-table` | 在隔离网络中以可配置条数测试 BIRD RIB、Linux FIB、收敛时间和进程 RSS | BIRD 2、`birdc`、iproute2、util-linux；默认 100 万条 |
| `make staff-browser-smoke` | 使用隔离的 MariaDB 和本机 TLS 邮件服务验证初始管理员、改密和邮箱二次验证。设置 `CHROME_PATH` 和 `TEST_DB_SOCKET` | 先执行 `npm --prefix tests/browser ci` |
| `make browser` | 客户下单、员工二次验证、节点接入等浏览器操作 | 先执行 `npm --prefix tests/browser ci`，用 `CHROME_PATH` 指定 Chromium |
| `make portal-steering-smoke` | 在浏览器中验证 DNSPod 和 Bunny 的凭据录入、区域规则、移动端布局及停用清理 | 使用本地模拟接口，依赖门户和浏览器测试包，通过 `CHROME_PATH` 指定 Chromium |
| `make cdn-check` | Rust 格式、Clippy 和单元测试 | Rust / Cargo 1.94.1+ 及 [CDN 构建依赖](../apps/cdn/README.md) |
| `bash tests/worker_isolation.sh` | 临时 systemd 服务验证四类工作进程只能访问各自的状态目录，BIRD 配置只读 | Linux、systemd、root、nobody 用户，自动清理独立测试目录 |
| `node tests/browser/cdn_budgets.mjs` | 验证管理端切换节点、取消编辑、单层禁用、租期和移动端布局 | 使用本地模拟接口，依赖管理端和浏览器测试包，支持 `CHROME_PATH` |
| `make cdn-smoke` | 真实 Rust 进程、HTTPS 与 HTTP/3 回源、两级缓存额度、跨协议大文件读取、重启续传、单段 Range 拼接、并发合并、HTTP/1.1、HTTP/2 和 HTTP/3 正文转发、WAF 与 CRS、清理预热、用量和访问日志回传 | `smoke` 环境、CDN 构建依赖、支持 HTTP/2 的 curl、Python 3.12+ 和 `aioquic`、网络命名空间权限、iproute2 和 util-linux |
| `make routing-delivery-smoke` | 双端审批和回执、WireGuard 上的 iBGP、停掉 EdgeNode 后的转发、API 接管和 BFD 撤路 | `replica-smoke` 环境和下方隔离网络条件 |
| `make routing-integration` | BIRD 配置、双栈 eBGP、BFD 撤路和内核 WireGuard | 仅限隔离实验环境，需要网络命名空间权限、BIRD 2、birdc、iproute2 和 util-linux |

## 构建 Linux 包和容器

使用原生 Linux `amd64` 或 `arm64` 构建机。先完成两个网站的 `npm ci`。节点包还需要支持 BPF 的 Clang、libbpf 开发头文件、Rust 1.94.1+、C 编译器、Perl、Make、CMake、pkg-config、OpenSSL 和 protoc。`make node-bundle` 会校验 `edge-cdn` 的 ELF 架构。构建镜像前先生成同架构的 API 包，镜像构建上下文只包含 API 归档。

```bash
make api-bundle node-bundle
make api-bundle-smoke node-bundle-smoke release-scripts-smoke
docker build -f deploy/docker/edge-api/Dockerfile -t ghcr.io/starktomy/edgeplatform/edge-api:local .
EDGE_VERSION=local EDGE_WEB_BIND=127.0.0.1 docker compose -f deploy/docker/edge-api/compose.yaml config --quiet
```

`make node-bundle` 的 CDN 使用构建机的 glibc。GitHub Actions 在两种原生架构上使用 Debian 12 构建 systemd 节点包。EdgeAPI、EdgeNode、路由及代理使用静态 Go 二进制。EdgeAPI 容器基于 Alpine 3.25，包含 MariaDB 客户端和转储工具。

`make alpine-node-bundle` 使用固定摘要的 Rust Alpine 镜像构建 musl 版 CDN，链接系统 OpenSSL 3。打包前校验目标 CPU 和 ELF 加载器，并用构建机上的 Clang 编译小端 BPF 对象。输出为 `dist/edge-node-alpine-<arch>.tar.gz`。

`make alpine-node-smoke` 使用两个断网的 Alpine 3.25 容器。节点容器运行 OpenRC、BIRD 2、工作进程和主机防护服务，需要挂载命名空间、网络管理、检查子进程状态及 BPF、PERFMON 权限。日志容器使用 Docker 默认安全配置、只读根文件系统和空能力集。两个容器共享本次测试的 PID 命名空间和临时 `/run` 卷，使 rsyslog 能从内核取得发送者的 UID、PID 和进程名。生产安装直接使用本机 rsyslog。

临时 mTLS 控制端下发签名名单。测试先检查日志往返，再验证合成 SSH 失败事件、同名普通用户进程无法触发限制、同账号进程无权提交策略、nftables 和私有 veth 上的 XDP。停止 EdgeNode 控制进程后，测试防护进程崩溃恢复、离线重建和撤销本机授权。请在支持 `SO_PEERPIDFD`、bpffs 和 XDP Link 的隔离构建机上执行。

## GitHub Actions 与发版

[CI 工作流](../.github/workflows/ci.yml)检查契约、Go、Rust 和两个网站，构建两种架构的包。在对应架构的 Ubuntu runner 上校验归档、systemd 和 OpenRC 服务、安装、回退和 EdgeAPI 镜像。主分支推送和拉取请求触发检查，主分支的纯文档及 Issue 模板变更按工作流里的路径规则跳过。

[发布工作流](../.github/workflows/release.yml)在推送 `v` 开头的 Tag 后先验证版本，再复用同一套 CI。正式版本采用 `v1.2.3` 格式，预发布版本可用 `v1.2.3-rc.1`。先确认目标提交、两架构的 CI 结果和数据库迁移兼容性，选取未使用的版本号。以下命令将触发对外发布。

```bash
git tag -a "$VERSION" -m "Release $VERSION" "$COMMIT"
git push origin "refs/tags/$VERSION"
```

只有发布任务获得仓库内容与 Packages 写权限。它会核对 Tag 指向、包摘要和镜像架构，暂存两份 EdgeAPI 包、两份 systemd 节点包、两份 Alpine 节点包和 `SHA256SUMS`，验证 GHCR 的双架构清单后公开 Release。稳定版本成为 GitHub 最新发行版后更新 `latest`，预发布版使用独立版本标签。首次发布后核对 GHCR 包可见性和目标主机的拉取权限。

```bash
gh release view "$VERSION" --json isDraft,isPrerelease,assets
docker buildx imagetools inspect "ghcr.io/starktomy/edgeplatform/edge-api:$VERSION"
```

Release 摘要用于校验文件。自动更新使用单独的 Ed25519 签名、递增序号和截止时间，见[签名更新通道](../deploy/updates.md)。

## 代码与文档

仓库通过 [Go workspace](../go.work) 管理 API、节点、代理和共享契约。CDN 使用 Cargo，两个网站分别使用 npm。生成的 Go 代码已随仓库提交，首次构建无需手动生成。

| 任务 | 主要代码与资料 |
| --- | --- |
| 理解产品和部署边界 | [目标架构](architecture.md) · [部署与恢复](../deploy/README.md) · [实施顺序](spec/implementation.md) · [2026-12-29 审查记录](review-2026-12-29.md) · [2026-12-28 审查记录](review-2026-12-28.md) |
| 修改客户站或员工站 | [EdgePortal](../apps/portal/README.md) · [EdgeConsole](../apps/console/README.md) · [共享组件](../packages/ui/README.md) |
| 开发业务接口 | [EdgeAPI](../apps/api/internal) · [OpenAPI](../contracts/http/openapi.json) · [工程规范](spec/standards.md) |
| 修改数据模型 | [模型字典](models/README.md) · [建表 SQL](../db/schema.sql) · [字段词典](../db/fields.tsv) · [状态转换](../apps/api/internal/lifecycle/states.json) |
| 接入机器或工作进程 | [EdgeNode](../apps/node/internal/agent) · [控制流](../contracts/proto/control.proto) · [本机通信](../contracts/proto/local.proto) · [授权](../contracts/proto/access.proto) · [配置制品](../contracts/proto/artifact.proto) |
| 维护代理 | [EdgeProxy](../apps/proxy) · [代理设计](spec/proxy.md) · [协议评估](reference/protocol-security-review.md) · [第三方声明](../apps/proxy/THIRD_PARTY_NOTICES.md) |
| 维护 CDN | [运行手册](../apps/cdn/README.md) · [引擎设计](spec/cdn.md) · [OpenFlare 对照](spec/cdn-openflare.md) |
| 维护运营网络 | [计划与审批](../apps/api/internal/routing) · [路由执行与隔离测试](../apps/node/internal/routing) |
| 追溯 Xboard 需求 | [路由映射](reference/xboard-routes.csv) · [设置映射](reference/xboard-settings.csv) |

数据库 v1 基线已锁定，后续结构变更需要新增版本化迁移并运行 `make generate`。修改 `contracts/proto` 后运行 `make proto`，再用 `make check` 校验。运行 `make docs` 可生成离线手册 `dist/edge-platform.html`。

## WAF 验收补充

- `make browser` 使用隔离的 API 和 MariaDB，验证员工创建模板及桌面、手机界面。`make portal-steering-smoke` 使用本地 HTTP 模拟数据，验证客户选择模板、查看历史事件、翻页和保存绑定。
- `make cdn-check` 覆盖验证码的一次性提交、Cookie 范围、后续拦截、组合条件、JSON 重复键和限流窗口。`make cdn-smoke` 通过隔离源站核对允许请求按原字节到达、拒绝原因和两端统计。
- 可选地准备 [MaxMind 测试数据](https://github.com/maxmind/MaxMind-DB/tree/main/test-data)中的 `GeoIP2-City-Test.mmdb`、`GeoIP2-Country-Test.mmdb` 和 `GeoLite2-ASN-Test.mmdb`。把 `EDGE_TEST_MMDB` 指向该目录，执行 `cargo test --locked --manifest-path apps/cdn/Cargo.toml -- --include-ignored`。测试数据只用于本地验证，禁止作为生产地址库。


## 安全中心验收

运行 `make cdn-check` 和 `make cdn-smoke` 检查 CRS、缓存、HTTPS 与机器签名名单。浏览器验收覆盖操作预览、双端布局和撤销。在有权限的隔离 Linux 主机执行 `make xdp-check` 和 `bash tests/security_netns.sh`。前者使用合成数据，后者在新建网络及挂载命名空间内验证连接。工具和生产授权边界见[主机防护手册](../deploy/security.md)。官方规则语义回归单独运行，结果与限制见[规则回归记录](../tools/crs/README.md)。
