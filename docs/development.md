# 本地运行与验收

当前开发版提供两个独立的 Vue 站点和一个 Go API 进程。进程在两个 HTTPS 地址上分别提供站点和同源接口。每次启动都创建独立的测试数据库、临时证书、认证密钥和财务员工。退出时删除本次数据。

## 运行

使用 Linux、Go 1.24.12、Node.js 22.12+、npm、Bash、GNU Make、OpenSSL 和隔离的 MariaDB 测试实例。本轮实测数据库版本为 MariaDB 11.8.6。只使用本地 Unix socket。数据库账号需要有创建和删除测试库的权限，默认使用 socket 认证的 root。不要使用业务数据库、真实密码或真实邮箱。

在仓库根运行以下命令。将示例路径改为本机测试实例的 socket。MariaDB 客户端不在 PATH 中时用 `MARIADB_BIN` 指定其绝对路径。

~~~bash
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
npm --prefix apps/portal ci
npm --prefix apps/console ci
make dev
~~~

`make dev` 构建两站后运行 `tools/dev.sh`。已有两个 `dist` 目录且前端未变时，可运行 `bash tools/dev.sh` 跳过前端构建。开发证书为当天生成的自签证书。服务仅监听 IPv4 回环地址。浏览器需要识别这次启动的证书。

| 入口 | 默认地址 | 端口变量 | 用途 |
| --- | --- | --- | --- |
| EdgePortal | https://localhost:28443 | `EDGE_PORTAL_PORT` | 邮箱注册、登录与订单 |
| EdgeConsole | https://127.0.0.1:29443 | `EDGE_CONSOLE_PORT` | 员工二次验证、查看平台订单 |

两个入口使用不同主机名，Cookie 不互通。请按启动日志中的完整主机名访问。可设置端口变量为 `0` 自动选择空闲端口。每个入口都有独立的路由表、会话受众、验证码和游标签名密钥。开发进程每次启动生成新密钥。多副本运行时须改用按受众与用途区分、同一用途跨副本共享的持久密钥。

## 手工验收

1. 在启动日志的 `Local test files` 后找到本次私有临时目录。它包含 `cert.pem`、`staff-password` 和代替邮件投递的 `mailbox.jsonl`。后两者为敏感文件，不要上传或转发。程序不会向外部发送邮件。
2. 在客户站选择“注册新账户”。输入测试邮箱，设置至少 12 个 Unicode 字符且不超过 72 个 UTF-8 字节的密码。点击“获取验证码”。从临时信箱读取对应邮箱最新的 `register` 验证码，完成注册并登录。
3. 选中自动生成的个人组织和默认项目，选择套餐和数量，获取报价并确认下单。刷新后订单仍为待付款。示例月价为订阅代理 29 元、HTTP / SOCKS5 代理 49 元、CDN 69 元。它们只是开发测试数据。
4. 在员工站用 `finance@example.test` 和本次 `staff-password` 登录。使用信箱中 `staff_mfa` 对应的验证码。核对客户和员工界面的订单号、金额、状态。两站分别退出后刷新，均应要求重新登录。
5. 在服务终端执行 Ctrl+C，启动脚本会删除本次 `edge_dev_<随机十六进制串>` 数据库以及临时目录。强制杀死脚本或机器异常退出会绕过清理。请根据本次启动记录核实残留资源，避免批量删除相似名称的数据库。

## 可重复测试

在当前 Python 3.11+ 虚拟环境安装 `tools/requirements.txt`。Go 竞态检测需要 CGO 和 C 编译器。

~~~bash
python3 -m pip install -r tools/requirements.txt
make check test
make integration
~~~

- `make check` 同时校验 Go 路由、OpenAPI 的 `x-implementation: local` 和权限清单中的“本地已实现”标记。手册内搜索“本地已实现”即可列出这 17 个操作。
- `make smoke` 在临时端口启动两站，校验证书并对照 OpenAPI 检查响应，覆盖两个客户、一个员工、跨租户拒绝、6 个并发下单请求、分页、会话隔离及注销。
- `make integration` 包含建表与约束检查、`make smoke`、身份与订单模块的真实数据库竞态测试。测试通过 `TEST_DB_SOCKET` 连接隔离实例，使用可建库的本地 root。每组测试使用独立的随机库并清理。
- `make browser` 可选。使用本地 Chromium 运行客户注册及下单、会话恢复、财务员工二次验证和退出。截图写入 `dist/screenshots/`。只在本次回环测试中允许自签证书。

~~~bash
npm --prefix tests/browser ci
CHROME_PATH=/path/to/chromium make browser
~~~

## 已实现的约束

- 注册事务一起创建身份、组织、成员、默认项目和项目所有者。`identities.password_hash` 存放 bcrypt 哈希。邮箱挑战 5 分钟有效，最多 5 次错误尝试，验证成功后不可重放。客户会话有效 24 小时，员工会话有效 8 小时。
- 同源写操作验证 Origin。登录后写操作还要求 CSRF 和幂等键。当前只支持退出本人当前会话，要求 `If-Match: *`。会话令牌只经 Secure、HttpOnly、SameSite=Strict 的主机 Cookie 返回。
- 组织 owner、admin 或 finance 可报价或下单。当前仅支持人民币新购，每次合计 1 至 512 份，报价有效期为 15 分钟。服务端根据价格条目计算金额，提交前再次核对上架状态、价格和快照。相同用户和组织重复提交相同键及内容会复用原订单，更换内容会返回冲突。不同键无法重复消费一份报价。
- 客户按组织查询订单，员工须持有平台级 finance 角色。分页默认 25 条，最多 100 条，按订单 ID 递增。游标绑定受众、主体和路径。创建订单、行项目和审计记录同事务提交，订单审计关联创建请求的 `X-Request-ID`。

## 开发边界

本地示例只运行到待付款。优惠券、余额、续费、真实支付、履约、代理和 CDN 开通、设备接入、BIRD 和 WireGuard 下发均未连接。客户没有 BGP 入口。当前采用单进程限流，目录、组织和项目读入后分页。生产部署还需要持久数据库迁移、外部邮件、正式证书与密钥、跨副本限流、细粒度权限和恢复验收。
