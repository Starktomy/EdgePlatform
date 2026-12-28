# EdgePlatform

Edge 使用一个 Git 仓库管理平台控制面、节点、两个前端与接口规范。各应用拥有独立构建和发布边界。客户可以购买订阅代理、HTTP 或 SOCKS5 正向代理和 CDN。BGP 只面向平台网络管理员。所有设备共用 EdgeNode 和设备 mTLS 身份。订阅核心仅允许 sing-box。客户与员工分别登录，AI 默认关闭。

**本地开发版可以验证从模拟付款到节点交付和用量回传。** 已接入 223 个 HTTP 操作中的 94 个。订阅支持十种 sing-box 协议，正向代理支持 HTTP 和 SOCKS5。当前代理目标限启动时指定的回环 TCP 服务。生产支付、公网出口和跨机房容灾仍需开发和验收。

**EdgeNode 统一接收控制指令。** 路由由独立的 `edge-router` 配合 BIRD 和 Linux 内核 WireGuard 执行。Rust / Pingora CDN 支持多站点 HTTPS、内存和磁盘缓存、多源站、结构化 WAF、按路径清理、托管 DNS、ACME、用量上报和多区域配置发布。管理员可为已验证快照启用自动续期。公网 DNS 和外部 CA 仍待实测。见 [CDN 构建和验收](apps/cdn/README.md)。

[查看 2026-12-28 全流程审查、修复记录和下一步](docs/review-2026-12-28.md)

## 快速启动

使用 Go 1.27.5、Node.js 22.12+、OpenSSL 和独立的 MariaDB 测试实例。将示例路径替换为本地测试库的 socket，确保当前用户可使用 MariaDB 客户端建库和删库。

~~~bash
export TEST_DB_SOCKET=/path/to/test-mariadb.sock
npm --prefix apps/portal ci
npm --prefix apps/console ci
make dev
~~~

客户站使用 [localhost:28443](https://localhost:28443)，员工站使用 [127.0.0.1:29443](https://127.0.0.1:29443)。两站和两个 gRPC 控制进程只监听回环地址。启动日志给出控制地址、临时密码及测试信箱所在目录，退出后清理测试库。正向代理通过单个测试节点转发至指定的回环目标。运行和测试步骤见[本地运行与验收](docs/development.md)。

## 导航

| 阅读目标 | 文件 |
| --- | --- |
| 用户、运营、产品和设备的全流程 | [目标架构](docs/architecture.md) |
| 业务模型、字段、外键和约束 | [15 个业务域的模型字典](docs/models/README.md) · [空库 DDL](db/schema.sql) |
| 订单、收款、审核、控制任务等状态转换 | [状态图机器定义](apps/api/internal/lifecycle/states.json) |
| 代理核心如何运行、选择依据及实测 | [EdgeProxy 设计](docs/spec/proxy.md) |
| CDN 构建、验收和后续工作 | [运行手册](apps/cdn/README.md) · [OpenFlare 全链路对照](docs/spec/cdn-openflare.md) · [Rust / Pingora 引擎与性能验证](docs/spec/cdn.md) |
| 数据、代码、接口与可靠性规则 | [工程与事务规范](docs/spec/standards.md) |
| 编码依赖、运营指标、交付验收 | [实施顺序](docs/spec/implementation.md) |
| HTTP 请求响应和受众 | [OpenAPI](contracts/http/openapi.json) · [权限索引](contracts/http/routes.csv) |
| 机器通信和数据面 | [控制流](contracts/proto/control.proto) · [本机 UDS](contracts/proto/local.proto) · [授权](contracts/proto/access.proto) · [配置制品](contracts/proto/artifact.proto) |
| 上游需求追溯 | [Xboard 路由](docs/reference/xboard-routes.csv) · [设置](docs/reference/xboard-settings.csv) |
| 应用边界 | [用户端](apps/portal/README.md) · [员工端](apps/console/README.md) · [公用组件](packages/ui/README.md) · [部署](deploy/README.md) |

## 本地校验

使用 Go 1.27.5、Python 3.11+、GNU Make 和 gofmt。Python 包版本见 `tools/requirements.txt`。在仓库根执行。

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
make generate
make proto
make check
make test
make docs
~~~

`make check` 校验 HTTP 语法、受众、状态图覆盖、生成文件一致性、四份 Protobuf、Go vet 和单元测试。`make test` 对业务包执行竞态检测，需要 CGO 和 C 编译器。`make docs` 生成 `dist/edge-platform.html` 离线手册。手册只读取本仓库的资料。`make proto` 将指定版本的 Go 插件安装到临时目录，从四份 Protobuf 重新生成 `contracts/gen`。首次运行需要下载依赖。

在隔离 MariaDB 测试实例设置 `TEST_DB_SOCKET`，可通过 `MARIADB_BIN` 指定客户端，运行 `make schema`。测试建临时随机库并在结束时清理该库，要求测试账户拥有相应权限。禁止指向实际业务库。测试覆盖唯一键、外键和部分 CHECK。安装两站依赖后使用 `make integration` 运行约束校验、真实 HTTPS 测试和数据库竞态测试。另可按[本地开发指引](docs/development.md)运行 `make browser`。

`docs/reference/proxybench` 保留对照实验，不参与产品构建。对照使用上游的独立工具链。代理运行时只为 sing-box 与 Go 正向代理保留执行接口。CDN 单独运行 `make cdn-check` 和 `make cdn-smoke` 校验。
