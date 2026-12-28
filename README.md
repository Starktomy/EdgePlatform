# EdgePlatform

Edge 使用一个 Git 仓库管理平台控制面、节点、两个前端与接口规范。各应用拥有独立构建和发布边界。客户可以购买订阅代理、HTTP 或 SOCKS5 正向代理和 CDN。BGP 只面向平台网络管理员。所有设备共用 EdgeNode 和设备 mTLS 身份。订阅核心仅允许 sing-box。客户与员工分别登录，AI 默认关闭。

**当前交付为设计基线和部分可执行规则。** 含空库 SQL、生成的 Go 行模型、40 个状态图、权限及协议选择规则、HTTP 设计和设备契约。没有启动 HTTP 服务、前端或生产代理，没有接入支付、模型或外部设备。图中的完整产品是实现目标。

| 阅读目标 | 文件 |
| --- | --- |
| 用户、运营、产品和设备的全流程 | [目标架构](docs/architecture.md) |
| 业务模型、字段、外键和约束 | [15 个业务域的模型字典](docs/models/README.md) · [空库 DDL](db/schema.sql) |
| 订单、收款、审核、控制任务等状态转换 | [状态图机器定义](apps/api/internal/lifecycle/states.json) |
| 代理核心如何运行、选择依据及实测 | [EdgeProxy 设计](docs/spec/proxy.md) |
| 数据、代码、接口与可靠性规则 | [工程与事务规范](docs/spec/standards.md) |
| 编码依赖、运营指标、交付验收 | [实施顺序](docs/spec/implementation.md) |
| HTTP 请求响应和受众 | [OpenAPI](contracts/http/openapi.json) · [权限索引](contracts/http/routes.csv) |
| 机器通信和数据面 | [控制流](contracts/proto/control.proto) · [本机 UDS](contracts/proto/local.proto) · [授权](contracts/proto/access.proto) · [配置制品](contracts/proto/artifact.proto) |
| 上游需求追溯 | [Xboard 路由](docs/reference/xboard-routes.csv) · [设置](docs/reference/xboard-settings.csv) |
| 应用边界 | [用户端](apps/portal/README.md) · [员工端](apps/console/README.md) · [公用组件](packages/ui/README.md) · [部署](deploy/README.md) |

## 本地校验

使用 Go 1.24.12、Python 3.11+、GNU Make 和 gofmt。Python 包版本见 `tools/requirements.txt`。在仓库根执行。

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
make generate
make check
make test
make docs
~~~

`make check` 校验 HTTP 语法、受众、状态图覆盖、生成文件一致性、四份 Protobuf、Go vet 和单元测试。`make test` 对业务包执行竞态检测，需要 CGO 和 C 编译器。`make docs` 生成 `dist/edge-platform.html` 离线手册。生成脚本只读取本仓库的资料。

在隔离 MariaDB 测试实例设置 `TEST_DB_SOCKET`，可通过 `MARIADB_BIN` 指定客户端，运行 `make schema`。测试建临时随机库并在结束时清理该库，要求测试账户拥有相应权限。禁止指向实际业务库。测试覆盖唯一键、外键和部分 CHECK。完整运营授权、资金平衡等需要在事务服务实现后另做集成验收。

`docs/reference/proxybench` 保留对照实验，不参与产品构建。对照使用上游的独立工具链。仓库内的运行时只为 sing-box 与 Go 正向代理保留执行接口。
