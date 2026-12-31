# EdgePlatform

[![Version](https://img.shields.io/badge/version-v1.0.6-0f766e.svg)](https://github.com/Starktomy/EdgePlatform/releases/tag/v1.0.6)
[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8.svg)](https://go.dev/)
[![Rust](https://img.shields.io/badge/Rust-1.94.1-dea584.svg)](https://www.rust-lang.org/)
[![Vue](https://img.shields.io/badge/Vue-3-42b883.svg)](https://vuejs.org/)
[![MariaDB](https://img.shields.io/badge/MariaDB-11.8-003545.svg)](https://mariadb.org/)

EdgePlatform 是一个面向边缘网络、CDN、订阅代理与商业化运营的一体化控制与数据平面平台。平台以单一 Go 控制面（EdgeAPI）服务客户门户（EdgePortal）与员工管理台（EdgeConsole），以 MariaDB 作为唯一持久化存储（无 Redis 依赖），并通过 mTLS gRPC 双向控制流统一管理分布式 EdgeNode 节点。

[v1.0.6 升级与验收](docs/upgrade.md) · [快速开始](#快速开始) · [1Panel 单机部署](deploy/docker/1panel/README.md) · [节点安装与模块](deploy/edge-node.README.md) · [模块配置](#模块配置) · [运维与接口](#运维与接口) · [性能基准](#性能基准) · [开发手册](docs/development.md)

## 系统架构

```mermaid
flowchart TB
  Browser["浏览器 · 客户站 EdgePortal / 管理站 EdgeConsole"] -->|HTTPS| Ingress["OpenResty / HAProxy 入口"]
  Ingress -->|HTTP/HTTPS| API["EdgeAPI 对等副本集群（Go + 静态前端）"]
  API -->|SQL / TLS| DB[("MariaDB 11.8+ 唯一写库（无 Redis）")]
  Node["EdgeNode（edge-node 控制器）"] -->|主动建连 · mTLS gRPC :7443| API
  Node --> Router["edge-router（BIRD 2 + 内核 WireGuard）"]
  Node --> CDN["edge-cdn（Rust / Pingora + WAF）"]
  Node --> Proxy["edge-proxy（sing-box + HTTP/SOCKS5）"]
  Node --> Sec["edge-node-security（eBPF/XDP + nftables）"]
```

- **控制平面**：单进程 `edge-api` 同时承载客户站、员工站、设备控制、订单履约、ACME 签发与配置分发，支持单机容器与多副本对等部署。
- **数据平面**：每台边缘主机由零 Python 的 `edge-node` 控制器统一接入，按需启用路由（`router`）、代理（`proxy`）、CDN（`cdn`）与主机安全（`security`）模块；纯 CDN/Proxy 节点也可直接使用轻量容器镜像运行。

[架构设计](docs/architecture.md) · [部署拓扑与故障恢复](deploy/README.md) · [数据模型](docs/models/README.md)

## 核心能力

| 领域 | 核心能力 | 参考文档 |
| --- | --- | --- |
| 机器管理与批量接入 | 机器角色与带宽预算、网卡与端口盘点、维护影响预览、单机一次性令牌、受限批量发现令牌（`max_uses` 1–100、24h 过期、可随时吊销）、mTLS 证书自动续签、多控制端切换、链路探测与签名升级 | [节点部署](deploy/edge-node.README.md) |
| 运营网络 | BIRD 2 管理 BGP、RPKI、BFD 与 ECMP，支持全表、筛选、默认路由与空 FIB 策略；按计划配置内核 WireGuard，支持双人审批与回滚 | [网络变更审批](apps/console/README.md#网络变更审批) |
| CDN 与 WAF | Rust/Pingora 提供 HTTPS、HTTP/2 与可选 HTTP/3，独立选择回源协议；支持多集群投放、滚动发布、多地址监听、多源站切换、GeoDNS、ACME、内存/磁盘两级缓存、内置 WAF 与可选 OWASP CRS 4.25.3、预热与按路径清理 | [CDN 运行手册](apps/cdn/README.md) · [两级缓存](apps/cdn/README.md#按机器配置两级缓存) · [WAF 规则](apps/cdn/README.md#waf-规则与生效顺序) |
| 订阅与正向代理 | 代理节点按机器归属，支持入口别名与跨机迁移。sing-box 承载多协议订阅，Go 正向代理提供账号密码认证的 HTTP/CONNECT 与 SOCKS5（含 UDP）；支持双栈公网出口、托管出口池、配额、限速与按活跃来源 IP 计数的设备租约 | [代理运营](apps/console/README.md#代理运营) |
| 统一主机安全 | 可选 eBPF/XDP 与 nftables 本地防护，支持固定策略公钥、救援网段与本地回退 | [安全中心部署与恢复](deploy/security.md) |
| 客户与商业化运营 | 组织与项目权限、邮件找回与二次验证、商品与套餐、下单、合同、续费、退款、对账、工单、公告、知识库与站内信 | [客户站](apps/portal/README.md) · [员工站](apps/console/README.md) |

> **WAF 与 AI 助手说明**：启用 OWASP CRS 的站点会跳过媒体缓存，严格响应检查正文上限为 512 KiB，建议先用仅记录模式核对误报再开启拦截。可选的 AI 助手（含受控工具调用与配额统计）默认关闭，需独立配置模型端后启用。

## 交付产物与环境要求

**生产运行零 Python、零 Redis 依赖。** Python 3.11+ 仅在从源码编译、打包发布或使用传统 `setup-systemd.py` 原生安装脚本时需要。

| 产物 | 镜像 / 归档 | 运行环境与特点 | 手册 |
| --- | --- | --- | --- |
| EdgeAPI 容器 | `ghcr.io/starktomy/edgeplatform/edge-api:v1.0.6` | 仅需外部 MariaDB 11.8+；内置 `bootstrap` 自动生成主密钥、设备 CA 与管理员凭据，内嵌静态前端与节点安装脚本 | [1Panel 部署](deploy/docker/1panel/README.md) · [多副本容器](deploy/docker/edge-api/README.md) |
| EdgeAPI 原生包 | `edge-api-linux-<arch>.tar.gz` | Linux systemd 或 Alpine OpenRC，搭配本机或远端 MariaDB | [原生部署与多副本](deploy/README.md) |
| EdgeNode 宿主机 | `install-node.sh` + `edge-node-{linux,alpine}-<arch>.tar.gz` | 纯 POSIX `sh` + Go `edge-node install`，自动识别 Debian/Ubuntu/RHEL（systemd）与 Alpine（OpenRC），基础安装无需 Python 与 OpenSSL CLI，签名自动更新需 OpenSSL 3 | [节点安装与升级](deploy/edge-node.README.md) |
| EdgeNode 容器 | `ghcr.io/starktomy/edgeplatform/edge-node:v1.0.6` | 非特权 UID `10002`、只读根文件系统，适用于纯 `cdn` / `proxy` 边缘节点 | [Docker EdgeNode](deploy/docker/edge-node/README.md) |

## 快速开始

### 方式一：1Panel + 单 `docker-compose.yml`（推荐）

适用于已有 1Panel、MariaDB 与 OpenResty 的单机部署，全程无需宿主机预处理脚本：

1. **创建数据库**：在 1Panel 中创建一个空 MariaDB 数据库及非 root 专用账号（授予该库 `SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, REFERENCES` 权限），确保 MariaDB 位于 `1panel-network`（可参考 `deploy/docker/1panel/init-db.sh`）。
2. **启动控制面**：下载 [v1.0.6 1Panel 部署包](https://github.com/Starktomy/EdgePlatform/releases/download/v1.0.6/edge-api-1panel.zip) 并解压（或使用 [1Panel 本地应用商店模板](deploy/docker/1panel/appstore/edgeplatform/README.md)），配置 `.env` 中的数据库地址与密码（同机 1Panel Docker 内网建议设置 `EDGE_DB_TLS=local-plain`，跨公网/跨主机保持 `required`），然后启动：
   ```bash
   docker compose up -d
   docker compose run --rm --no-deps --entrypoint cat migrate /bootstrap/login.json
   ```
3. **配置 OpenResty 入口与初始化**：在 1Panel 为客户站与管理站分别创建 HTTPS 站点，反向代理到 `127.0.0.1:8080` 与 `127.0.0.1:8081`（参考 [OpenResty 示例配置](deploy/docker/1panel/README.md#4-配置-openresty-反向代理)）。登录管理站后立即修改初始密码，在「平台设置 → 节点控制」填写节点控制域名并放行宿主机 TCP `7443`，按需在「平台设置 → 邮件与通知」配置 SMTP。

### 接入边缘节点

在管理站「边缘节点」签发单机或受限批量令牌。先单独下载令牌，通过可信通道传到节点 `/root/edge-enroll/enrollment.token`，将目录和文件权限分别设为 `0700`、`0600`，属主为 root。向导生成的命令只引用文件路径。注册后清理下载副本，并撤销不再需要的批量令牌。

- **Linux 宿主机一键安装**（自动识别 systemd / OpenRC，默认读取上述令牌文件）：
  ```bash
  tmp=$(mktemp) && \
    curl -q -fsSL --proto =https --proto-redir =https https://console.example.net/api/v1/public/node-installer -o "$tmp" && \
    sudo sh "$tmp" --modules cdn && \
    rm -f "$tmp"
  ```
- **Docker 容器节点**（纯 `cdn` / `proxy` 节点）：控制台生成两步命令，先通过命名卷写入令牌，再启动容器自动从 `GET /api/v1/public/control-ca.pem` 拉取设备 CA 完成注册。详见 [Docker EdgeNode 手册](deploy/docker/edge-node/README.md)。

### 方式二：原生 systemd / OpenRC 与多副本高可用

需要多台 EdgeAPI 对等副本故障接管、私有 HTTPS 后端或独立 HAProxy 入口时，请使用 [EdgeAPI 对等副本部署手册](deploy/README.md) 或 [多副本容器手册](deploy/docker/edge-api/README.md)。核心流程为：`keys.sh` 初始化集群主密钥与设备 CA → `edge-api migrate` 迁移空库 → 各副本以相同集群密钥与共享 MariaDB 启动 `edge-api serve` → 入口分别探测两站 `GET /readyz`。

## 模块配置

节点接入后默认仅运行控制连接，通过 `--modules` 参数启用工作模块，或通过 `/etc/edge-node/*.env` 调整运行参数：

| 模块 | 服务进程 | 默认与关键参数 | 说明 |
| --- | --- | --- | --- |
| `access` | `edge-router --host-only` | 与 `router` 二选一 | Linux 宿主机的业务 IP 管理和独立 WireGuard 接入，无需 BIRD |
| `router` | `edge-router` | `--router-id IPv4` | 由 BIRD 2 与内核 WireGuard 承载 BGP / BFD / RPKI 与骨干隧道 |
| `proxy` | `edge-proxy` | 默认仅允许测试目标 `127.0.0.1:18082`，`--public-egress` 开放公网出口 | 控制端初始化本地 18080/18081；托管出口池需在 `proxy.json` 登记允许的本机源地址 |
| `cdn` | `edge-cdn` | 默认 `127.0.0.1:18443`，对外服务时用 `--cdn-listen` 指定本机单播 IP 和端口，按需启用 `--http3` | 未传 `--allow-origin` 时允许已校验的公网源站，仍强制拦截私网/回环与[保留地址](contracts/netpolicy/excluded.cidr)；两级缓存上限在管理站设置 |
| `security` | `edge-node-security` | 独立启用 | eBPF/XDP 与 nftables 主机防护，启用前须固定策略公钥与救援网段 |

详细参数、HTTP/3 回源、GeoIP/ASN 数据库与工作进程挂载隔离边界见 [EdgeNode 手册](deploy/edge-node.README.md)。

## 运维与接口

两个网站均提供 `GET /livez`（进程存活）与 `GET /readyz`（集群绑定、活跃密钥、数据库可写性与证书健康检查，异常返回 503）。写操作需同源 `Origin`、会话 Cookie、`X-CSRF-Token` 与 `Idempotency-Key`。

| 用途 | 站点 | 方法与路径 |
| --- | --- | --- |
| 获取统一节点安装脚本 | 公开 | `GET /api/v1/public/node-installer` |
| 获取集群设备 CA 公钥 | 公开 | `GET /api/v1/public/control-ca.pem` |
| 创建 / 列出 / 吊销批量发现令牌 | 员工 | `GET/POST /api/v1/admin/machines/discovery-tokens`、`POST .../{id}/revocations` |
| 节点状态、链路探测与缓存统计 | 员工 | `GET /api/v1/admin/machines/{id}`、`POST .../probes` |
| BGP 与代理运行健康 / 用量 | 员工 | `GET /api/v1/admin/bgp/peers`、`GET /api/v1/admin/bgp/health`、`GET /api/v1/admin/proxy/usage` |
| 平台总览、审计日志与备份清单 | 员工 | `GET /api/v1/admin/overview`、`GET /api/v1/admin/audit-logs`、`GET /api/v1/admin/backups` |
| 站点清理与预热缓存 | 客户 | `POST /api/v1/projects/{project}/cdn/sites/{site}/purges`、`.../prefetches` |

完整接口契约见 [路由清单](contracts/http/routes.csv) 与 [OpenAPI 规范](contracts/http/openapi.json)（筛选 `x-implementation: local`）。

- **数据库版本与升级**：当前数据库迁移基线为 **`029`**（`029_usage_and_release_bindings.sql`）。从 027 或更早版本升级时，先备份 MariaDB、集群密钥与 `edge_api` 卷，暂停旧 API 写入并安排所有副本一起切换。升级后需重新登录并重新发布代理快照。详见[滚动更新与回退](deploy/README.md#滚动更新与回退)及[升级与密钥轮换](deploy/README.md#升级与密钥轮换)。
- **日志与监控**：控制面查看 `docker compose logs -f edge-api` 或 `journalctl -u edge-api -f`；节点查看 `journalctl -u edge-node -u edge-cdn -u edge-proxy -u edge-router -n 100` 或 Alpine syslog。当前版本未内置 Prometheus `/metrics`，建议监控两站 `/readyz` 与管理站遥测采样时间。

## 性能基准

以下数据来自 [`54fc7f7`](https://github.com/Starktomy/EdgePlatform/commit/54fc7f7805ce5dc0bea72c49174ccc1184e741b9) 发布构建在**同机回环**（AMD EPYC 7643，工作进程绑定 2 个逻辑 CPU，压测端 3 个）上的三轮中位数结果，吞吐仅计有效载荷：

| 场景 | 负载 | QPS | 吞吐 |
| --- | --- | ---: | ---: |
| CDN 内存热命中 | HTTPS / HTTP/1.1，16 条长连接，4 KiB 正文 | 28,388 | 0.930 Gbit/s |
| CDN 文件缓存热命中 | 同上，1 MiB 正文（tmpfs） | 761 | 6.383 Gbit/s |
| edge-proxy 内嵌 sing-box | VLESS/TCP，4 条并发流，每条 1 GiB（无 TLS） | — | 27.52 Gbit/s |

详细测量方法与原始轮次数据见 [v1 性能基准](docs/reference/v1-benchmarks.md) 与 [代理对照](docs/spec/proxy.md)。

## 仓库结构与开发

```text
apps/
  api/       Go 控制面（EdgeAPI、迁移、bootstrap、设备 CA 与 gRPC 服务）
  node/      Go 节点管理器（edge-node、launch 隔离、router、eBPF/XDP）
  cdn/       Rust / Pingora CDN 与 WAF 引擎（edge-cdn）
  proxy/     Go + 内嵌 sing-box 代理工作进程（edge-proxy）
  portal/    Vue 3 客户门户（EdgePortal）
  console/   Vue 3 员工管理台（EdgeConsole）
contracts/   OpenAPI、Proto 与网络保留地址策略
deploy/      1Panel、Docker、systemd、OpenRC 与节点安装器
docs/        架构、数据字典、规范与验收记录
tools/       代码检查、静态分析、技术手册与打包脚本
```

### 从源码构建与检查

在 Linux 环境准备 Go 1.27.5、Rust 1.94.1、Node.js 22.12+、Python 3.12+、CMake、Perl、pkg-config 与 OpenSSL 开发库：

```bash
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
npm --prefix apps/portal ci && npm --prefix apps/console ci
make check docs web
make cdn-check
make node-bundle api-bundle
```

本机构建用于开发和离线安装。要发布带在线节点安装脚本的 API，先按[打包说明](deploy/README.md#systemd-安装)备齐并校验 Linux、Alpine 两种系统的 amd64 和 arm64 归档。

连接独立测试 MariaDB（设置 `TEST_DB_SOCKET`）后可执行 `make integration`。更多开发与验收流程见[开发手册](docs/development.md)与[开发规范](docs/spec/standards.md)。

## 使用与合规声明

仅在获授权的机器、网络、前缀与域名上部署。宣告路由前核实前缀归属、ASN 授权与撤回路径；提供代理或 CDN 服务前确认访问控制、滥用响应与日志策略符合当地法规及上游协议。第三方代理组件授权见 [THIRD_PARTY_NOTICES](apps/proxy/THIRD_PARTY_NOTICES.md)。
