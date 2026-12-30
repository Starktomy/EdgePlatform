# EdgePlatform

**用一个控制面管理 BGP 与 WireGuard 骨干网、CDN 和代理服务。** 每台机器只注册一次，可按需启用多个模块，并按配置版本追踪发布结果和节点回执。

[![CI](https://github.com/Starktomy/EdgePlatform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Starktomy/EdgePlatform/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.1-1769aa)](https://github.com/Starktomy/EdgePlatform/releases/tag/v1.0.1)
[![Go](https://img.shields.io/badge/Go-1.27.5-007d9c)](go.work)
[![Rust](https://img.shields.io/badge/Rust-1.94.1-a94313)](apps/cdn/Cargo.toml)
[![Vue](https://img.shields.io/badge/Vue-3-257d5b)](apps/console/package.json)

[快速开始](#快速开始) · [1Panel 单机部署](deploy/docker/1panel/README.md) · [三模块节点配置](#统一配置) · [运维与可观测性](#运维与可观测性) · [性能基准](#性能基准) · [开发手册](docs/development.md)

## 系统架构

客户通过 **EdgePortal** 管理项目、购买套餐、发布站点和获取代理凭据。员工通过 **EdgeConsole** 管理机器、网络、商品和客户。两个网站使用独立的域名、会话和权限。BGP 与骨干链路仅向获授权的员工开放。

```mermaid
flowchart TB
    Portal[EdgePortal 客户站] -->|HTTPS| Ingress[网站入口]
    Console[EdgeConsole 员工站] -->|HTTPS| Ingress
    subgraph Control[控制面]
        A[EdgeAPI A] <--> DB[(MariaDB 单写入口)]
        B[EdgeAPI B] <--> DB
    end
    Ingress --> A
    Ingress --> B
    subgraph Machine[一台边缘机器]
        Node[EdgeNode] <-->|Unix socket| Router[edge-router]
        Node <-->|Unix socket| CDN[edge-cdn · Rust / Pingora]
        Node <-->|Unix socket| Proxy[edge-proxy · Go / sing-box]
        Router --> Bird[BIRD 2]
        Router --> WG[内核 WireGuard]
        Bird --> FIB[Linux 路由表]
    end
    Node <-->|双向 gRPC · mTLS| A
    Node -.->|断线后重连| B
    Visitor[网站访客] ==> CDN
    Client[代理客户端] ==> Proxy
```

- **单机**运行一个 `edge-api serve`，同时提供两个网站、设备控制和后台任务。一台控制机可管理多台节点。控制机停机时，登录和新配置发布会中断。
- **多副本**按图部署。每个副本都能处理请求，共用 MariaDB 写入口、集群主密钥和设备 CA，各有独立的设备控制域名和服务端证书。任务通过数据库事务和租约协调。网站入口、数据库故障切换和备份需要单独部署。
- **边缘节点**主动连接 EdgeAPI。管理进程通过本机套接字下发配置、收集状态和持久化回执。网站和代理流量直接到达业务进程。纯 CDN 或纯代理节点只需两个主进程，无需 BGP 或管理隧道。

三模块节点有五个主进程。`edge-node`、`edge-router`、`edge-bird`、`edge-cdn` 和 `edge-proxy` 由 systemd 或 OpenRC 独立管理。**单独重启 EdgeNode 时，BIRD 会话、内核转发和业务进程继续运行。** 控制通道中断期间，新配置和回执需要等待重连。CDN 仍受快照有效期约束，启用全局连接或设备限制的代理账号在 2 秒内无法取得新租约时会拒绝新连接。

[架构设计](docs/architecture.md) · [部署拓扑与故障恢复](deploy/README.md) · [数据模型](docs/models/README.md)

## 核心特性

| 模块 | 当前能力 | 操作入口 |
| --- | --- | --- |
| 机器管理 | 一次性注册、设备证书续签与撤销、控制副本切换、链路探测、模块健康和签名升级 | [节点部署](deploy/edge-node.README.md) |
| 运营网络 | BIRD 2 管理 BGP、RPKI、BFD 和 ECMP。支持全表、筛选、默认路由和空 FIB 策略，按计划配置内核 WireGuard，支持双端发布和回滚 | [网络变更审批](apps/console/README.md#网络变更审批) |
| CDN | Rust/Pingora 提供 HTTPS、HTTP/2 和可选 HTTP/3，独立选择回源协议。支持多源站切换、分区部署、DNSPod 与 Bunny 调度、ACME、发布、回滚、预热和按路径清理 | [CDN 运行手册](apps/cdn/README.md) |
| 缓存与下载 | 各机器独立设置内存与磁盘上限。支持大文件流式写盘、单段 Range、强 ETag 分片复用和本机热点请求合并 | [两级缓存](apps/cdn/README.md#按机器配置两级缓存) |
| 订阅与正向代理 | sing-box 承载订阅，另有账号密码认证的 HTTP、CONNECT 和 SOCKS5。支持双栈公网出口、出口池、SOCKS5 UDP、线路组、配额、限速与按活跃来源 IP 计数的设备租约 | [代理运营](apps/console/README.md#代理运营) |
| 安全中心 | 站点 WAF、按 IP 限流、人机验证、服务级拒绝与豁免。可选主机 SSH 失败和端口探测采集、nftables 与 XDP 处置 | [主机防护与恢复](deploy/security.md) |
| 客户与运营 | 组织与项目权限、账户找回、员工 MFA、商品与套餐、下单、合同、续费、退款、对账、工单、公告、知识库和站内信 | [客户站](apps/portal/README.md) · [员工站](apps/console/README.md) |

**订阅协议**包括 VLESS、VMess、Trojan、Shadowsocks、Hysteria、Hysteria2、TUIC、Naive、AnyTLS 和 Mieru。开通前应使用目标客户端验证订阅格式、传输和证书。

**WAF 与大文件**需要按站点配置。内置规则支持 SQL 注入、XSS、正文和 JSON 检查。可选的 OWASP CRS 4.25.3 仍有[兼容性差异](docs/spec/fabric.md)。启用 CRS 的站点会跳过媒体缓存，严格响应检查的正文上限为 512 KiB。先用仅记录模式核对误报，再开启拦截。[规则与执行顺序](apps/cdn/README.md#waf-规则与生效顺序)

## 环境要求

发布包面向 **Linux amd64 和 arm64**，安装预编译包无需 Go、Rust 或 Node.js。控制面和节点请使用同一发行版本。

| 主机 | 交付物 | 运行条件 |
| --- | --- | --- |
| EdgeAPI | `edge-api-linux-<arch>.tar.gz` | systemd 或 Alpine OpenRC，持久 MariaDB、两个 HTTPS 网站、设备控制域名、隐式 TLS SMTP 中继 |
| EdgeAPI 容器 | `ghcr.io/starktomy/edgeplatform/edge-api:v1.0.1` | Docker Compose，外部数据库，挂载配置、密钥和证书。[容器部署](deploy/docker/edge-api/README.md) |
| 常规节点 | `edge-node-linux-<arch>.tar.gz` | glibc、systemd，工作进程需要 iproute2 的 `ss` |
| Alpine 节点 | `edge-node-alpine-<arch>.tar.gz` | 持久化 Alpine、musl、OpenRC、Python 3.12+、挂载命名空间、OpenSSL 3 和 libgcc。[依赖安装命令](deploy/edge-node.README.md#alpine-linux-and-openrc) |

每个节点包都包含 `edge-node`、`edge-router`、`edge-proxy` 和 `edge-cdn` 四个可执行文件。`edge-bird` 是启动系统 `/usr/sbin/bird` 的服务名。

- **主机安装器**需要 root。systemd 主机准备 Python 3.11.4+（支持 tarfile 的 data 过滤器）、Bash、OpenSSL、GNU tar、coreutils、awk、diff、util-linux 和 useradd。下载示例另用 curl。安装器不会修改现有 DNS 或开放防火墙端口。
- **控制机**可使用本机 MariaDB 或支持 TLS 的外部单写入口，已测试 MariaDB 11.8。模板使用客户站 TCP 8443、员工站 TCP 9443、控制通道 TCP 7443。代理到标准 443 时保留 Host 和 SNI，限制员工入口来源。
- **路由节点**另装 BIRD 2、iproute2 和 WireGuard 工具，内核需支持 WireGuard。接入前确认原有 BIRD 服务、接口和端口无冲突，保留独立救援通道。
- **CDN 节点**为 HTTPS 开放 TCP 443，访客 HTTP/3 另开同端口 UDP。选择 `h3` 回源还需放行到指定源站的 UDP，并核对源站证书、Host 和 TLS 服务名。

## 快速开始

**已有 1Panel、MariaDB 和 OpenResty** 可直接使用[单机编排与安装说明](deploy/docker/1panel/README.md)。下载 [v1.0.1 的 1Panel 部署包](https://github.com/Starktomy/EdgePlatform/releases/download/v1.0.1/edge-api-1panel.zip)，使用 `docker-compose.yml` 通过 Docker 网络连接 MariaDB TCP 3306。安装时无需填写域名，节点控制域名在「平台设置 → 节点控制」中填写。客户站与管理站分别提供 `127.0.0.1:8080` 和 `127.0.0.1:8081` 两个 HTTP 回源地址，公网 HTTPS 由你的 OpenResty 处理。

以下用一台全新 systemd 控制机和一台独立节点示范。全程以 root 在每台主机的空目录中执行。已有环境请先看[升级与恢复](#升级与恢复)。

### 1. 下载并校验

在控制机设 `COMPONENT=api`。随后在节点上重新执行这段命令，将其改为 `COMPONENT=node`。脚本会按 CPU 和发行版选择安装包。先从[发布页](https://github.com/Starktomy/EdgePlatform/releases/tag/v1.0.1)确认版本和来源，独立核对摘要。随包清单用于检测下载及解包损坏。

```bash
set -eu
VERSION=v1.0.1
COMPONENT=api
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Unsupported architecture" >&2; exit 1 ;;
esac
TARGET=linux
if [ "$COMPONENT" = node ] && [ -f /etc/alpine-release ]; then
  TARGET=alpine
fi
ARCHIVE="edge-$COMPONENT-$TARGET-$ARCH.tar.gz"
BASE="https://github.com/Starktomy/EdgePlatform/releases/download/$VERSION"
curl -fSL "$BASE/SHA256SUMS" -o SHA256SUMS
curl -fSL "$BASE/$ARCHIVE" -o "$ARCHIVE"
EDGE_RELEASE_SHA256=$(awk -v f="$ARCHIVE" '$2 == f {print $1}' SHA256SUMS)
export EDGE_RELEASE_SHA256
printf '%s  %s\n' "$EDGE_RELEASE_SHA256" "$ARCHIVE" | sha256sum --strict -c -
mkdir package
tar --no-same-owner --strip-components=1 -xzf "$ARCHIVE" -C package
(cd package && sha256sum --strict --quiet -c SHA256SUMS)
```

### 2. 启动 EdgeAPI

**已有控制端升级**　先备份数据库、集群密钥和配置，按[升级说明](deploy/README.md)完成迁移 `026`。原 SMTP 配置和密码文件保留到后台导入并验证发信成功。新装从下文开始。

在控制机启动 MariaDB，确认 root 可通过本机 Unix socket 登录，已安装 `mariadb` 客户端，模板中的库名和服务账号尚未使用。

```bash
INPUT=/root/edge-bootstrap
install -d -m 0700 "$INPUT"
install -m 0600 package/edge-api.single.json "$INPUT/server.json"
```

将以下安装命令中的邮箱换成能接收 MFA 邮件的地址。编辑 `server.json`，替换客户站、员工站、控制域名和数据库 socket。保留模板内安装路径。将 `portal.pem`、`portal.key`、`console.pem`、`console.key` 和 `admin-password` 放入同一目录，由 root 持有，权限 `0600`。两个网站的证书链须受本机信任，员工密码至少 12 个字符且不超过 72 个 UTF-8 字节。本机模式会生成数据库密码。

```bash
package/setup-systemd.py single "$ARCHIVE" "$VERSION" "$INPUT" \
  --admin-email network-admin@example.net
runuser -u edge-api -- /opt/edge-api/current/edge-api ready \
  --config /etc/edge-api/server.json
```

安装器创建数据库、迁移至 `026`、生成集群密钥和设备 CA，再启动服务并检查两个网站。备份数据库和密钥后清理临时密码。按模板直连时，分别访问 `https://portal.example.net:8443` 和 `https://console.example.net:9443` 对应的实际域名。

首次部署请在控制机执行以下命令，使用创建超级管理员时的邮箱。打开命令输出的管理站网址，输入管理员邮箱、密码和 10 分钟有效的授权码，在页面[配置 SMTP](deploy/README.md#首次配置邮件)。之后由超级管理员在「平台设置 → 邮件与通知」修改。

```bash
runuser -u edge-api -- /opt/edge-api/current/edge-api smtp-setup \
  --config /etc/edge-api/server.json --email network-admin@example.net
```

**其他部署方式**可选 [Docker Compose](deploy/docker/edge-api/README.md) 或[多副本安装](deploy/README.md#多副本)。容器部署先准备挂载文件、密钥和迁移。若镜像访问受限，请使用有包读取权限的账号[登录 GHCR](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)。多副本使用 `edge-api.example.json`，首台执行 `init`，其他主机以 `join` 加入同一集群。Alpine 主机使用 `package/setup-openrc.py`。在 1Panel 单独安装 MariaDB 和 OpenResty 时，可用[单机编排与初始化脚本](deploy/docker/1panel/README.md)。

### 3. 注册第一台机器

初始 `superadmin` 可以管理网络审批和直接发布网络计划。设备管理使用独立的 `machine` 角色。按[员工账号说明](deploy/README.md#配置并启动副本)准备 `/run/edge-staff/password`，文件归 `edge-api` 且权限为 `0400`，将命令中的邮箱替换为操作员邮箱，创建账号后清理临时密码。

```bash
runuser -u edge-api -- /opt/edge-api/current/edge-api create-staff \
  --config /etc/edge-api/server.json --role machine \
  --email machine-operator@example.net --password-file /run/edge-staff/password
```

1. 在节点上将第一步的 `COMPONENT` 改为 `node`，下载并校验节点包。保留同一终端中的 `ARCHIVE`、`VERSION` 和 `EDGE_RELEASE_SHA256`。
2. 以设备管理员登录员工站，在「边缘节点」创建 Machine，填入名称和故障域。需要账号密码代理时为该机选择正向代理职责。
3. 在节点执行 `install -d -m 0700 /root/edge-enroll`。通过可信渠道只复制控制机的 `/etc/edge-api/cluster/machine-ca.pem` 公共证书到此目录。CA 私钥留在控制面。
4. 签发一次性注册令牌，保存为同目录的 `enrollment.token`。两个文件均由 root 持有，权限 `0600`。继续按下一节选择模块，安装器完成注册后会移除输入令牌。

## 统一配置

**Machine 是统一配置的目标。** 控制面用 [`server.json`](deploy/edge-api.single.json) 管理站点、数据库和控制入口。节点本机限定可启用的模块、源站地址和资源上限。管理员在控制台发布 BGP 计划、CDN 快照和代理线路，EdgeNode 按机器接收并返回实际执行结果。

### 最小三模块节点

全新的 Alpine 节点可使用[一键安装脚本](deploy/edge-node.README.md#alpine-linux-and-openrc)自动安装依赖并启用所选服务。手工按包安装时，在**校验完节点包的同一终端**运行以下命令，生成安装器直接读取的 `cdn.env` 和 `proxy.env`。先设置 `NODE_IP` 为本机可绑定的 IPv4，`ORIGIN_IP` 为另一台主机上已获授权的固定公网 IPv4，`CONTROL` 为真实控制地址（含端口）。示例以节点 IPv4 作为 BGP Router ID，需在网络内唯一。公网或私网混合环境可单独指定 `ROUTER_ID`。

```bash
set -eu
umask 077
: "${NODE_IP:?请设置本机 IPv4}"
: "${ORIGIN_IP:?请设置已授权的固定公网源站 IPv4}"
: "${CONTROL:?请设置控制地址，例如 control.example.net:7443}"
: "${ARCHIVE:?请在同一终端下载并校验节点包}"
: "${EDGE_RELEASE_SHA256:?缺少节点包摘要}"
INPUT=/root/edge-enroll
cat > "$INPUT/cdn.env" <<EOF
EDGE_CDN_ARGS="--machine @MACHINE_ID@ --listen $NODE_IP:443 --allow-origin $ORIGIN_IP:443 --http3 --memory-cache-bytes 33554432 --disk-cache-bytes 1073741824"
EOF
cat > "$INPUT/proxy.env" <<'EOF'
EDGE_PROXY_ARGS="--allow-target 127.0.0.1:18080"
EOF
INSTALLER=package/setup-systemd.py
if [ -f /etc/alpine-release ]; then INSTALLER=package/setup-openrc.py; fi
"$INSTALLER" node "$ARCHIVE" "$VERSION" "$INPUT" \
  --endpoints "$CONTROL" --modules router,proxy,cdn --router-id "${ROUTER_ID:-$NODE_IP}"
```

多副本的 `CONTROL` 可用逗号分隔，例如 `control-a.example.net:7443,control-b.example.net:7443`。安装器会用注册结果替换 `@MACHINE_ID@`。注册状态保存在 `/var/lib/edge-node`。只跑 CDN 时保留 `cdn.env` 和 `--modules cdn`，移除 `--router-id`，无需安装 BIRD。

| 本机设置 | 初始行为 |
| --- | --- |
| `--modules router` 与 `--router-id` | 初始化 BIRD，不自动宣告前缀。默认无需 `router.env`。只有发布启用 BGP 的骨干链路后才配置 WireGuard |
| `cdn.env` | 允许指定源站的 443 端口，启用访客 HTTP/3。内存 32 MiB、磁盘 1 GiB 是本机默认值及下发上限，进程和文件系统另需预留空间 |
| `proxy.env` | 仅允许连接本机测试目标 `127.0.0.1:18080`。获准提供公网出口后，将该行替换为 `EDGE_PROXY_ARGS="--public-egress"` 并重启代理工作进程。出口授权与入口监听独立配置 |

### 首次发布与验收

在「边缘节点」确认机器在线、三个模块可达，执行一次「链路探测」并核对新回执。按职责创建 `network`、`cdn` 和 `proxy` 员工，再分别开通业务。

1. **BGP 与 WireGuard**　由 `network` 员工登记前缀授权，填写本机 ASN、Router ID、邻居、导入策略和导出前缀。生成计划并检查差异。默认一人提交，另两人审批。`superadmin` 可直接发布或切换审批要求。发布后核对 BGP 邻居、双方链路与内核路由。
2. **CDN**　为具备权益的项目验证域名，配置证书、源站地址与回源 Host。源站必须在本机许可表内，回环、私网、本机地址和[特殊用途地址](contracts/netpolicy/excluded.cidr)会被拒绝。选择该机器放置站点，设置正数缓存 TTL，发布与 `--listen` 一致的整机快照。确认回执为 `verified`，再对可缓存路径连续请求两次，核对 `X-Edge-Cache`。**空快照会将这台机器上的站点全部下线。**
3. **sing-box**　由 `proxy` 员工新建订阅服务，如 VLESS/TCP，选择已上报 `singbox_v1` 的机器。添加入口、建立线路组、授权项目权益并发布。示例可用回环客户端访问指定的本机测试目标。对外服务前应配置 TLS 证书和受控入口，验证真实客户端连接、流量计量及限额。

<details>
<summary>查看 BGP、CDN 和 sing-box 的最小 API 请求体</summary>

下面三份 JSON 分别用于创建变更、站点和服务。将示例编号、地址、域名和 ASN 换成自己的值，再按上面的流程绑定机器并发布。认证与写请求头见[常用 API](#常用-api)。

**员工站** `POST /api/v1/admin/bgp/changes` 创建单邻居变更。先建立会话，保持导入、导出列表为空，禁止收发路由，也不写入内核 FIB。

```json
{
  "machine_id": "11111111111111111111111111111111",
  "config": {
    "enabled": true, "bgp_enabled": true,
    "local_asn": 64512, "router_id": "192.0.2.10", "fib_mode": "none",
    "peers": [{
      "local_ip": "192.0.2.10", "peer_ip": "192.0.2.1", "peer_asn": 64513,
      "multihop": 1, "max_prefixes": 100, "import_prefixes": [], "export_prefixes": []
    }]
  }
}
```

**客户站** `POST /api/v1/projects/{project}/cdn/sites` 创建待验证站点。将 `YOUR_PUBLIC_ORIGIN_IP` 换成 `cdn.env` 中许可的源站 IP，保存首次响应中的 TXT 验证值。

```json
{
  "entitlement_id": "22222222222222222222222222222222",
  "domain": "www.example.net",
  "origins": [{
    "scheme": "https", "host": "YOUR_PUBLIC_ORIGIN_IP", "port": 443,
    "host_header": "origin.example.net", "tls_name": "origin.example.net", "weight": 1
  }]
}
```

**员工站** `POST /api/v1/admin/proxy/services` 创建 VLESS/TCP 服务。使用返回的 `resource_id` 建立入口，配置与服务域名匹配的证书并授权线路组。

```json
{
  "name": "vless-tls", "protocol": "vless", "min_ready": 1,
  "template_id": "33333333333333333333333333333333",
  "link_transport": "tcp", "security_mode": "tls",
  "client_options": {"server_name": "proxy.example.net"}
}
```

</details>

完整配置见[控制面模板和密钥](deploy/README.md#生成与分发密钥)、[多副本模板](deploy/edge-api.example.json)、[节点参数](deploy/edge-node.README.md)、[网络规划](docs/spec/fabric.md)、[CDN 快照与缓存](apps/cdn/README.md#按机器配置两级缓存)和[代理线路与出口](apps/console/README.md#代理运营)。

## 运维与可观测性

### 常用 API

两个网站都提供 `GET /readyz`，应分别探测并检查 HTTP 200。下表业务接口使用相应站点的登录会话和权限。路径中的花括号需替换成真实编号。写请求使用同源 `Origin`、会话 Cookie、`X-CSRF-Token`、`Idempotency-Key` 和 JSON 正文。同一操作重试时保留原键和请求体。

| 目的 | 站点 | 方法与路径 |
| --- | --- | --- |
| 检查机器、模块和缓存 | 员工 | `GET /api/v1/admin/machines/{id}` |
| 发起只读探测并取回执 | 员工 | `POST /api/v1/admin/machines/{id}/probes`，正文为 `{}`，再调用 `GET /api/v1/admin/machines/{id}/probes/{job}` |
| 核对 Peer 配置与运行健康 | 员工 | `GET /api/v1/admin/bgp/peers` 和 `GET /api/v1/admin/bgp/health` |
| 查看站点访问与 WAF 命中 | 员工 | `GET /api/v1/admin/cdn/sites/{site}/access-logs` 和 `GET /api/v1/admin/cdn/sites/{site}/waf-events` |
| 查看代理用量 | 员工 | `GET /api/v1/admin/proxy/usage` |
| 定向清理缓存 | 客户 | `POST /api/v1/projects/{project}/cdn/sites/{site}/purges` |
| 预热缓存 | 客户 | `POST /api/v1/projects/{project}/cdn/sites/{site}/prefetches` |

清理与预热共用以下正文。清理先使指定路径失效，预热会主动拉取对象。提交后要检查目标机器执行结果。

```json
{"paths":["/assets/main.css","/assets/app.js"]}
```

查阅[接口清单](contracts/http/routes.csv)或 [OpenAPI](contracts/http/openapi.json) 时，选择标记为「本地已实现」或 `x-implementation: local` 的操作。

### 重连、路由与日志

业务配置变更通过控制台发布。修改本机管理进程参数或需要重建控制连接时，只重启 `edge-node`，随后在员工站核对新的会话代次、遥测时间与探测回执。

```bash
# 在节点上执行
if [ -f /etc/alpine-release ]; then
  rc-service edge-node restart
  rc-service edge-node status
else
  systemctl restart edge-node.service
  systemctl is-active edge-node.service
  journalctl -u edge-node -u edge-router -u edge-cdn -u edge-proxy -n 100 --no-pager
fi
```

```bash
# 仅在路由节点上执行
birdc -s /run/edge-bird/bird.ctl show protocols
birdc -s /run/edge-bird/bird.ctl show bfd sessions
wg show all latest-handshakes
ip -6 route show default
```

控制机使用 `journalctl -u edge-api -f`，容器部署在 Compose 目录执行 `docker compose logs --tail 100`。OpenRC 查看本机 syslog。CDN 的 `--access-log` 可额外输出访问摘要，默认关闭。启用[主机防护](deploy/security.md)前，先固定策略公钥和救援网段。Alpine 使用 rsyslog 传送本地事件，并独立运行 `edge-node-security`。

### 指标与告警

「边缘节点 → 系统与资源 → CDN」显示内存和磁盘占用、命中率、淘汰次数、合并请求及写入状态。EdgeNode 每 30 秒完整采样，每 5 秒检查 CDN 数据变化。页面可见时每 4 秒刷新。累计值会在工作进程重启后重置，判断故障时应同时检查采样时间和进程版本。

当前版本没有内置 Prometheus `/metrics` 端点或 Grafana 仪表盘。已有监控系统可以分别探测两个 `/readyz`，用主机采集器获取资源指标，再由受控的外部适配器只读采集 `modules[].cdn_cache` 和 BGP 健康数据供 Prometheus 抓取。在 Grafana 关注副本不可用、遥测过期、邻居离线、缓存写入失败和磁盘余量。避免把令牌、完整 URL 或客户 IP 放入指标标签。

### 升级与恢复

1. 加密备份 MariaDB、集群主密钥、设备 CA 和配置，先在独立空库验证恢复。排空旧副本的任务和写入，由一台部署机执行数据库迁移，核对版本 `026` 与结构摘要。
2. 启动同版本的 EdgeAPI 副本，逐台确认双站就绪、设备重连和探测回执，再恢复入口流量。数据库版本不兼容时，回退程序还需恢复兼容的数据库。
3. 分批升级节点。仅更新控制器时使用 `package/upgrade.sh --controller-only node "$ARCHIVE" "$VERSION"`。脚本发现活跃工作进程或单元需要更新时会中止，改用常规升级。无人值守更新另用带序号和期限的签名通道。

[滚动更新与回退](deploy/README.md#滚动更新与回退) · [备份与恢复演练](deploy/README.md#备份与恢复演练) · [签名自动升级](deploy/updates.md)

## 性能基准

以下为 [`54fc7f7`](https://github.com/Starktomy/EdgePlatform/commit/54fc7f7805ce5dc0bea72c49174ccc1184e741b9) 的 Linux amd64 发布模式构建在 **同机回环** 上的短测。AMD EPYC 7643，5 个可用逻辑 CPU，工作进程绑定 2 个，负载客户端使用另外 3 个。各场景单独预热，取三轮中位数，吞吐仅计已校验的有效载荷。

| 场景 | 负载 | QPS | 吞吐 |
| --- | --- | ---: | ---: |
| CDN 内存热命中 | HTTPS / HTTP/1.1，16 条长连接，4 KiB 正文 | 28,388 | 0.930 Gbit/s |
| CDN 文件缓存热命中 | 同上，1 MiB 正文，文件位于 tmpfs | 761 | 6.383 Gbit/s |
| edge-proxy 内嵌 sing-box | VLESS/TCP，4 条并发流，每条 1 GiB，未启用 TLS | — | 27.52 Gbit/s |

CDN 计时未包含握手、冷回源和 CRS 检查。文件缓存结果不代表物理盘性能。部署容量需要在真实网络、存储和加密配置下复测。[环境、校验方法与各轮原始数据](docs/reference/v1-benchmarks.md)

## 路线图与开发

| 状态 | 工作范围 |
| --- | --- |
| 已实现 | 对等 EdgeAPI、机器注册和回执、独立工作进程、路由与骨干链路管理、订阅与正向代理、CDN 发布与回滚、分层缓存、安全中心和客户运营 |
| 已有验证 | [双节点路由](docs/live-routing-2026-12-29.md)、[Alpine 与容器](docs/live-alpine-2026-12-30.md)、[隔离安全策略](docs/live-security-2026-12-30.md)、[本地业务流程](docs/review-2026-12-29.md) |
| 上线前按环境验收 | 跨主机入口与数据库故障切换、真实 DNS 线路与公网 ACME、商户支付与退款、十种协议的目标客户端、全表容量和持续负载 |
| 规划中 | 骨干拓扑、区域 Anycast 与 GeoDNS 目前提供只读预览。后续推进跨区域联动和故障演练，评估客户隧道接入与 IPv6 Transit |

### 本地编译与测试

在 Linux 仓库根目录准备 Go 1.27.5、Rust 1.94.1（rustfmt、Clippy）、Node.js 22.12+、npm、Python 3.12+、C 编译环境、Make、CMake、Perl、pkg-config 和 OpenSSL 开发文件。

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
npm --prefix apps/portal ci
npm --prefix apps/console ci
make check docs web
make cdn-check
make api-bundle node-bundle
```

构建产物位于 `dist/`。使用独立、可丢弃的 MariaDB 测试实例设置 `TEST_DB_SOCKET` 后再运行 `make integration`。开发站点、浏览器验收和网络命名空间测试见[开发手册](docs/development.md)。

### 贡献

通过 [Issue 模板](https://github.com/Starktomy/EdgePlatform/issues/new/choose)说明版本、架构、复现条件、预期和实际结果。提交前移除凭据、私钥、客户数据和真实网络配置。按模块拆分提交，为行为变化补充测试，接口和数据结构变化同步更新契约及文档。PR 中说明验证范围、兼容性和回退方式。

[开发规范](docs/spec/standards.md) · [参考项目对照与优化方向](docs/reference/edge-platform-comparison.md)

## 使用与合规声明

仅在获授权的机器、网络、前缀和域名上部署。宣告路由前核实前缀归属、ASN 授权、上游过滤和撤回路径。提供代理或 CDN 服务前，确认客户身份、出口范围、访问控制、滥用响应和日志保留策略符合当地法律及服务商协议。请勿开放匿名代理、宣告未授权前缀或将主机防护用于未经授权的网络。
