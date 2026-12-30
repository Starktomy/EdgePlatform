# EdgePlatform

EdgePlatform 统一管理代理、CDN 和运营网络。客户通过 EdgePortal 购买套餐、管理项目和使用服务。员工通过 EdgeConsole 管理机器、发布配置、处理订单和工单。BGP 与骨干 WireGuard 由授权的网络管理员操作。

**部署入口** · [systemd 一键安装](deploy/README.md#systemd-一键安装) · [EdgeAPI Docker Compose](deploy/docker/edge-api/README.md) · [Alpine OpenRC](deploy/edge-node.README.md#alpine-linux-and-openrc) · [EdgeNode 安装与升级](deploy/edge-node.README.md) · [安全中心](deploy/security.md) · [开发与测试](docs/development.md)

**上线前检查** · [安全审查、验证范围和升级清单](docs/security-review-2026-12-29.md)。当前版本要求数据库迁移 `025`。CDN 仅接受符合地址策略的固定公网源站，升级前请核对节点许可表及历史站点配置。

## 生产拓扑

EdgeAPI 支持单机和多副本。两种模式都可接入多台 EdgeNode，机器数量与控制面副本数量相互独立。每台 EdgeNode 可按职责启用路由、代理和 CDN。

| 部署方式 | 配置 | 可用性 |
| --- | --- | --- |
| 单机 | 一台 EdgeAPI、一个设备控制域名，本机 MariaDB 或外部写库。两个网站可直接使用 HTTPS | 控制机停机期间无法登录或发布新配置 |
| 多副本 | 两台及以上对等 EdgeAPI，共用网站域名、MariaDB 单写入口、集群主密钥和设备 CA。每台有独立控制地址和证书 | 节点断线时切换其他控制地址。网站入口和数据库需单独部署冗余 |

下图为多副本示例。

```mermaid
flowchart TB
    Portal[客户域名] -->|HTTPS| LB[冗余网站入口]
    Console[员工域名] -->|HTTPS| LB
    LB --> A[EdgeAPI A]
    LB --> B[EdgeAPI B]
    A <--> DB[(MariaDB 单写入口)]
    B <--> DB
    Node[EdgeNode] -->|双向 gRPC + mTLS| A
    Node -.->|故障重连| B
    Node <-->|Unix socket| Router[edge-router]
    Node <-->|Unix socket| Proxy[edge-proxy · sing-box]
    Node <-->|Unix socket| CDN[edge-cdn · Pingora]
    Router --> Bird[BIRD 2]
    Router --> WG[内核 WireGuard]
    Bird --> FIB[Linux 路由表]
    Clients[代理客户端] ==> Proxy
    Visitors[网站访客] ==> CDN
```

每台控制机运行一个完整的 `edge-api serve`。每个副本同时提供两站 HTTPS、设备 gRPC、订单履约、证书和配置续期。副本通过 MariaDB 事务和租约协调任务。生产环境建议把至少两个副本放在不同主机上，网站入口、数据库写入口和备份也各自配置冗余与恢复路径。

| 入口 | 默认示例 | 部署要求 |
| --- | --- | --- |
| 客户站 | `portal.example.net` → `8443` | 入口按域名回源，保留 Host 和 SNI |
| 员工站 | `console.example.net` → `9443` | 独立域名、Cookie 和员工 MFA |
| 设备控制 | `control-a.example.net:7443`、`control-b.example.net:7443` | EdgeNode 主动连接，注册后使用设备证书，断线后切换副本 |
| 数据库 | `writer.db.example.net:3306` | 所有副本使用同一可写主库，远程连接使用 TLS |
| 邮件 | `mail.example.net:465` | 隐式 TLS，支持注册、密码找回和员工验证码 |

## 获取发布包

发布工作流面向 Linux `amd64` 和 `arm64`。选择同一版本、与主机架构匹配的文件。EdgeAPI 包包含两个网站、数据库基线、配置模板、密钥脚本、服务定义和 Compose 文件。EdgeNode 按发行版区分安装包，每个包包含控制进程、三个工作进程、对应的服务定义和升级脚本。BIRD 2 由路由主机的软件包管理器安装。

| 用途 | 交付物 |
| --- | --- |
| 控制面 systemd 或 OpenRC | `edge-api-linux-<arch>.tar.gz` |
| 控制面 Docker，基于 Alpine | `ghcr.io/starktomy/edgeplatform/edge-api:<tag>` |
| 节点 systemd，glibc | `edge-node-linux-<arch>.tar.gz` |
| 节点 OpenRC，Alpine musl | `edge-node-alpine-<arch>.tar.gz` |
| 文件完整性 | Release 的 `SHA256SUMS` 和各包内部的清单 |

Alpine 节点使用独立的 OpenRC 服务。EdgeAPI 容器自带 Alpine 用户空间，宿主机可使用其他支持 Docker 的 Linux 发行版。[BuyVM 节点与 EdgeAPI 容器验收记录](docs/live-alpine-2026-12-30.md)

以下示例在空目录中使用 GitHub CLI 下载控制面包。将 `VERSION` 替换为实际版本，`ARCH` 对应 `x86_64` 或 `aarch64`。在节点主机将 `COMPONENT` 换为 `node`。Alpine 节点还需将 `TARGET` 改为 `alpine`，并先安装 [GNU 工具及 OpenRC 依赖](deploy/edge-node.README.md#alpine-linux-and-openrc)。安装前对照可信的发布记录核对摘要。

```bash
set -eu
VERSION=vX.Y.Z
ARCH=amd64
COMPONENT=api
TARGET=linux
ARCHIVE="edge-$COMPONENT-$TARGET-$ARCH.tar.gz"
gh release download "$VERSION" --repo Starktomy/EdgePlatform --pattern "$ARCHIVE" --pattern SHA256SUMS
EDGE_RELEASE_SHA256=$(awk -v file="$ARCHIVE" '$2 == file {print $1}' SHA256SUMS)
export EDGE_RELEASE_SHA256
printf '%s  %s\n' "$EDGE_RELEASE_SHA256" "$ARCHIVE" | sha256sum --strict -c -
mkdir package
tar --no-same-owner --strip-components=1 -xzf "$ARCHIVE" -C package
(cd package && sha256sum --strict --quiet -c SHA256SUMS)
```

## 部署 EdgeAPI

### systemd 一键安装

适用于全新主机。按[输入文件清单](deploy/README.md#systemd-一键安装)准备 root 私有目录，设置域名并放好网站证书、SMTP 凭据及可选的员工初始密码。单机以 `package/edge-api.single.json` 为模板，使用已启动的本机 MariaDB 时会自动建库和创建低权限账号。多副本以 `package/edge-api.example.json` 为模板，使用共享的 TLS 写库和独立的迁移账号。每台主机只执行符合其职责的一条命令。

```bash
# 单机
package/setup-systemd.py single "$ARCHIVE" "$VERSION" /root/edge-bootstrap --admin-email network-admin@example.net

# 多副本首台
package/setup-systemd.py init "$ARCHIVE" "$VERSION" /root/edge-bootstrap --control-host control-a.example.net --admin-email network-admin@example.net

# 将首台的 cluster 目录安全分发后，在其他主机分别执行
package/setup-systemd.py join "$ARCHIVE" "$VERSION" /root/edge-bootstrap --control-host control-b.example.net
```

脚本验证发布包、创建服务账号、准备集群密钥与本机证书、按模式迁移或核对数据库，最后启用服务并验证双站就绪。指定 `--admin-email` 时从 `admin-password` 文件读取密码并创建网络超级管理员。省略该选项可稍后手动创建员工。安装完成后备份密钥，核验邮件、设备注册与探测。已有安装请使用[升级流程](deploy/README.md#滚动更新与回退)。

### Docker 或手工准备

以下步骤适用于 Docker Compose 和需要定制的 systemd 部署。一键安装成功后可直接[接入节点](#接入-edgenode)。

1. 准备两个网站域名、每个控制副本的独立设备域名、HTTPS 证书和 SMTP 中继。用 `keys.sh init` 创建一套集群主密钥和设备 CA，再用 `keys.sh issue` 为每个副本签发独立的设备服务证书。加密备份密钥和 CA。[密钥分发](deploy/README.md#生成与分发密钥)
2. 创建 MariaDB 空库，分别配置迁移和运行账号。用同版本 `edge-api migrate` 在一台部署机上执行一次。现有库先备份并验证恢复。当前迁移版本为 `025`，服务启动会核对迁移和结构摘要。[数据库初始化](deploy/README.md#初始化-mariadb)
3. 按 `edge-api.example.json` 准备各副本的 `/etc/edge-api/server.json`，使用一致的站点域名、控制地址列表与集群密钥。通过 `create-staff` 创建具名员工，按职责分配角色。[副本配置](deploy/README.md#配置并启动副本)
4. 选择下面一种方式逐台启动。两个网站的 `/readyz` 均返回 200 后，将该副本加入入口。再验证邮件送达、员工登录、设备注册和控制副本切换。[入口配置](deploy/README.md#接入负载均衡和节点)

### Docker Compose

使用包内 `docker/edge-api/compose.yaml`。容器以 UID 和 GID `10001` 运行，根文件系统只读。配置、证书和密钥通过目录挂载，私钥、密码和主密钥由运行 UID 持有，权限 `0400` 或 `0600`。容器内两个网站分别监听 `0.0.0.0:8443` 和 `0.0.0.0:9443`，主机侧绑定私网地址。迁移和员工创建使用单次容器。[完整命令](deploy/docker/edge-api/README.md)

```bash
export EDGE_VERSION="$VERSION"
export EDGE_WEB_BIND=192.0.2.11
cd package/docker/edge-api
docker compose pull
docker compose up -d --wait --wait-timeout 120
docker compose ps
```

### 手工配置后的 systemd 安装

按手册创建 `edge-api` 服务账号并准备上述配置。在新主机上，包内 `install.sh` 会安装版本目录、切换 `current` 并启动服务。手工安装和脚本安装二选一。[安装与回退](deploy/README.md#systemd-安装)

```bash
package/install.sh api "$ARCHIVE" "$VERSION"
runuser -u edge-api -- /opt/edge-api/current/edge-api ready --config /etc/edge-api/server.json
```

`edge-api ready` 直连本副本的两个监听地址，用对应站点的公开域名验证 TLS 和 HTTP 路由。可以在负载均衡器摘除副本后用同一命令确认它何时恢复。

## 接入 EdgeNode

机器管理员在员工站创建 Machine，签发一次性注册令牌。每台机器只注册一次。节点持久化机器证书、状态和待确认回执，默认目录为 `/var/lib/edge-node`。注册后删除本地令牌。按主机职责准备环境文件，安装器只启用选定模块。[节点注册、模块参数和安装](deploy/edge-node.README.md)

全新节点使用已校验的 **EdgeNode 包和对应摘要**。将设备 CA 公共证书及一次性令牌放到 `/root/edge-enroll`。下例安装独立控制进程。多副本用逗号分隔控制地址，路由节点增加 `--modules router --router-id 192.0.2.10`，请替换为本机的 Router ID。以下示例使用 [systemd](deploy/edge-node.README.md#automated-systemd-setup)。[Alpine 节点](deploy/edge-node.README.md#alpine-linux-and-openrc)将入口替换为 `package/setup-openrc.py`，参数相同。

```bash
package/setup-systemd.py node "$ARCHIVE" "$VERSION" /root/edge-enroll --endpoints control.example.net:7443
```

| 节点职责 | 独立常驻服务 | 业务进程数 |
| --- | --- | ---: |
| 设备管理 | `edge-node` | 1 |
| 代理 | `edge-node`、`edge-proxy` | 2 |
| CDN | `edge-node`、`edge-cdn` | 2 |
| 路由 | `edge-node`、`edge-router`、`edge-bird` | 3 |
| 路由、代理和 CDN | 上述全部服务 | 5 |

**EdgeNode 统一管理配置和回执，systemd 或 OpenRC 独立管理进程。** 上表只统计业务进程。OpenRC 还为各服务运行监督和日志进程。修改控制连接时只重启 EdgeNode。路由节点可在操作前后核对会话建立时间、隧道握手与内核下一跳。

按需开启主机防护后，Alpine 会额外运行独立的 `edge-node-security`，通过 rsyslog 接收本机事件。systemd 主机通过套接字按需启动防护任务。[主机防护部署与恢复](deploy/security.md#仅在本机授权主机防护)

```bash
if [ -f /etc/alpine-release ]; then
  rc-service edge-node restart
  rc-service edge-node status
else
  systemctl restart edge-node.service
  systemctl is-active edge-node.service
fi
birdc -s /run/edge-bird/bird.ctl show protocols
birdc -s /run/edge-bird/bird.ctl show bfd sessions
wg show all latest-handshakes
```

控制连接恢复前，配置发布和回执上报会等待。BIRD 维护 BGP 和 BFD，Linux 内核继续转发。CDN 继续使用有效站点配置。开启全局连接或设备限制的代理账号依赖在线租约，新连接在 2 秒的申请期限内等待控制通道，超时后拒绝接入。已有连接受当前授权和租约期限约束。

## 开通与运营

- **代理**支持订阅和账号密码两类服务。订阅由 sing-box 承载 VLESS、VMess、Trojan、Shadowsocks、Hysteria、Hysteria2、TUIC、Naive、AnyTLS、Mieru。正向代理支持 HTTP、CONNECT 与 SOCKS5，公网出口需显式启用，可用双栈地址和 SOCKS5 UDP。设备数按活跃来源 IP 去重。运营侧可管理线路组和共享出口池，节点本地授权可使用的源地址。[代理运营](apps/console/README.md#代理运营)
- **CDN**由 Rust/Pingora 处理 HTTPS、HTTP/2、可选 HTTP/3（QUIC）、缓存、WAF 和多源站切换。每台机器可独立设置[内存和磁盘缓存上限](apps/cdn/README.md#按机器配置两级缓存)。小对象可进入两层，大文件支持流式写盘、单段 Range 读取和带强 ETag 的分片复用。相同冷请求可在本机合并。员工在「边缘节点」查看缓存占用、命中率和淘汰次数。访客 HTTP/3 需在节点加 `--http3` 并放行与 HTTPS 同端口的 UDP。HTTP/3 回源单独选择 `h3`，需要可信证书和到源站的 UDP 通路。客户可管理站点、发布、回滚、预热与清理。[WAF](apps/cdn/README.md#waf-规则与生效顺序)支持 SQL 注入和 XSS 特征检测、正文与 JSON、组合条件、按 IP 限流、人机验证及地理规则。先绑定模板并以仅记录模式发布，核对安全事件和近 24 小时统计后再启用拦截。运营侧管理节点放置、证书和日志。自动签发和区域调度依赖 DNS 与 CA，DNSPod、Bunny 的真实线路及外部 ACME 仍需现场验收。[CDN 运行手册](apps/cdn/README.md)
- **安全中心**由超级管理员查看主机事件、WAF 规则命中与误报、24 小时趋势及各节点回执，可发布和撤销限时拒绝与自动处置豁免。OWASP CRS 4.25.3 在 Rust CDN 内按站点启用。systemd 和 Alpine OpenRC 节点均支持 SSH 失败与端口探测采集、nftables 和 XDP 自动执行。启用前在本机固定策略公钥，配置救援网段与专属入口。[运行边界和验收方法](deploy/security.md)
- **运营网络**由 `network` 角色管理前缀、邻居和骨干链路。默认由一人提交、另外两人审批。超级管理员可直接发布，也可在[网络变更审批](apps/console/README.md#网络变更审批)中切换全平台审批要求。`edge-router` 校验计划，协调 BIRD 和内核 WireGuard。只有已发布且启用 BGP 的骨干链路启用 WireGuard。BGP 支持 RPKI、BFD、ECMP 及全表、筛选、默认路由和空 FIB 策略。[BuyVM 与 DartNode 联合验收](docs/live-routing-2026-12-29.md)
- **商业运营**包括组织与项目权限、账号找回、MFA、套餐、下单、合同、续费、退款、工单、公告、知识库与站内信。订单履约后仍需检查节点发布和回执。启用真实扣款前，需完成商户环境的支付方式授权、追加验证和异常对账。[全流程验收记录](docs/review-2026-12-29.md)

## 升级与恢复

控制面先备份数据库和密钥，核对目标版本的迁移兼容性。逐台从入口摘除副本，升级后检查双站就绪、设备重连和新探测回执，再恢复流量。数据库恢复使用独立空库，并对恢复点之后的交易、授权和撤销逐项核对。[滚动升级与恢复](deploy/README.md#滚动更新与回退)

节点控制热修可从已校验的新包执行 `package/upgrade.sh --controller-only node "$ARCHIVE" "$VERSION"`。脚本核对已启用的工作进程、程序和单元文件，遇到差异会在切换前终止。常规升级按变化重启工作进程，BIRD 继续维护已有会话。脚本回退覆盖程序和单元，数据库、密钥与业务配置按各自恢复流程处理。无人值守升级另用带期限和序号的 Ed25519 签名通道。[自动升级](deploy/updates.md)

## 开发与维护

本地环境、构建、测试矩阵、代码索引和 Tag 发布流程见[开发手册](docs/development.md)。系统边界和协议见[架构设计](docs/architecture.md)、[接口清单](contracts/http/routes.csv)和[数据模型](docs/models/README.md)。

[EdgePlatform 与参考项目对照](docs/reference/edge-platform-comparison.md)汇总机器管理、代理、CDN、Alpine 主机防护、BGP 与 WireGuard 的实现取舍，并给出区域 Anycast 和 GeoDNS 的联合验收顺序。
