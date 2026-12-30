# 在 1Panel 部署 EdgePlatform 单机控制端

使用已有的 MariaDB 和 OpenResty。**默认选 `docker-compose.yml`，通过 Docker 网络连接 MariaDB 的 TCP 3306**。编排只运行一次性迁移任务 `migrate` 和常驻服务 `edge-api`。无需共享数据库目录、挂载 Socket 或将 3306 开放到公网。

| 服务 | 本机入口 | 对外访问示例 |
| --- | --- | --- |
| 客户站 | `http://127.0.0.1:8080` | `https://portal.example.net`，由你的 OpenResty 反代 |
| 管理站 | `http://127.0.0.1:8081` | `https://console.example.net`，建议限制管理来源 |
| 节点控制 | TCP `7443` | `control.example.net:7443`，EdgeNode 直连，注册后使用 mTLS gRPC |

**安装时无需填写任何公网域名**。客户站和管理站只提供 HTTP 回源，域名、HTTPS 证书与反代规则全部由你的 OpenResty 管理。上表中的域名仅为示例。节点控制域名在超级管理员登录后设置。未设置时，两个网站正常运行，节点 TLS 握手和注册令牌签发关闭。

已有安装请看[已有 1Panel 安装升级](#已有-1panel-安装升级)，按当前配置选择只改端口或迁移域名设置。

## 1. 准备目录和镜像

适用于**全新控制端**。使用 root 执行，准备 rootful Docker、Compose v2、Python 3.11+、Bash、GNU coreutils、OpenSSL 3 和已运行的 MariaDB。下文使用 MariaDB 11.8。默认 Docker 未启用用户命名空间重映射。

使用 amd64 离线包时，先确认 `/opt/edgeplatform` 不存在，再将 ZIP 解压到 `/opt`。不要覆盖已有安装。

```bash
unzip EdgePlatform-1Panel-Managed-amd64.zip -d /opt
cd /opt/edgeplatform
chmod 0700 .
sha256sum -c SHA256SUMS
docker load -i edge-api-1panel-amd64.tar.gz
```

编排从本机加载 `edgeplatform-api:local`，不会主动拉取镜像。此版本包含迁移 `026`、后台 SMTP 和节点控制设置。已发布的 `v1.0.0` 镜像缺少这些功能。请让迁移任务和常驻服务使用同一个新镜像。

<details>
<summary>从当前仓库源码构建并复制文件（amd64 或 arm64，使用离线包可跳过）</summary>

在对应架构的 Linux 主机上准备 Go 1.27.5、Node.js 22.12+、npm、Make 和 Docker BuildKit。在仓库根目录使用 Bash 执行。

```bash
(
  set -eu
  npm --prefix apps/portal ci
  npm --prefix apps/console ci
  make api-bundle
  docker build -t edgeplatform-api:local -f deploy/docker/edge-api/Dockerfile .
  mkdir -m 0700 /opt/edgeplatform
  cp deploy/docker/1panel/{.env.example,docker-compose.yml,docker-compose.socket.yml,prepare.py,upgrade.py,init-db.sh,staff.sh,README.md} /opt/edgeplatform/
  cp deploy/{keys.sh,edge-api.single.json,install-node-alpine.sh} /opt/edgeplatform/
)
cd /opt/edgeplatform
```

</details>

## 2. 填写 MariaDB 地址

先查看数据库容器名、所在网络和可用别名。将示例中的容器名换成实际名称。

```bash
cd /opt/edgeplatform
docker ps --format '{{.Names}}  {{.Image}}  {{.Networks}}'
docker inspect --format '{{range $net, $info := .NetworkSettings.Networks}}{{$net}}  {{json $info.Aliases}}{{println}}{{end}}' 1Panel-mariadb-xxxx
cp .env.example .env
```

编辑同目录的 `.env`，只需填写数据库连接参数和镜像名。进程环境中已导出的同名变量优先，准备和启动编排时保持一致。

```dotenv
EDGE_DB_MODE=tcp
EDGE_DB_NETWORK=1panel-network
EDGE_DB_HOST=mariadb
EDGE_DB_PORT=3306
EDGE_DB_NAME=edgeplatform
EDGE_DB_USER=edge_service
EDGE_DB_MIGRATOR_USER=edge_migrator
EDGE_API_IMAGE=edgeplatform-api:local
```

- `EDGE_DB_NETWORK` 填 MariaDB 所在的已有 Docker 网络。脚本读取该网络的 IPv4 网关作为本机反代的可信来源。请勿信任整个容器网段。
- `EDGE_DB_HOST` 填该网络内能解析的数据库主机名或 IP。端口单独填数据库监听端口。容器内的 `127.0.0.1` 指向容器自身。IPv6 地址无需方括号。
- **数据库 TCP 使用 TLS 1.2 或更高版本**，主机名或 IP 须匹配数据库证书的 SAN。若 MariaDB 使用私有 CA，请在执行下一步前把签发数据库证书的 CA 公共证书放到 `/opt/edgeplatform/db-ca.pem`，脚本会分别复制给两个服务。省略时使用镜像系统信任库。若数据库尚未启用 TLS 或证书不匹配，需先配置数据库端证书。不会降级到明文。
- 外部数据库也可使用上述配置。指定一个已有的可出站 Docker 网络。若数据库看到的是 NAT 后的地址，另填 `EDGE_DB_CLIENT_IP` 为数据库实际看到的客户端 IP，或由数据库管理员预建账号。

## 3. 初始化并启动编排

**新库**使用默认流程。确保库名和两个账号尚未使用。脚本自动生成独立密码，限制新账号的来源和权限，TCP 账号要求加密连接。

**已有空库及两个账号**可跳过创建 SQL。先在 `.env` 填写实际库名和账号名，将两个密码分别放进安装目录的 `db-password` 和 `migrator-password`，文件由 root 持有，权限 `0600` 或 `0400`，每个文件只写一行密码。运行账号仅需目标库的 SELECT、INSERT、UPDATE、DELETE 权限，迁移账号还需 CREATE、ALTER、REFERENCES。不要把密码写入 `.env` 或命令行。

```bash
cd /opt/edgeplatform
python3 prepare.py
# 只有生成了建库 SQL 且使用本机面板容器时才执行，换成实际容器名
if test -f state/create-db.sql; then bash init-db.sh 1Panel-mariadb-xxxx; fi
docker compose -f docker-compose.yml config --quiet
```

`prepare.py` 只初始化一次，检测到 `state/` 会停止。它保存随机生成的集群标识、密钥、设备 CA、应用配置、安装脚本模板和两个账号的密码文件。TCP 地址由 Compose 在运行时传入。已有部署显式指定的 `database.socket` 或 `database.address` 优先于环境变量。

`init-db.sh` 会先核对目标容器的网络和名称，再通过数据库容器自带客户端执行一次建库 SQL。它只在数据库容器内部管理账号，EdgeAPI 和迁移任务均使用 TCP。远端数据库或自定义管理凭据请跳过这条命令，通过可信客户端在目标库执行 `state/create-db.sql`。文件含密码，确认成功后删除。若部分语句已成功，先核对库及用户状态。

在 1Panel 的「容器 → 编排 → 创建编排」选择「路径选择」，使用 `/opt/edgeplatform/docker-compose.yml`，保留同目录的 `.env`。也可以直接从该目录运行 `docker compose -f docker-compose.yml up -d --wait --wait-timeout 120`。两种方式选其一。

确认 `migrate` 以状态码 0 退出，`edgeplatform-api` 为 `healthy`。先查看迁移日志排查数据库连接错误。证书验证失败时检查数据库主机名和 CA，连接超时时检查共享网络和数据库监听端口。

```bash
docker logs --tail 60 edgeplatform-api
docker exec edgeplatform-api edge-api ready --config /etc/edge-api/server.json
```

## 4. 接入两个网站并配置邮件

在 OpenResty 中为客户站和管理站分别配置独立的 HTTPS 域名，回源到表中的两个 HTTP 地址。只有受信的本机入口能访问后端。请在反代层限制每个站点允许的域名，拒绝未匹配的 Host，避免默认站点把任意域名转发到后台。

转发时保留公网 `Host`（非标准端口也需保留），覆盖客户端发来的转发头，发送单个 `X-Forwarded-Proto: https` 和只包含真实客户端 IP 的 `X-Forwarded-For`。EdgeAPI 按请求的 Host 校验浏览器写请求的 Origin。通过两个公网域名分别检查 `/readyz` 返回 200。更换网站域名只需调整反代和 DNS，换域名后用户需要重新登录。

将示例邮箱换成能收信的实际地址，在交互式终端创建超级管理员并取得首次邮件配置授权码。

```bash
cd /opt/edgeplatform
bash staff.sh superadmin network-admin@example.net
docker exec -it edgeplatform-api edge-api smtp-setup --config /etc/edge-api/server.json --email network-admin@example.net
```

在 10 分钟内打开你配置的管理站并在网址后加 `/#smtp-setup`，输入超级管理员邮箱、密码和授权码。填写 SMTP 服务器及端口、发件邮箱、用户名和密码。中继使用隐式 TLS（例如 `smtp.example.net:465`），有认证时需支持 AUTH PLAIN。中继接受测试邮件后保存加密配置。请确认收信，再正常登录并完成邮箱二次验证。

后续由超级管理员在「平台设置 → 邮件与通知」修改，其他副本约 5 秒内同步。需要管理员工设备时，用另一个可收信地址执行 `bash staff.sh machine machine-operator@example.net` 创建节点操作员。

## 5. 在后台设置节点控制域名

1. 为控制域名设置直连控制机的 A 记录。默认在所有 IPv4 地址上提供 TCP 7443，按节点来源放行。设备 gRPC 直连 EdgeAPI。
2. 超级管理员进入「平台设置 → 节点控制」，输入完整 DNS 名，例如 `control.example.net`，不带协议、端口或路径。点击「保存控制域名」。
3. EdgeAPI 使用设备 CA 为每个副本单独签发控制证书，内存中即时生效。其他副本通常 5 秒内同步。保存时不检查公网 DNS 是否生效，需从节点侧确认解析和可达性。
4. 点击「下载 Alpine 安装脚本」。控制域名或设备 CA 变化后，请重新下载给新节点使用。

改名时保留旧 DNS 解析。系统仅保留上一个域名供已有节点重连，新注册、续签和重连时下发当前地址。确认节点都能使用新地址后再点击「停用旧域名」。连续改名会替换原过渡域名。保存域名和更新证书都不会主动断开已建立的控制流。

## 6. Alpine 一键安装 EdgeNode

从后台下载的 `install-node-alpine.sh` 已填入本集群控制地址和设备 CA **公共证书**，不含令牌或私钥。只复制该脚本到新节点的 `/root`，不要把整个 `state/` 发给节点。从管理站用 `machine` 账号创建 Machine、签发令牌。用 root 执行以下命令中的一条，按提示粘贴一次性令牌。

```sh
# 仅管理进程
sh /root/install-node-alpine.sh

# 路由节点，替换成唯一的 Router ID
sh /root/install-node-alpine.sh --modules router --router-id 192.0.2.10

# 代理节点，仅授权测试目标。公网出口另加 --public-egress
sh /root/install-node-alpine.sh --modules proxy

# 三模块，先设置 NODE_IP 和 ORIGIN_IP。源站必须是另一台主机上的获准公网 IP
sh /root/install-node-alpine.sh --modules router,proxy,cdn --router-id "${NODE_IP:?}" \
  --cdn-listen "$NODE_IP:443" --allow-origin "${ORIGIN_IP:?}:443" --http3
```

使用持久化 Alpine、OpenRC 和可用的 main、community 软件源，需要 Python 3.12+ 与挂载命名空间。脚本会选择 amd64 或 arm64 安装包、校验内置 SHA-256，安装依赖并启动所选服务。无人值守可将令牌预先放到 `/root/edge-enroll/enrollment.token`，目录由 root 持有且权限 0700，文件 0600。成功注册后安装器移除该文件。若注册响应丢失，保留原始输入与节点状态重试。若已注册后启动失败，按[节点恢复与升级说明](https://github.com/Starktomy/EdgePlatform/blob/v1.0.0/deploy/edge-node.README.md)恢复，勿重复注册。

节点包包含 `edge-node`、`edge-router`、`edge-proxy` 和 `edge-cdn` 四个可执行文件。路由节点另外安装 Alpine `bird2`，`edge-bird` 是运行系统 BIRD 2 的 OpenRC 服务名。新装不自动宣告前缀，不改动 SSH、防火墙或 XDP。检查 `rc-status default`，在员工站确认在线并发起链路探测。开通业务前仍需在控制台发布相应配置。

## 可选的 Unix Socket 模式

仅在准备全新部署时使用。设置 `EDGE_DB_MODE=socket`，在 MariaDB 编排中将宿主机目录 `/opt/edgeplatform/db-socket` 挂载到 `/run/mysqld`，确认 `db-socket/mysqld.sock` 存在后再运行 `prepare.py`。已有 MariaDB 变更挂载前先备份。此模式使用独立网络 `172.29.243.0/28`，先确认无路由冲突。

选择 **`docker-compose.socket.yml`** 作为完整编排文件，所有 Compose 命令也改用 `-f docker-compose.socket.yml`。迁移容器无网络，两个服务都只读挂载 Socket 目录。正常 TCP 部署跳过本节。

## 已有 1Panel 安装升级

### 已在后台管理控制域名，只改 HTTP 端口

确认宿主机的 `8080` 和 `8081` 可用。在当前编排的 `edge-api.ports` 中，把客户站和管理站的映射分别改成 `127.0.0.1:8080:8080` 和 `127.0.0.1:8081:8081`，保留节点控制端口 `7443`。在 1Panel 重新部署编排，同步修改 OpenResty 的两个回源地址并检查两站的 `/readyz`。仅重启现有容器不会更新端口映射。

沿用原镜像、`.env` 和 `state/`，无需执行 `prepare.py` 或 `upgrade.py`。如需保留旧端口，可继续使用原编排和反代配置。

### 仍用环境变量配置域名

以下仅适用于使用三项域名变量、已完成数据库迁移 `026` 的 1Panel 单机 HTTP 安装。先备份数据库、安装目录和旧镜像。在 1Panel 中停止旧的 EdgeAPI 编排，保留 MariaDB 运行。新安装跳过本节。

先确认原 `.env` 的镜像名是 `edgeplatform-api:local` 或将其改为这个名称。将新包解压到临时目录，先校验，再只替换编排和辅助脚本。保留原来的 `.env` 和 `state/`。不要重跑 `prepare.py` 或 `init-db.sh`。

```bash
(
  set -eu
  tmp=$(mktemp -d)
  unzip -q EdgePlatform-1Panel-Managed-amd64.zip -d "$tmp"
  cd "$tmp/edgeplatform"
  sha256sum -c SHA256SUMS
  docker load -i edge-api-1panel-amd64.tar.gz
  cp docker-compose.yml docker-compose.socket.yml upgrade.py install-node-alpine.sh /opt/edgeplatform/
  cd /opt/edgeplatform
  python3 upgrade.py
)
```

脚本按现有数据库连接方式选择编排，核对原密钥、数据库和有效的旧控制证书，将证书中的控制域名导入后台并保留原集群标识。已存在的控制设置不会被覆盖。原配置备份在 `state/server.before-domains.json`。

移除旧 `.env` 中的三个域名变量，重新部署对应的新版编排，将 OpenResty 的客户站和管理站回源端口分别更新为 `8080` 和 `8081`，检查就绪状态、平台设置和现有节点连接。若需回退，停止应用后恢复旧编排、旧镜像、旧配置、反代端口和原环境文件。请勿删除设备 CA 或重建节点身份。使用固定多副本地址的其他部署继续按[通用运维手册](https://github.com/Starktomy/EdgePlatform/blob/main/deploy/README.md)处理。

## 持久化与维护

- 分别备份 MariaDB、`.env`、`state/api` 和 `state/migrations`，加密保存。数据库与集群密钥必须成套恢复。请勿把整个 `state/` 分发给节点。原集群禁止重新运行初始化脚本。
- `cluster_id` 是数据库绑定标识，应随配置备份。控制证书最长有效 90 天，临近到期自动续签，有效期不超过设备 CA 的有效期。设备 CA 需要单独安排轮换。更换 Docker 网络后请核对 `trusted_proxy_ips`。参见[部署与密钥轮换手册](https://github.com/Starktomy/EdgePlatform/blob/main/deploy/README.md)。
- 升级前先备份并排空写入。让两个服务使用同一个新镜像，启动前完成迁移。已有 SMTP 文件的旧部署需保留原配置直至自动导入成功并验证收信。
