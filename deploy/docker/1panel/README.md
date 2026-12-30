# 在 1Panel 单机部署 EdgePlatform v1.0.0

适用于一台 Linux 控制机。使用 1Panel 管理 MariaDB 11.8、OpenResty 和公网证书。EdgePlatform 编排使用同一个 EdgeAPI 镜像，`migrate` 完成迁移后退出，`edge-api` 常驻并提供客户站、管理站和设备控制。编排中没有 MariaDB 服务，镜像中的 MariaDB 客户端用于备份和恢复。

| 访问方 | 公网示例 | 入口 |
| --- | --- | --- |
| 客户 | `https://portal.example.net` | OpenResty → `https://127.0.0.1:18443` |
| 员工 | `https://console.example.net` | OpenResty → `https://127.0.0.1:19443`，建议限制管理来源 |
| EdgeNode | `control.example.net:7443` | 直连 EdgeAPI，注册后使用 mTLS 双向 gRPC |

开始前准备三个不同的 DNS 名、支持隐式 TLS 465 和 AUTH PLAIN 的 SMTP 账号、Docker Compose v2、Python 3.11+、Bash、GNU coreutils 和 OpenSSL 3。默认使用 rootful Docker，无用户命名空间重映射。选择空闲的 TCP 7443、18443、19443 端口。控制域名用 A 记录直连，默认映射为 IPv4。仅向节点开放 TCP 7443，不走网站反代。Web 域名由 1Panel 监听 443。

## 1. 让已有 MariaDB 共享 socket

将部署包解压到 `/opt`，确认 `/opt/edgeplatform/docker-compose.yml` 存在。以下均以 root 执行。安装目录应由 root 独占，禁止其他用户修改脚本。

如果使用源码，在仓库根目录执行以下命令创建全新的部署目录。已解压完整示例包时跳过这一步。

```bash
(
  set -eu
  mkdir -m 0700 /opt/edgeplatform
  cp deploy/docker/1panel/{docker-compose.yml,prepare.py,init-db.sh,staff.sh,README.md} /opt/edgeplatform/
  cp deploy/{keys.sh,edge-api.single.json,install-node-alpine.sh} /opt/edgeplatform/
)
```

在面板安装数据库前准备目录。

```bash
cd /opt/edgeplatform
chmod 0700 /opt/edgeplatform
install -d -m 0755 /opt/edgeplatform/db-socket
```

在 [1Panel 应用商店安装 MariaDB](https://1panel-dev.github.io/docs/v2/user_manual/appstore/mariadb/)，建议 11.8，关闭数据库端口外部访问。在 **MariaDB 自己的编排** 的 `services.mariadb.volumes` 下追加这一行，保留原有数据与配置挂载。

```yaml
      - /opt/edgeplatform/db-socket:/run/mysqld
```

[1Panel MariaDB 11.8 默认配置](https://github.com/1Panel-dev/appstore/blob/dev/apps/mariadb/11.8.10/conf/my.cnf)使用 `/run/mysqld/mysqld.sock`。已有实例变更挂载会重建容器，请先做备份，在维护窗口操作，确认原数据挂载路径不变。应用商店升级时也要保留该挂载。该目录与 EdgeAPI 只读共享。不要挂载数据库数据目录或 Docker 控制套接字。

## 2. 准备凭据和首次建库

`edgeplatform` 数据库及 `edge_service@localhost`、`edge_migrator@localhost` 必须尚未创建。若已有 EdgePlatform 实例，按[原部署手册](https://github.com/Starktomy/EdgePlatform/blob/v1.0.0/deploy/README.md)执行迁移或恢复，保留原集群密钥、CA 和域名绑定。

```bash
cd /opt/edgeplatform
test -S db-socket/mysqld.sock
docker ps --format '{{.Names}}  {{.Image}}'
python3 prepare.py
# 改成上一步看到的 MariaDB 容器名
bash init-db.sh 1Panel-mariadb-xxxx
docker compose -f docker-compose.yml config --quiet
```

`prepare.py` 交互读取域名和 SMTP 参数，只在全新目录生成 `state/`。请先核对域名，首次运行后会绑定到数据库。`init-db.sh` 核对指定容器的 socket 挂载，在数据库容器内用其现有 root 环境变量执行一次初始 SQL。成功后移除 `state/create-db.sql`。应用运行仅使用该库的增删改查账号，独立迁移账号另有建表权限。若使用自定义数据库管理凭据，可通过受信任的数据库客户端执行该 SQL，成功后清理文件。SQL 内有密码，禁止粘贴到工单或聊天。部分执行失败时请先核对库和账号，勿直接重跑。

## 3. 在 1Panel 创建编排

进入[容器 → 编排 → 创建编排](https://1panel-dev.github.io/docs/v2/user_manual/containers/compose/)，名称填 `edgeplatform`，选择「路径选择」，指定 `/opt/edgeplatform/docker-compose.yml`。也可用 Web 编辑器粘贴文件全文。默认网段 `172.29.243.0/28` 不应与主机现有路由或容器网络冲突。若需调整，同时修改 Compose 的 subnet、gateway 和 `state/api/server.json` 两处 `trusted_proxy_ips`。

确认 `migrate` 为 `Exited (0)`、`edgeplatform-api` 为 `healthy`。首次迁移至 `025`。镜像内的健康检查验证两个站点 TLS 和就绪状态。

```bash
docker logs --tail 60 edgeplatform-api
docker exec edgeplatform-api edge-api ready --config /etc/edge-api/server.json
bash staff.sh superadmin network-admin@example.net
bash staff.sh machine machine-operator@example.net
```

将两个邮箱改成能接收验证码的不同地址。`superadmin` 管理网络审批和直接发布，`machine` 创建节点和签发令牌，其他职责另行创建。密码仅在终端隐藏输入，容器内的临时密码文件在命令结束后删除。

## 4. 配置两个 HTTPS 网站

使用 1Panel [创建反向代理网站](https://1panel-dev.github.io/docs/v2/user_manual/websites/website_create/)，分别配置表中的两个回源地址。为两个公网域名选择证书，开启 HTTPS 并强制跳转。保留入口的证书验证与 ACME 验证路径。

脚本生成独立的回源证书。把回源 CA **公共证书** 放到 [OpenResty 挂载的 /www](https://github.com/1Panel-dev/appstore/blob/dev/apps/openresty/1.31.9.1-2-1-noble/docker-compose.yml) 根目录。将下面的容器名换成实际值。

```bash
cd /opt/edgeplatform
OPENRESTY=1Panel-openresty-xxxx
WWW=$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/www"}}{{.Source}}{{end}}{{end}}' "$OPENRESTY")
test -n "$WWW" && test -d "$WWW" && install -m 0644 state/api/web-trust/ca.pem "$WWW/edgeplatform-web-ca.pem"
cat state/portal.conf
cat state/console.conf
```

在各站点对应的代理配置内用上面生成的片段**替换**已有的 `location /`。仅保留一份同路径代理，避免 1Panel 自动生成的重复配置。校验配置并重载 OpenResty。片段会设置正确的 Host 和 SNI，验证回源证书，并用 `$remote_addr` 覆盖整个 `X-Forwarded-For`。如果上层另有负载均衡器，先在 OpenResty 仅对已授权入口恢复真实 IP。检查两个公网域名的 `/readyz` 均返回 HTTP 200，再实测两站登录和邮件 MFA。

## 5. Alpine 一键安装 EdgeNode

`state/install-node-alpine.sh` 已填入本集群控制地址和设备 CA **公共证书**，不含令牌或私钥。只复制该脚本到新节点的 `/root`，不要把整个 `state/` 发给节点。从管理站用 `machine` 账号创建 Machine、签发令牌。用 root 执行以下命令中的一条，按提示粘贴一次性令牌。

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

## 持久化与维护

- 加密备份 `state/api`、`state/migrations` 和 1Panel 的 MariaDB 数据库备份。`db-socket` 是运行时目录。应用密钥、CA 私钥、注册令牌、SQL 和密码不得进入代码仓库。
- 公网证书由 1Panel 管理。节点控制证书默认有效 365 天，Web 回源叶证书 730 天。提前轮换，设备证书签发材料参见[密钥手册](https://github.com/Starktomy/EdgePlatform/blob/v1.0.0/deploy/README.md#生成与分发密钥)。回源 CA 的临时签名密钥已销毁，更新回源证书时先给 OpenResty 和容器添加新 CA，再切换叶证书并检查健康。请勿重新初始化原集群。
- 这是单控制机示例。升级前备份，排空旧版写入，再更新两个服务的镜像版本并执行迁移。不要对运行中的旧版本直接执行不兼容的数据库迁移。
