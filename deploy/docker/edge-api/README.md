# 用 Docker Compose 部署 EdgeAPI（自定义与多副本）

> **单机 1Panel 用户提示**：如果你使用 1Panel + MariaDB + OpenResty 进行单机部署，推荐直接使用零脚本单 `docker-compose.yml` 方案（自动生成主密钥、设备 CA 与初始管理员），详见 [1Panel 单机部署指南](../1panel/README.md)。本文档适用于需要手工分发集群密钥、跨机多副本高可用或独立 HAProxy 入口的部署场景。

每台控制机运行一个对等副本。镜像基于 Alpine Linux，从同版本的 Linux EdgeAPI 发布包提取静态 Go 服务端、两个站点和数据库基线。运行层保留系统 CA、时区数据以及备份恢复所需的 `mariadb` 和 `mariadb-dump`。Docker 直接运行 EdgeAPI，宿主机可使用其他支持 Docker 的 Linux 发行版。设备控制使用 mTLS gRPC。数据库、密钥和业务配置由部署方提供。

**单机**可使用一个容器和一个设备控制地址。使用 `edge-api.single.json` 的站点与控制配置，按下方步骤把数据库改为容器可达的 TLS 地址并提供密码文件（也可用 `edge-api migrate --bootstrap` 自动初始化）。模板默认让两个站点使用私有 HTTPS。使用 OpenResty 或其他 HTTPS 入口时，可以把两个站点的 `tls` 设为 `false`，删除 Web 证书字段，绑定非公网 HTTP 端口，并在 `trusted_proxy_ips` 中只列入口地址。公网 `origin` 仍必须是 HTTPS。

**多副本**在不同主机分别执行 Compose，使用同一套集群密钥、数据库和所有控制地址，各自使用单独的控制证书。只在首台执行迁移和首次员工创建，其他副本可先运行 `docker compose run --rm --no-deps edge-api check-config --join --config /etc/edge-api/server.json`。单机和多副本都支持连接多台 EdgeNode。

## 准备文件

从同版本 API 发布包取得 `keys.sh`、`edge-api.example.json`、`migrate.example.json` 和 `docker/edge-api/compose.yaml`。在管理机生成集群密钥和设备 CA，为各副本分别签发控制证书，准备运行账号与迁移账号。参见[部署与恢复手册](../../README.md)。

容器使用 UID 和 GID `10001`。以下命令示例在 Linux 主机执行，启用用户命名空间映射时应使用映射后的主机 ID。

```bash
install -d -m 0750 -o root -g 10001 /etc/edge-api /etc/edge-api/cluster /etc/edge-api/control
install -m 0640 -o root -g 10001 server.json /etc/edge-api/server.json
install -d -m 0700 -o 10001 -g 10001 /etc/edge-migrations
```

- 以 `edge-api.example.json` 为模板。容器内 `portal.listen`、`console.listen` 和 `control.listen` 分别填 `0.0.0.0:8443`、`0.0.0.0:9443` 和 `0.0.0.0:7443`。`static_dir` 分别使用 `/opt/edge-api/current/portal` 和 `/opt/edge-api/current/console`。
- `origin` 使用实际对外 HTTPS 域名。`trusted_proxy_ips` 填容器实际看到的入口地址。控制地址列表使用节点可达的域名和端口。远程 MariaDB 采用 TLS，使用容器可解析的单写入口（同机 Docker 内网测试可通过环境变量 `EDGE_DB_TLS=local-plain` 放行内网明文连接）。
- 在每台机器 `/etc/edge-api` 放置服务配置引用的文件。密码文件、主密钥、CA 私钥和 TLS 私钥的属主为 `10001`，权限 `0400` 或 `0600`。证书和 CA 公共文件须能由该 UID 读取。`tls:false` 时不要配置 Web 证书，EdgeAPI 只接受受信入口发送的单个 `X-Forwarded-Proto: https`。保留 `tls:true` 时，可通过 Compose 的 `SSL_CERT_FILE` 挂载私有 Web CA。
- 在一台迁移机的 `/etc/edge-migrations` 放置 `migrate.json`、迁移账号密码和数据库 CA，配置内使用 `/etc/edge-migrations/` 绝对路径。迁移凭据只挂到一次性命令。

## 启动与升级

从 027 或更早版本切换至 029 时，在迁移前排空并停止所有旧副本，备份数据库和配套密钥。029 会回填历史用量，旧 API 继续写入会导致汇总缺失。用同一版本恢复所有副本，重新登录两站，配套更新节点并重新发布代理快照。详见[迁移与回退步骤](../../README.md#滚动更新与回退)。

在 `compose.yaml` 所在目录执行。`EDGE_VERSION` 对应 Git Tag（如 `v1.0.5`）。`EDGE_WEB_BIND` 绑定主机私网 IP，入口只允许受信回源地址。控制端口默认绑定主机所有 IPv4 地址，可设置 `EDGE_CONTROL_BIND` 指定本机地址。将这些非敏感变量持久化到同目录 `.env` 以便重启和升级。

```bash
export EDGE_VERSION=v1.0.5
export EDGE_WEB_BIND=192.0.2.11
docker compose config --quiet
docker compose pull
install -d -m 0700 -o 10001 -g 10001 /etc/edge-initial-admin
docker compose run --rm --no-deps -v /etc/edge-migrations:/etc/edge-migrations:ro \
  -v /etc/edge-initial-admin:/bootstrap:rw edge-api migrate --config /etc/edge-migrations/migrate.json \
  --schema /opt/edge-api/current/schema.sql --initial-admin-file /bootstrap/login.json
```

仅空库首次迁移生成随机超级管理员。启动后用 root 查看登录信息，已有库跳过 `cat`。重复执行迁移、重启或加入副本不会重建账号。

```bash
docker compose up -d --wait --wait-timeout 120
docker compose ps
docker compose exec -T edge-api edge-api ready --config /etc/edge-api/server.json
cat /etc/edge-initial-admin/login.json
```

在管理站用文件中的 `email` 和 `password` 登录，到「账户安全」修改密码后删除该文件。邮箱二次验证默认关闭。超级管理员可以在「平台设置 → 邮件与通知」[配置 SMTP](../../README.md#首次配置邮件)，再按需开启邮箱二次验证。旧部署先保留 SMTP 密码文件，直至确认自动导入和实际收信。

镜像健康检查直接访问本副本两个监听地址的 `/readyz`，以各自的外部域名校验请求主机名。`tls:true` 时同时校验证书，`tls:false` 时使用内部 HTTP 并发送受控的 HTTPS 转发声明。两个站点都返回 200 后再将副本加入入口。独立验收员工 MFA、设备控制会话和邮件送达。`restart: unless-stopped` 负责进程退出后的重启，负载均衡器负责根据就绪探测摘除异常副本。

滚动更新前先备份数据库和集群密钥，核对迁移兼容性。迁移在一台主机执行一次。逐台摘除入口、更新版本、拉取镜像、重新执行 `up -d --wait`，确认健康后加回。回退时将版本指回已验证且兼容当前数据库结构的镜像。备份和恢复可通过一次性 `docker compose run` 执行，将备份目录单独挂载给该命令，并为临时快照预留足够空间。
