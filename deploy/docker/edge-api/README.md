# 用 Docker Compose 部署 EdgeAPI

每台控制机运行一个对等副本。镜像基于 Alpine Linux，从同版本的 Linux EdgeAPI 发布包提取静态 Go 服务端、两个站点和数据库基线。运行层保留系统 CA、时区数据以及备份恢复所需的 `mariadb` 和 `mariadb-dump`。Docker 直接运行 EdgeAPI，宿主机可使用其他支持 Docker 的 Linux 发行版。设备控制使用 mTLS gRPC。数据库、密钥和业务配置由部署方提供。

**单机**可使用一个容器和一个设备控制地址。使用 `edge-api.single.json` 的站点与控制配置，按下方步骤把数据库改为容器可达的 TLS 地址并提供密码文件。模板默认让两个站点使用私有 HTTPS。使用 OpenResty 或其他 HTTPS 入口时，可以把两个站点的 `tls` 设为 `false`，删除 Web 证书字段，绑定非公网 HTTP 端口，并在 `trusted_proxy_ips` 中只列入口地址。公网 `origin` 仍必须是 HTTPS。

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
- `origin` 使用实际对外 HTTPS 域名。`trusted_proxy_ips` 填容器实际看到的入口地址。控制地址列表使用节点可达的域名和端口。远程 MariaDB 采用 TLS，使用容器可解析的单写入口。
- 在每台机器 `/etc/edge-api` 放置服务配置引用的文件。密码文件、主密钥、CA 私钥和 TLS 私钥的属主为 `10001`，权限 `0400` 或 `0600`。证书和 CA 公共文件须能由该 UID 读取。`tls:false` 时不要配置 Web 证书，EdgeAPI 只接受受信入口发送的单个 `X-Forwarded-Proto: https`。保留 `tls:true` 时，可通过 Compose 的 `SSL_CERT_FILE` 挂载私有 Web CA。
- 在一台迁移机的 `/etc/edge-migrations` 放置 `migrate.json`、迁移账号密码和数据库 CA，配置内使用 `/etc/edge-migrations/` 绝对路径。迁移凭据只挂到一次性命令。

## 启动与升级

在 `compose.yaml` 所在目录执行。`EDGE_VERSION` 对应 Git Tag，示例值需替换。`EDGE_WEB_BIND` 绑定主机私网 IP，入口只允许受信回源地址。控制端口默认绑定主机所有 IPv4 地址，可设置 `EDGE_CONTROL_BIND` 指定本机地址。将这些非敏感变量持久化到同目录 `.env` 以便重启和升级。

```bash
export EDGE_VERSION=vX.Y.Z
export EDGE_WEB_BIND=192.0.2.11
docker compose config --quiet
docker compose pull
docker compose run --rm --no-deps -v /etc/edge-migrations:/etc/edge-migrations:ro \
  edge-api migrate --config /etc/edge-migrations/migrate.json --schema /opt/edge-api/current/schema.sql
```

首次部署先创建超级管理员。密码文件遵循相同的 UID 和权限要求，每个操作员使用独立账号。普通网络管理员默认需要另外两人审批。使用 `--role superadmin` 创建的超级管理员可直接发布网络计划，也可在员工站设置是否要求双人审批。

```bash
docker compose run --rm --no-deps -v /run/edge-staff:/run/edge-staff:ro \
  edge-api create-staff --config /etc/edge-api/server.json --role superadmin \
  --email network-admin@example.net --password-file /run/edge-staff/password
docker compose up -d --wait --wait-timeout 120
docker compose ps
docker compose exec -T edge-api edge-api ready --config /etc/edge-api/server.json
docker compose exec edge-api edge-api smtp-setup --config /etc/edge-api/server.json --email network-admin@example.net
```

最后一条命令仅用于新安装。打开命令输出的管理站网址，在 10 分钟内使用超级管理员邮箱、密码和授权码[首次配置邮件](../../README.md#首次配置邮件)。后续在「平台设置 → 邮件与通知」修改，所有副本共享加密配置。已有 SMTP 配置的旧部署升级时需保留原密码文件，直至确认自动导入和实际收信。

镜像健康检查直接访问本副本两个监听地址的 `/readyz`，以各自的外部域名校验请求主机名。`tls:true` 时同时校验证书，`tls:false` 时使用内部 HTTP 并发送受控的 HTTPS 转发声明。两个站点都返回 200 后再将副本加入入口。独立验收员工 MFA、设备控制会话和邮件送达。`restart: unless-stopped` 负责进程退出后的重启，负载均衡器负责根据就绪探测摘除异常副本。

滚动更新前先备份数据库和集群密钥，核对迁移兼容性。迁移在一台主机执行一次。逐台摘除入口、更新版本、拉取镜像、重新执行 `up -d --wait`，确认健康后加回。回退时将版本指回已验证且兼容当前数据库结构的镜像。备份和恢复可通过一次性 `docker compose run` 执行，将备份目录单独挂载给该命令，并为临时快照预留足够空间。
