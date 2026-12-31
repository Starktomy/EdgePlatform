# 1Panel 单机零脚本部署指南

本方案专为 **1Panel + MariaDB + OpenResty** 环境设计：

- **单 `docker-compose.yml` 编排**：仅包含一次性迁移初始化容器 `migrate` 与长驻控制面容器 `edge-api`。
- **零 Redis、零 Python、零宿主机预处理脚本**：`edge-api bootstrap` 在容器内自动生成集群主密钥、设备 CA 与管理员初始账号，并保存在 Docker 命名卷 `edge_api`、`edge_migrations`、`edge_bootstrap` 中。
- **节点安装脚本**随正式镜像交付，内含各平台节点包的 SHA-256。节点从对应版本的 GitHub Release 下载归档。受限网络可用 `--archive` 指向预先核验的本地归档。

## 1. 在 1Panel 准备 MariaDB 数据库

EdgePlatform 仅使用 MariaDB（11.8+，无 Redis 依赖）。在 1Panel「数据库 → MySQL/MariaDB」创建一个独立空库（例如 `edgeplatform`）与一个专用非 root 账号（例如 `edge_service`），并确保 MariaDB 运行在 `1panel-network` 网络中。

- **权限要求**：`edge_service` 需具备目标库的 `SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, REFERENCES` 权限（不授予 `SUPER` 或全局权限）。
- **快速建库脚本**：也可使用同目录纯 Shell 脚本（无 Python 依赖）辅助初始化：
  ```bash
  bash init-db.sh
  ```

## 2. 部署控制面

以下两种方式二选一，底层使用同一套容器镜像与命名卷。

### 方式 A：1Panel 本地应用商店模板（推荐）

将本仓库的 `deploy/docker/1panel/appstore/edgeplatform` 目录复制到 1Panel 宿主机本地应用目录：

```bash
cp -r deploy/docker/1panel/appstore/edgeplatform /opt/1panel/resource/apps/local/
```

随后在 1Panel 控制台「应用商店 → 更新应用列表 → 本地」找到 **EdgePlatform**，填入上一步创建的数据库名、账号密码与连接模式（同机 Docker 内网选 `local-plain`）即可一键启动。详细说明见[应用商店模板说明](appstore/edgeplatform/README.md)。

### 方式 B：单 `docker-compose.yml` 命令行部署

1. 下载并解压 [v1.0.5 1Panel 部署包](https://github.com/Starktomy/EdgePlatform/releases/download/v1.0.5/edge-api-1panel.zip)（或进入仓库 `deploy/docker/1panel/` 目录）。
2. 复制环境变量模板并按需修改：
   ```bash
   cp .env.example .env
   ```

| 环境变量 | 示例值 | 说明 |
| --- | --- | --- |
| `EDGE_API_IMAGE` | `ghcr.io/starktomy/edgeplatform/edge-api:v1.0.5` | 控制面镜像版本 |
| `EDGE_DB_NETWORK` | `1panel-network` | MariaDB 所在的 1Panel Docker 网络名 |
| `EDGE_DB_HOST` | `1Panel-mariadb-xxxx` | 1Panel MariaDB 容器名或内网地址 |
| `EDGE_DB_PORT` | `3306` | MariaDB 端口 |
| `EDGE_DB_NAME` | `edgeplatform` | 数据库名 |
| `EDGE_DB_USER` | `edge_service` | 非 root 数据库账号 |
| `EDGE_DB_PASSWORD` | `请替换为强密码` | 数据库账号密码（支持后续修改自动同步） |
| `EDGE_DB_TLS` | `local-plain` | **同机 Docker 内网 MariaDB 未开 TLS 时填 `local-plain`**；跨主机或已配置受信任证书时保持 `required` |
| `EDGE_TRUSTED_PROXY_IPS` | `172.17.0.1,127.0.0.1` | 允许透传 `X-Forwarded-For` 的 OpenResty 来源 IP（容器视角） |
| `EDGE_PORTAL_BIND` | `127.0.0.1:8080` | 客户站 HTTP 回源监听 |
| `EDGE_CONSOLE_BIND` | `127.0.0.1:8081` | 管理站 HTTP 回源监听 |
| `EDGE_CONTROL_BIND` | `0.0.0.0:7443` | EdgeNode mTLS gRPC 控制端口 |

3. 启动服务：
   ```bash
   docker compose up -d
   ```
   `migrate` 容器会先执行 `edge-api migrate --bootstrap` 完成建表、密钥初始化并退出，随后 `edge-api` 自动启动并进入健康状态。

## 3. 查看初始管理员密码

首次在空库部署时，随机生成的 `superadmin` 初始凭据保存在命名卷 `edge_bootstrap` 内。使用以下命令读取：

```bash
docker compose run --rm --no-deps --entrypoint cat migrate /bootstrap/login.json
```

> 请在首次登录管理站后立即修改密码，后续重复启动不会再覆盖管理员账号。

## 4. 配置 OpenResty 反向代理

EdgeAPI 在容器模式下默认仅监听本机回环 HTTP（`127.0.0.1:8080` 客户站、`127.0.0.1:8081` 管理站），公网 HTTPS 由 1Panel 的 OpenResty 统一终结。

1. 在 1Panel「网站」分别创建客户站域名（如 `portal.example.net`）与管理站域名（如 `console.example.net`），申请并启用 HTTPS 证书。
2. 分别配置反向代理，参考同目录示例：
   - 客户站：[openresty-portal.conf.example](openresty-portal.conf.example) → 转发至 `http://127.0.0.1:8080`
   - 管理站：[openresty-console.conf.example](openresty-console.conf.example) → 转发至 `http://127.0.0.1:8081`
3. 代理必须保留原始 `Host`，设置 `X-Forwarded-Proto https`，并用 `$remote_addr` 覆盖 `X-Forwarded-For`（防止客户端伪造来源 IP）。

4. 保留客户站示例的 `location ^~ /s/`。订阅凭据在路径中，该位置禁用访问日志、携带请求信息的错误日志和缓存。检查入口负载均衡、WAF、CDN、监控与链路追踪的 URI、Referer 和错误字段，将订阅路径统一记录为 `/s/[redacted]`。用唯一的合成标记请求一次普通路径和编码路径，检查所有日志中都找不到标记。不要用真实订阅链接测试。

> **排查 HTTP 421**：若浏览器访问返回 `421 Misdirected Request`，说明 OpenResty 连接到 `8080/8081` 时使用的源 IP 不在 `EDGE_TRUSTED_PROXY_IPS` 中。请检查 `docker compose logs edge-api` 记录的实际来源 IP（常见为宿主机 Docker 网桥网关 IP），将其追加到 `.env` 的 `EDGE_TRUSTED_PROXY_IPS` 后执行 `docker compose up -d` 即可生效。

## 5. 平台初始化与员工管理

所有有效的全局 `superadmin` 均可使用「机器管理」「商业管理」「代理管理」「CDN 管理」「客户支持」「网络管理」「安全中心」和「平台设置」。在「商业管理」下切换商品与定价、财务订单、客户管理。在「代理管理」下切换代理出口、订阅线路、线路授权。

从旧版升级前，请核对已有超级管理员是否应拥有全部业务权限。更新 EdgeAPI 镜像并重建服务后，刷新管理站即可使用原账号，无需重置数据库或重新生成初始凭据。其他员工按[角色表](../../../apps/console/README.md)授权。

1. 使用第 3 步获取的凭据登录管理站，在「账户安全」修改密码。
2. 进入「**平台设置 → 节点控制**」，填写节点可访问的控制域名（例如 `control.example.net`），保存后平台会自动签发控制证书并监听宿主机 `7443` 端口。请确保防火墙及安全组已放行 **TCP `7443`**（若通过 CDN 代理控制域名，需关闭代理仅直连或确保支持 mTLS gRPC）。
3. 进入「**平台设置 → 邮件与通知**」，按需配置隐式 TLS SMTP 中继并发送测试邮件保存。
4. 新增其他角色员工（如 `network`、`cdn`、`proxy`、`machine`）可使用交互式辅助脚本（隐藏输入密码）：
   ```bash
   bash staff.sh machine ops@example.net
   ```

- **订阅交付域名分离与抗主动探测（可选，强烈推荐）**：
  为避免订阅拉取流量与客户站主域名互相牵连，建议在 1Panel 为每个订阅域名单独新建 HTTPS 站点并签发单域名证书，参考 [openresty-subscription.conf.example](openresty-subscription.conf.example) 配置多段/参数路径与伪装站统一 404 回落，并在管理站「平台设置 -> 订阅交付与防探测」中配置相同的域名列表、**按域名独立路径模板（`domain_templates`）**、多段拆分占位符（如 `/pkg/2026/{t1}/{t2}/manifest.json`）或查询参数模板（如 `/assets/v2/app.json?v={token}`）、主站 `/s/` 停用与「抗主动探测静音（404）」。完整抗风控与边缘中继设计见[订阅交付抗风控与抗封锁设计规范](../../../docs/spec/subscription-anti-detection.md)。

## 6. 接入边缘节点

在管理站「边缘节点」选择单机或受限批量令牌。将令牌单独下载，安全传至节点 `/root/edge-enroll/enrollment.token`，目录权限 `0700`、文件权限 `0600`，均归 root 所有。命令中只包含文件路径。注册后删除下载副本，撤销未用完的批量令牌。

- **Linux 宿主机节点**（Debian / Ubuntu / RHEL / Alpine）：直接复制向导生成的 `curl ... /api/v1/public/node-installer` 一键命令在目标主机以 `root` 执行，脚本会自动识别 systemd 或 OpenRC 并读取令牌文件。
- **Docker 容器节点**（纯 `cdn` / `proxy` 节点）：选择「Docker 容器」模式，复制向导生成的两步命令，容器会自动拉取 `/api/v1/public/control-ca.pem` 完成注册。详见[Docker EdgeNode 手册](../edge-node/README.md)。

## 7. 升级、密码同步与备份

- **镜像升级**前先备份数据库和 `edge_api` 卷。从 027 或更早版本升级到 029 时，安排维护窗口，排空请求、暂停旧 API 和后台任务。将 `.env` 中的 `EDGE_API_IMAGE` 指向同一新版本。
  ```bash
  docker compose pull && docker compose stop edge-api && docker compose up -d
  ```
  先检查 `docker compose logs migrate` 和就绪探测，确认迁移成功后再恢复流量。通知用户重新登录并重新发布代理快照。只降级镜像无法回退数据库迁移。
- **修改数据库密码**：更新 `.env` 中的 `EDGE_DB_PASSWORD` 后执行 `docker compose up -d`，`migrate --bootstrap` 会自动检测密码变化并同步更新持久化卷内的密码文件。
- **数据备份**：除定期备份 MariaDB 数据库外，**务必同时备份 `edge_api` 命名卷**（内含集群主密钥与设备 CA，数据库备份无法替代主密钥）：
  ```bash
  docker run --rm -v 1panel_edge_api:/data:ro -v "$PWD":/backup alpine \
    tar czf "/backup/edge-api-keys-$(date +%Y%m%d).tar.gz" -C /data .
  ```
  （请先通过 `docker volume ls` 确认实际的命名卷前缀名称。）

<details>
<summary>附录：从旧版宿主机目录（prepare.py / Unix Socket）平滑迁移</summary>

1. 若此前使用旧版 `prepare.py` 并将密钥存放在 `/opt/edgeplatform/state/`（如 `cluster/`、`server.json`、`db-password`），建议先在旧目录停止服务并备份 MariaDB 与 `/opt/edgeplatform/state/`。
2. 全新环境强烈建议直接使用本指南的命名卷单 `docker-compose.yml`；若必须保留原集群主密钥与设备 CA，可将原 `cluster/`、`control/` 内的有效密钥迁移至新创建的 `edge_api` 命名卷，再执行 `docker compose up -d`。
3. 此前若使用 `127.0.0.1:8080/8081` 以外的绑定或自定义端口，保持 OpenResty `proxy_pass` 与 `.env` 中的 `EDGE_PORTAL_BIND` / `EDGE_CONSOLE_BIND` 一致即可。

</details>
