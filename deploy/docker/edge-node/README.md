# Docker 运行纯 CDN / Proxy 边缘节点

使用 `ghcr.io/starktomy/edgeplatform/edge-node:v1.0.6` 镜像快速部署无需 BGP、WireGuard 与宿主机 XDP 的纯边缘代理（`proxy`）和 CDN（`cdn`）节点。需要路由或宿主机 XDP 防护的节点请使用宿主机一键脚本 [install-node.sh](../../install-node.sh)（详见[节点安装手册](../../edge-node.README.md)）。

## 安全与运行特性

- **非特权与只读根文件系统**：容器以 UID/GID `10002:10002`、只读根文件系统（`read_only: true`）、`cap_drop: [ALL]` 运行，仅保留 `NET_BIND_SERVICE` 能力（监听 80/443）。
- **主机网络与自动身份注入**：采用 `network_mode: host`，首次启动时自动注册设备身份并写入持久化卷 `/var/lib/edge-node/state.json`，启动 `cdn` 模块时自动通过 `edge-node machine-id` 注入 `--machine`，`--allow-origin` 为可选参数（默认允许已校验的公网源站，仍拦截私网/回环与保留地址）。

## 环境变量

| 变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `EDGE_ENDPOINTS` | 是 | — | 控制端地址列表，如 `control.example.net:7443` |
| `EDGE_CA_URL` | 推荐 | — | 集群设备 CA 下载地址，如 `https://console.example.net/api/v1/public/control-ca.pem` |
| `EDGE_CA_SHA256` | 可选 | — | 对 `EDGE_CA_URL` 下载的 CA 执行 SHA-256 校验 |
| `EDGE_MODULES` | 否 | `cdn` | 逗号分隔启用模块：`cdn`、`proxy` 或 `cdn,proxy` |
| `EDGE_CDN_ARGS` | 否 | `--listen 127.0.0.1:18443` | 传递给 `edge-cdn` 的额外参数（如 `--http3`） |
| `EDGE_PROXY_ARGS` | 否 | `--allow-target 127.0.0.1:18082` | 传递给 `edge-proxy` 的额外参数（如 `--public-egress`） |

首次注册前，入口会检查 CDN 的 TCP 监听地址，启用 `--http3` 时也会检查同端口 UDP。检查失败时，令牌仍在状态卷中。请修正配置并复用原卷，避免重新签发令牌。

工作进程参数按空白分隔，不执行引号展开或通配符。公网 CDN 请显式设置本机单播 IP 和端口。任一子进程退出将停止整个容器，由容器重启策略恢复。

## 快速启动

1. 在管理站「**边缘节点**」签发单机或批量发现令牌（Discovery Token），并选择 **Docker 容器** 模式。
2. 单独下载令牌，安全传输到节点 `/root/edge-enroll/enrollment.token`，将文件权限设为 0600。复制控制台命令，通过临时容器从标准输入读取令牌，以 `10002:10002` 将一次性令牌写入命名卷 `edge_node_state`，再启动主容器；容器首次启动会自动从 `EDGE_CA_URL` 拉取集群设备 CA、完成 mTLS 注册并清理令牌文件。

也可以配合同目录 `docker-compose.yml` 启动（提前通过环境变量或 `.env` 设置 `EDGE_ENDPOINTS` 与 `EDGE_CA_URL`）：

```bash
docker compose -f deploy/docker/edge-node/docker-compose.yml up -d
```
