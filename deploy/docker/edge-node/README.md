# Docker 运行纯 CDN / Proxy 边缘节点

适用于无 BGP、WireGuard 与宿主机 XDP 需求的纯边缘代理（`proxy`）和 CDN（`cdn`）节点。需要路由或宿主机 XDP 防护的节点请使用宿主机一键脚本 [install-node.sh](../../install-node.sh)。

## 快速启动

1. 在管理站「边缘节点」签发单机或批量注册令牌，并选择 **Docker 容器** 模式。
2. 控制台会生成完整复制命令：先通过镜像内置的非特权用户 `10002` 把一次性令牌写入命名卷 `edge_node_state`，再启动容器；容器首次启动自动通过 `EDGE_CA_URL`（如 `https://console.example.net/api/v1/public/control-ca.pem`）拉取集群设备 CA 完成注册并清理令牌文件。

也可以配合 `docker-compose.yml` 启动：

```bash
docker compose -f deploy/docker/edge-node/docker-compose.yml up -d
```

容器以非特权用户 `10002:10002`、只读根文件系统运行，仅保留 `NET_BIND_SERVICE` 能力。
