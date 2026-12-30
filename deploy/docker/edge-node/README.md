# Docker 运行纯 CDN / Proxy 边缘节点

适用于无 BGP、WireGuard 与宿主机 XDP 需求的纯边缘代理（`proxy`）和 CDN（`cdn`）节点。需要路由或宿主机 XDP 防护的节点请使用宿主机一键脚本 [install-node.sh](../../install-node.sh)。

## 快速启动

1. 从管理站下载集群设备 CA 公共证书放到 `/opt/edge-node/machine-ca.pem`（或通过 `EDGE_CA` 传入）。
2. 在管理站「边缘节点」签发单机或批量注册令牌，写入 `/opt/edge-node/enrollment.token`（权限 `0600`）。
3. 启动容器（使用 `host` 网络以绑定 `80`/`443` 与 QUIC UDP 端口，注册完成后自动清理可写的令牌文件）：

```bash
docker compose -f deploy/docker/edge-node/docker-compose.yml up -d
```

容器以非特权用户 `10002:10002`、只读根文件系统运行，仅保留 `NET_BIND_SERVICE` 能力。
