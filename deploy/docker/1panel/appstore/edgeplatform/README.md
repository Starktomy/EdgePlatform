# 1Panel 本地应用商店模板

将当前 `edgeplatform` 目录复制到 1Panel 宿主机本地应用目录后即可在应用商店图形化安装：

```bash
cp -r deploy/docker/1panel/appstore/edgeplatform /opt/1panel/resource/apps/local/
```

随后在 1Panel 控制台「应用商店 → 更新应用列表 → 本地」中找到 **EdgePlatform**，填写已有 MariaDB 的库名、非 root 账号密码和连接模式（本地 Docker 选 `local-plain`）即可一键启动。
