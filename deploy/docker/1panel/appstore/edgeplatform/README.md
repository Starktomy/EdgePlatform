# 1Panel 本地应用商店模板

本目录提供适用于 1Panel 应用商店的 **EdgePlatform v1.0.4** 本地安装模板（零脚本单 Compose 编排，仅需 1Panel 内置 MariaDB）。

将 `edgeplatform` 目录复制到 1Panel 宿主机本地应用目录：

```bash
cp -r deploy/docker/1panel/appstore/edgeplatform /opt/1panel/resource/apps/local/
```

随后在 1Panel 控制台「应用商店 → 更新应用列表 → 本地」中找到 **EdgePlatform**，填写已有 MariaDB 的库名、非 root 账号密码与连接模式（同机 Docker 内网选 `local-plain`）即可一键启动。

启动后查看初始管理员密码、配置 OpenResty 反向代理与填写节点控制域名，请继续参考 [1Panel 单机部署指南](../../README.md#3-查看初始管理员密码)。
