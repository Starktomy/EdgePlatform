# 部署边界

每个域名单独配置证书、受众、上游和允许的路由。portal 与 console 可以分处不同机器，独立发版。control 走 HTTP/2 mTLS，订阅文件与渠道回调各用受限入口。节点分服务 UID 和控制 socket。部署模板仅引用外部配置，不储存密钥。此目录不包含已启用的公网服务。详见[部署和验收](../docs/spec/implementation.md)。
