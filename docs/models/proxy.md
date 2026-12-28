# 代理与凭据

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## ProxyService · 平台协议线路和最少副本数

表 `proxy_services`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 运营方标识 | `BINARY(16) NOT NULL` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `protocol` | 线路协议 | `VARCHAR(32) NOT NULL` | `string` |
| `template_ref` | 模板引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `min_ready` | 最少就绪副本 | `INT UNSIGNED NOT NULL` | `uint32` |
| `link_transport` | 线路传输方式 | `VARCHAR(16) NOT NULL` | `string` |
| `security_mode` | 安全层配置 | `VARCHAR(16) NOT NULL` | `string` |
| `flow_key` | 可选的VLESS流控模式 | `VARCHAR(32) NOT NULL DEFAULT ''` | `string` |
| `client_options` | 客户端公开协议选项 | `JSON NOT NULL DEFAULT '{}'` | `json.RawMessage` |

```sql
UNIQUE (org_id,name)
CHECK(min_ready>0)
CHECK((protocol IN ('http','socks5') AND link_transport='tcp' AND security_mode IN ('tls','none')) OR (protocol IN ('vless','vmess','trojan') AND link_transport IN ('tcp','ws','grpc','http','httpupgrade') AND security_mode IN ('tls','none')) OR (protocol='vless' AND link_transport='tcp' AND security_mode='reality') OR (protocol IN ('hysteria','hysteria2','tuic') AND link_transport='quic' AND security_mode='tls') OR (protocol IN ('anytls','naive') AND link_transport='tcp' AND security_mode='tls') OR (protocol IN ('shadowsocks','mieru') AND link_transport IN ('tcp','udp') AND security_mode='native'))
CHECK(flow_key='' OR (protocol='vless' AND link_transport='tcp' AND security_mode IN ('tls','reality') AND flow_key='xtls-rprx-vision'))
```

## ProxyEndpoint · 客户可见地址与发布版本

表 `proxy_endpoints`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `service_id` | 代理服务 | `BINARY(16) NOT NULL` | `[]byte` |
| `host` | 域名或地址 | `VARCHAR(253) NOT NULL` | `string` |
| `port` | 端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `transport` | 传输协议 | `VARCHAR(8) NOT NULL` | `string` |
| `tls_ref` | TLS材料引用 | `VARBINARY(512)` | `[]byte` |
| `catalog_revision` | 入口目录版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `published_revision` | 已发布版本 | `BIGINT UNSIGNED` | `*uint64` |

```sql
CHECK(transport IN ('tcp','udp'))
UNIQUE (service_id,host,port,transport)
FOREIGN KEY (service_id) REFERENCES proxy_services(id)
CHECK(port>0)
```

## ProxyRealm · 共享监听的账号命名空间

表 `proxy_realms`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `allowed_protocols` | 允许的代理协议 | `JSON NOT NULL` | `json.RawMessage` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(name)
```

## EndpointRealm · 入口和认证域绑定

表 `endpoint_realms`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `endpoint_id` | 入口 | `BINARY(16) NOT NULL` | `[]byte` |
| `realm_id` | 认证域 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(endpoint_id)
FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id)
FOREIGN KEY(realm_id) REFERENCES proxy_realms(id)
```

## ProxyGroup · 套餐授权的线路集合

表 `proxy_groups`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `region` | 区域 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(name,region)
```

## ProxyGroupMember · 线路组的可分配入口

表 `proxy_group_members`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `group_id` | 线路组 | `BINARY(16) NOT NULL` | `[]byte` |
| `endpoint_id` | 入口 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(group_id,endpoint_id)
FOREIGN KEY(group_id) REFERENCES proxy_groups(id)
FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id)
```

## ProxyGroupRight · 项目权益与线路组的授权

表 `proxy_group_rights`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `group_id` | 线路组 | `BINARY(16) NOT NULL` | `[]byte` |
| `valid_until` | 授权截止 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(entitlement_id,group_id)
FOREIGN KEY(entitlement_id) REFERENCES entitlements(id)
FOREIGN KEY(group_id) REFERENCES proxy_groups(id)
```

## SubscriptionTemplate · 客户端格式及渲染模板版本

表 `subscription_templates`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `format_key` | 客户端格式 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `template_ref` | 模板引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `tested_build` | 通过测试的构建 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(format_key,revision)
```

## ProxyPrincipal · 订阅身份或正向代理子账号

表 `proxy_principals`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(24) NOT NULL CHECK(kind IN ('subscription','forward'))` | `string` |
| `realm_id` | 认证域 | `BINARY(16) NOT NULL` | `[]byte` |
| `login_key` | 规范化子账号名 | `VARBINARY(96)` | `[]byte` |
| `policy` | 权益或授权策略 | `JSON NOT NULL` | `json.RawMessage` |
| `label` | 显示名称 | `VARCHAR(256) NOT NULL DEFAULT ''` | `string` |
| `format_key` | 客户端格式 | `VARCHAR(32) NOT NULL DEFAULT 'sing-box'` | `string` |

```sql
UNIQUE(realm_id,login_key)
UNIQUE(project_id,entitlement_id,id)
CHECK((kind='forward' AND login_key IS NOT NULL AND LENGTH(login_key)>0) OR
(kind='subscription' AND login_key IS NULL))
CHECK(format_key='sing-box')
FOREIGN KEY(project_id,entitlement_id,kind) REFERENCES entitlements(project_id,id,kind)
FOREIGN KEY(realm_id) REFERENCES proxy_realms(id)
```

## SubscriptionToken · 订阅下载令牌的摘要与时限

表 `subscription_tokens`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `digest` | 完整性摘要 | `BINARY(32) PRIMARY KEY` | `[]byte` |
| `principal_id` | 代理计量主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(24) NOT NULL DEFAULT 'subscription' CHECK(kind='subscription')` | `string` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |
| `active_slot` | 在用占位 | `TINYINT AS (IF(revoked_at IS NULL,1,NULL)) STORED` | `*int8` |

```sql
UNIQUE(principal_id,active_slot)
FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
FOREIGN KEY(project_id,entitlement_id,kind) REFERENCES entitlements(project_id,id,kind)
```

## CredentialVersion · 认证材料版本及撤销状态

表 `credential_versions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `credential_id` | 凭据 | `BINARY(16) NOT NULL` | `[]byte` |
| `generation` | 凭据版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `principal_id` | 代理计量主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `material_ref` | 认证材料引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `valid_until` | 授权截止 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
PRIMARY KEY(credential_id,generation)
UNIQUE(principal_id,credential_id,generation)
FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
```

## EndpointAccess · 编译后按入口生效的授权

表 `endpoint_access`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `principal_id` | 代理计量主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `endpoint_id` | 入口 | `BINARY(16) NOT NULL` | `[]byte` |
| `access_revision` | 入口授权版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
PRIMARY KEY(principal_id,endpoint_id)
FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id)
```

## ProxyPolicy · 主体来源目的地及并发速率约束

表 `proxy_policies`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `principal_id` | 代理计量主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `protocols` | 允许协议 | `JSON NOT NULL` | `json.RawMessage` |
| `sources` | 允许来源 | `JSON NOT NULL` | `json.RawMessage` |
| `destinations` | 目的地策略 | `JSON NOT NULL` | `json.RawMessage` |
| `max_sessions` | 并发上限 | `INT UNSIGNED NOT NULL` | `uint32` |
| `rate_bps` | 速率位每秒 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(principal_id,revision)
FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
```

## EgressPool · 按地区及共享方式管理出口

表 `egress_pools`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `region` | 区域 | `VARCHAR(96) NOT NULL` | `string` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `exclusive_ip` | 独享地址标志 | `BOOLEAN NOT NULL` | `bool` |

```sql
UNIQUE(region,name)
```

## AccessRevocation · 持久化最小拒绝水位

表 `access_revocations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `credential_id` | 凭据 | `BINARY(16) NOT NULL` | `[]byte` |
| `through_generation` | 拒绝至此凭据版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `force_close` | 是否强制断开 | `BOOLEAN NOT NULL` | `bool` |
| `deadline` | 操作截止 | `DATETIME(6) NOT NULL` | `time.Time` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(credential_id,through_generation)
FOREIGN KEY(credential_id,through_generation) REFERENCES credential_versions(credential_id,generation)
```

## ProxyEndpointTarget · 入口候选副本及探测有效期

表 `proxy_endpoint_targets`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `endpoint_id` | 入口 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `weight` | 权重 | `INT UNSIGNED NOT NULL` | `uint32` |
| `ready_until` | 健康有效期 | `DATETIME(6)` | `*time.Time` |

```sql
PRIMARY KEY (endpoint_id,assignment_id)
FOREIGN KEY (endpoint_id) REFERENCES proxy_endpoints(id)
FOREIGN KEY (assignment_id) REFERENCES assignments(id)
```

## ProxyEndpointPlacement · 入口在节点上的环回监听与证书放置

表 `proxy_endpoint_placements`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `endpoint_id` | 入口 | `BINARY(16) NOT NULL` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `listen_ip` | 环回监听地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `listen_port` | 环回监听端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `tls_certificate_sha256` | TLS证书指纹 | `BINARY(32)` | `[]byte` |
| `weight` | 权重 | `INT UNSIGNED NOT NULL DEFAULT 1` | `uint32` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL DEFAULT TRUE` | `bool` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `updated_at` | 最近更新时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
PRIMARY KEY(endpoint_id,machine_id)
UNIQUE(machine_id,listen_port)
CHECK(OCTET_LENGTH(listen_ip)=4)
CHECK(listen_port BETWEEN 1024 AND 65535)
CHECK(weight BETWEEN 1 AND 1000)
FOREIGN KEY(endpoint_id) REFERENCES proxy_endpoints(id)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## EgressAddress · 机器可用的出口地址

表 `egress_addresses`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `pool_id` | 资源池 | `BINARY(16) NOT NULL` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `ip` | 地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(machine_id,ip)
FOREIGN KEY(pool_id) REFERENCES egress_pools(id)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## DedicatedEgress · 专属出口占用

表 `dedicated_egress`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `address_id` | 出口地址 | `BINARY(16) NOT NULL` | `[]byte` |
| `principal_id` | 代理计量主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `starts_at` | 开始时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `released_at` | 释放时间 | `DATETIME(6)` | `*time.Time` |
| `live_slot` | 在用占位 | `TINYINT AS (IF(released_at IS NULL,1,NULL)) STORED` | `*int8` |

```sql
UNIQUE(address_id,live_slot)
FOREIGN KEY(address_id) REFERENCES egress_addresses(id)
FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
```

## RevocationReceipt · 每个副本的拒绝与断开证据

表 `revocation_receipts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `revocation_id` | 撤销指令 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `blocked` | 新连接是否已禁止 | `BOOLEAN NOT NULL` | `bool` |
| `closed_count` | 已断开数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `remaining` | 剩余连接数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `sampled_at` | 采样时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(revocation_id,assignment_id)
FOREIGN KEY(revocation_id) REFERENCES access_revocations(id)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
```

## ConnectionLease · 分布式并发和来源名额

表 `connection_leases`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `principal_id` | 代理计量主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `source_digest` | 在线来源摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `slots` | 并发名额 | `INT UNSIGNED NOT NULL` | `uint32` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
KEY(principal_id,expires_at)
FOREIGN KEY(principal_id) REFERENCES proxy_principals(id)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
```

## ForwardControl · 本地正向代理独占绑定与发布版本

表 `forward_control`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `TINYINT PRIMARY KEY CHECK(id=1)` | `int8` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16)` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL DEFAULT 1` | `uint64` |
| `active_revision` | 已确认的生效版本 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `http_port` | 本机 HTTP 代理端口 | `INT UNSIGNED NOT NULL` | `uint32` |
| `socks_port` | 本机 SOCKS5 代理端口 | `INT UNSIGNED NOT NULL` | `uint32` |
| `ready_until` | 健康有效期 | `DATETIME(6)` | `*time.Time` |

```sql
CHECK(revision>=active_revision)
CHECK(http_port BETWEEN 1024 AND 65535 AND socks_port BETWEEN 1024 AND 65535 AND http_port<>socks_port)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## ForwardRelease · 绑定设备证书的正向代理加密快照及执行结果

表 `forward_releases`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `operation_id` | 部署操作 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `cert_digest` | 设备证书摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `artifact_id` | 制品 | `BINARY(16) NOT NULL UNIQUE` | `[]byte` |
| `instruction` | 序列化的版本指令 | `VARBINARY(1024) NOT NULL` | `[]byte` |
| `sealed_artifact` | 仅目标机器可解密的配置制品 | `MEDIUMBLOB` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `first_epoch` | 首次下发时的设备会话代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `last_dispatch_epoch` | 最近下发时的设备会话代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `receipt_id` | 回执 | `BINARY(16) UNIQUE` | `[]byte` |
| `result_digest` | 执行回执摘要 | `BINARY(32)` | `[]byte` |
| `verified` | 执行并通过验证 | `BOOLEAN` | `*bool` |
| `executed_under_epoch` | 执行会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `received_at` | 接收时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(machine_id,revision)
CHECK(first_epoch<=last_dispatch_epoch)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## SingboxControl · 节点订阅数据面发布队列与生效状态

表 `singbox_controls`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `active_revision` | 已确认的生效版本 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `ttl_seconds` | 发布租约秒数 | `INT UNSIGNED NOT NULL` | `uint32` |
| `ready_until` | 健康有效期 | `DATETIME(6)` | `*time.Time` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `updated_at` | 最近更新时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
CHECK(revision>=active_revision)
CHECK(ttl_seconds BETWEEN 15 AND 86400)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## SingboxRelease · 绑定设备证书的订阅代理加密快照及执行结果

表 `singbox_releases`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `operation_id` | 部署操作 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `cert_digest` | 设备证书摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `artifact_id` | 制品 | `BINARY(16) NOT NULL UNIQUE` | `[]byte` |
| `instruction` | 序列化的版本指令 | `VARBINARY(1024) NOT NULL` | `[]byte` |
| `sealed_artifact` | 仅目标机器可解密的配置制品 | `MEDIUMBLOB` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `first_epoch` | 首次下发时的设备会话代次 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `last_dispatch_epoch` | 最近下发时的设备会话代次 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `receipt_id` | 回执 | `BINARY(16) UNIQUE` | `[]byte` |
| `result_digest` | 执行回执摘要 | `BINARY(32)` | `[]byte` |
| `verified` | 执行并通过验证 | `BOOLEAN` | `*bool` |
| `error_code` | 错误代码 | `VARCHAR(64)` | `*string` |
| `executed_under_epoch` | 执行会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `received_at` | 接收时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(machine_id,revision)
CHECK(first_epoch<=last_dispatch_epoch)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```
