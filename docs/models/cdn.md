# 站点与证书

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## CDNSite · 客户站点与生效配置

表 `cdn_sites`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(24) NOT NULL DEFAULT 'cdn' CHECK(kind='cdn')` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `config_ref` | 配置引用 | `VARBINARY(512) NOT NULL` | `[]byte` |

```sql
UNIQUE(project_id,id)
FOREIGN KEY(project_id,entitlement_id,kind) REFERENCES entitlements(project_id,id,kind)
UNIQUE(id,project_id)
```

## DomainClaim · 规范化域名唯一认领

表 `domain_claims`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `site_id` | 站点 | `BINARY(16) NOT NULL` | `[]byte` |
| `canonical_name` | 规范域名 | `VARBINARY(253) NOT NULL` | `[]byte` |
| `challenge_digest` | 挑战摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `verified_at` | 验证完成时间 | `DATETIME(6)` | `*time.Time` |
| `released_at` | 释放时间 | `DATETIME(6)` | `*time.Time` |
| `live_slot` | 在用占位 | `TINYINT AS (IF(released_at IS NULL,1,NULL)) STORED` | `*int8` |

```sql
UNIQUE(canonical_name,live_slot)
FOREIGN KEY(site_id) REFERENCES cdn_sites(id)
CHECK(OCTET_LENGTH(canonical_name)>0)
```

## DNSConnection · 受限区域的 DNS 授权

表 `dns_connections`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `zone` | DNS区域 | `VARCHAR(253) NOT NULL` | `string` |
| `provider` | 外部服务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `credential_ref` | 授权材料引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(project_id,zone,provider)
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## DNSChange · 可逆的记录变更及原值

表 `dns_changes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `connection_id` | DNS授权 | `BINARY(16) NOT NULL` | `[]byte` |
| `claim_id` | 域名认领 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `before_value` | 变更前记录 | `JSON NOT NULL` | `json.RawMessage` |
| `after_value` | 变更后记录 | `JSON NOT NULL` | `json.RawMessage` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(connection_id,request_key)
FOREIGN KEY(connection_id) REFERENCES dns_connections(id)
FOREIGN KEY(claim_id) REFERENCES domain_claims(id)
```

## SiteVersion · 每次发布的站点不可变配置

表 `site_versions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `site_id` | 站点 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `base_rev` | 基线版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `digest` | 完整性摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `config_ref` | 配置引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(site_id,revision)
CHECK(revision>base_rev)
FOREIGN KEY(site_id) REFERENCES cdn_sites(id)
```

## Origin · 版本化的源站目标和健康探测

表 `origins`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `version_id` | 站点版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `scheme` | 回源协议 | `VARCHAR(96) NOT NULL` | `string` |
| `host` | 域名或地址 | `VARCHAR(253) NOT NULL` | `string` |
| `port` | 端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `host_header` | 回源Host | `VARCHAR(253) NOT NULL` | `string` |
| `tls_name` | 回源TLS名称 | `VARCHAR(253)` | `*string` |
| `weight` | 权重 | `INT UNSIGNED NOT NULL` | `uint32` |
| `probe_path` | 探测路径 | `VARCHAR(253) NOT NULL` | `string` |

```sql
CHECK(scheme IN ('http','https'))
CHECK(port>0)
FOREIGN KEY(version_id) REFERENCES site_versions(id)
```

## SiteRule · 有序缓存重写路由和访问规则

表 `site_rules`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `version_id` | 站点版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `priority` | 优先级 | `INT UNSIGNED NOT NULL` | `uint32` |
| `conditions` | 匹配条件 | `JSON NOT NULL` | `json.RawMessage` |
| `action` | 操作 | `JSON NOT NULL` | `json.RawMessage` |

```sql
UNIQUE(version_id,kind,priority)
FOREIGN KEY(version_id) REFERENCES site_versions(id)
```

## WAFPolicy · 平台防护基线或项目策略

表 `waf_policies`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16)` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `mode_key` | 工作模式 | `VARCHAR(96) NOT NULL` | `string` |
| `rules` | 策略规则集 | `JSON NOT NULL` | `json.RawMessage` |

```sql
KEY(project_id,name,revision)
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## WAFBinding · 站点版本实际应用的策略

表 `waf_bindings`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `version_id` | 站点版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `policy_id` | 策略 | `BINARY(16) NOT NULL` | `[]byte` |
| `priority` | 优先级 | `INT UNSIGNED NOT NULL` | `uint32` |

```sql
UNIQUE(version_id,priority)
FOREIGN KEY(version_id) REFERENCES site_versions(id)
FOREIGN KEY(policy_id) REFERENCES waf_policies(id)
```

## Certificate · 受控私钥引用和证书链

表 `certificates`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16)` | `[]byte` |
| `fingerprint` | 指纹 | `BINARY(32) NOT NULL` | `[]byte` |
| `chain_ref` | 证书链引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `private_key_ref` | 证书私钥引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `not_before` | 证书生效时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `not_after` | 证书失效时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
KEY(project_id,fingerprint)
CHECK(not_before<not_after)
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## CertificateBinding · 站点域名的有效证书

表 `certificate_bindings`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `claim_id` | 域名认领 | `BINARY(16) NOT NULL` | `[]byte` |
| `certificate_id` | 服务证书 | `BINARY(16) NOT NULL` | `[]byte` |
| `activated_at` | 激活时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `retired_at` | 退役时间 | `DATETIME(6)` | `*time.Time` |
| `live_slot` | 在用占位 | `TINYINT AS (IF(retired_at IS NULL,1,NULL)) STORED` | `*int8` |

```sql
UNIQUE(claim_id,live_slot)
FOREIGN KEY(claim_id) REFERENCES domain_claims(id)
FOREIGN KEY(certificate_id) REFERENCES certificates(id)
```

## ACMEOrder · 证书申请与续期去重

表 `acme_orders`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `claim_id` | 域名认领 | `BINARY(16) NOT NULL` | `[]byte` |
| `account_ref` | 账户材料引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `challenge_type` | 挑战类型 | `VARCHAR(96) NOT NULL` | `string` |
| `request_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `retry_at` | 重试时间 | `DATETIME(6)` | `*time.Time` |
| `certificate_id` | 服务证书 | `BINARY(16)` | `[]byte` |

```sql
UNIQUE(claim_id,request_key)
FOREIGN KEY(claim_id) REFERENCES domain_claims(id)
FOREIGN KEY(certificate_id) REFERENCES certificates(id)
```

## CacheJob · 清理或预热范围

表 `cache_jobs`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `site_id` | 站点 | `BINARY(16) NOT NULL` | `[]byte` |
| `job_id` | 任务 | `BINARY(16) NOT NULL` | `[]byte` |
| `action_key` | 动作代码 | `VARCHAR(96) NOT NULL` | `string` |
| `paths` | 缓存操作路径 | `JSON NOT NULL` | `json.RawMessage` |
| `deadline` | 操作截止 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(job_id)
CHECK(action_key IN ('purge','prefetch'))
FOREIGN KEY(site_id) REFERENCES cdn_sites(id)
FOREIGN KEY(job_id) REFERENCES jobs(id)
```
