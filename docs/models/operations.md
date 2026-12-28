# 平台自动化

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## PlatformDomain · 门户及员工等入口的独立域名

表 `platform_domains`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `host` | 域名或地址 | `VARCHAR(253) NOT NULL` | `string` |
| `audience` | 外部入口用途 | `VARCHAR(96) NOT NULL` | `string` |
| `certificate_id` | 服务证书 | `BINARY(16)` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(host)
FOREIGN KEY(certificate_id) REFERENCES certificates(id)
```

## SettingsVersion · 配置分组及变更版本

表 `settings_versions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `category` | 分类 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `config_ref` | 配置引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `digest` | 完整性摘要 | `BINARY(32) NOT NULL` | `[]byte` |

```sql
UNIQUE(category,revision)
```

## Theme · 受众品牌静态主题

表 `themes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `bundle_ref` | 主题包引用 | `VARBINARY(512) NOT NULL` | `[]byte` |

```sql
UNIQUE(audience,name,revision)
```

## ClientRelease · 客户端版本与签名下载

表 `client_releases`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `platform` | 客户端平台 | `VARCHAR(96) NOT NULL` | `string` |
| `version_key` | 版本标识 | `VARCHAR(96) NOT NULL` | `string` |
| `artifact_id` | 制品 | `BINARY(16) NOT NULL` | `[]byte` |
| `published_at` | 发布时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(platform,version_key)
FOREIGN KEY(artifact_id) REFERENCES artifacts(id)
```

## Integration · 受控外部扩展和作用域

表 `integrations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `version_key` | 版本标识 | `VARCHAR(96) NOT NULL` | `string` |
| `config_ref` | 配置引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `capabilities` | 能力清单 | `JSON NOT NULL` | `json.RawMessage` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

## AutomationRule · 版本化触发条件及动作

表 `automation_rules`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `scope_id` | 授权范围 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `event_type` | 事件类型 | `VARCHAR(96) NOT NULL` | `string` |
| `conditions` | 匹配条件 | `JSON NOT NULL` | `json.RawMessage` |
| `action_key` | 动作代码 | `VARCHAR(96) NOT NULL` | `string` |
| `limits_json` | 风险和频率限制 | `JSON NOT NULL` | `json.RawMessage` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |

```sql
KEY(event_type,enabled)
UNIQUE(id,revision)
```

## AutomationRun · 同一触发源对目标仅执行一次

表 `automation_runs`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `rule_id` | 自动化规则 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `event_key` | 触发事件幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `target_id` | 目标对象 | `BINARY(16) NOT NULL` | `[]byte` |
| `job_id` | 任务 | `BINARY(16)` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |
| `next_check` | 下次复查 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(rule_id,event_key,target_id)
FOREIGN KEY(job_id) REFERENCES jobs(id)
FOREIGN KEY(rule_id,revision) REFERENCES automation_rules(id,revision)
```

## Schedule · 定时任务触发进度

表 `schedules`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `rule_id` | 自动化规则 | `BINARY(16) NOT NULL` | `[]byte` |
| `zone` | 调度时区 | `VARCHAR(96) NOT NULL` | `string` |
| `cron_spec` | 调度表达式 | `VARCHAR(96) NOT NULL` | `string` |
| `next_fire_at` | 下次调度时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `last_fire_at` | 上次调度时间 | `DATETIME(6)` | `*time.Time` |

```sql
KEY(next_fire_at)
FOREIGN KEY(rule_id) REFERENCES automation_rules(id)
```

## Alert · 资源告警及恢复去重

表 `alerts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `scope_id` | 授权范围 | `BINARY(16) NOT NULL` | `[]byte` |
| `fingerprint` | 指纹 | `BINARY(32) NOT NULL` | `[]byte` |
| `severity` | 告警等级 | `VARCHAR(96) NOT NULL` | `string` |
| `opened_at` | 打开时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `resolved_at` | 恢复时间 | `DATETIME(6)` | `*time.Time` |
| `summary` | 摘要文本 | `VARCHAR(253) NOT NULL` | `string` |

```sql
KEY(scope_id,resolved_at)
```

## ExportJob · 受限下载和过期清理

表 `export_jobs`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `actor_id` | 操作主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `scope_id` | 授权范围 | `BINARY(16) NOT NULL` | `[]byte` |
| `filter_digest` | 查询条件摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `file_ref` | 文件引用 | `VARBINARY(512)` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
FOREIGN KEY(actor_id) REFERENCES identities(id)
```

## BackupRecord · 恢复点和演练验证

表 `backup_records`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `snapshot_ref` | 备份引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `position_key` | 备份日志位置 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `verified_at` | 验证完成时间 | `DATETIME(6)` | `*time.Time` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
