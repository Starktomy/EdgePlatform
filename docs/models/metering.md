# 计量与额度

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## QuotaPool · 项目内同单位额度共享边界

表 `quota_pools`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `metric` | 计量项 | `VARCHAR(96) NOT NULL` | `string` |
| `unit_key` | 计量单位 | `VARCHAR(96) NOT NULL` | `string` |
| `policy_digest` | 策略摘要 | `BINARY(32) NOT NULL` | `[]byte` |

```sql
UNIQUE(project_id,id,metric)
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## QuotaPeriod · 限额已用及未结清分配量

表 `quota_periods`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `pool_id` | 资源池 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `metric` | 计量项 | `VARCHAR(32) NOT NULL` | `string` |
| `start_at` | 窗口开始 | `DATETIME(6) NOT NULL` | `time.Time` |
| `end_at` | 窗口结束 | `DATETIME(6) NOT NULL` | `time.Time` |
| `ceiling` | 账期总额度 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `outstanding` | 已发未核销额度 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `consumed` | 已核销量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
CHECK(end_at>start_at)
CHECK(outstanding+consumed<=ceiling)
UNIQUE(pool_id,start_at)
UNIQUE(project_id,id)
FOREIGN KEY(project_id) REFERENCES projects(id)
FOREIGN KEY(project_id,pool_id,metric) REFERENCES quota_pools(project_id,id,metric)
UNIQUE(project_id,id,metric)
```

## QuotaMember · 允许扣减本账期的权益

表 `quota_members`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `period_id` | 账期 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
PRIMARY KEY(project_id,entitlement_id,period_id)
FOREIGN KEY(project_id,entitlement_id) REFERENCES entitlements(project_id,id)
FOREIGN KEY(project_id,period_id) REFERENCES quota_periods(project_id,id)
```

## RateWindow · 倍率及跨账期规则

表 `rate_windows`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `pool_id` | 资源池 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `starts_at` | 开始时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `ends_at` | 结束时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `numerator` | 倍率分子 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `denominator` | 倍率分母 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(pool_id,revision,starts_at)
CHECK(denominator>0 AND ends_at>starts_at)
FOREIGN KEY(pool_id) REFERENCES quota_pools(id)
```

## QuotaReset · 到期重置和人工更正凭据

表 `quota_resets`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `period_id` | 账期 | `BINARY(16) NOT NULL` | `[]byte` |
| `reason` | 原因 | `VARCHAR(96) NOT NULL` | `string` |
| `source_key` | 来源幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `replacement_id` | 替代账期 | `BINARY(16) NOT NULL` | `[]byte` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(period_id,source_key)
CHECK(period_id<>replacement_id)
FOREIGN KEY(period_id) REFERENCES quota_periods(id)
FOREIGN KEY(replacement_id) REFERENCES quota_periods(id)
```

## QuotaGrant · 绑定副本和主体的短期可用额度

表 `quota_grants`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `period_id` | 账期 | `BINARY(16) NOT NULL` | `[]byte` |
| `principal_id` | 代理计量主体 | `BINARY(16)` | `[]byte` |
| `reserved` | 预留单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `consumed` | 已核销量 | `BIGINT UNSIGNED NOT NULL CHECK(consumed<=reserved)` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |

```sql
FOREIGN KEY(project_id,entitlement_id,period_id) REFERENCES quota_members(project_id,entitlement_id,period_id)
FOREIGN KEY(project_id,entitlement_id,principal_id) REFERENCES proxy_principals(project_id,entitlement_id,id)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
UNIQUE(project_id,entitlement_id,period_id,id)
UNIQUE(id,assignment_id)
```

## UsageBatch · 计数器代次下的不可变计量批

表 `usage_batches`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `meter_epoch` | 计数器代次 | `BINARY(16) NOT NULL` | `[]byte` |
| `seq` | 序号 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `envelope_digest` | 批次信封摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `policy_revision` | 策略版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `start_ms` | 开始时间戳毫秒 | `BIGINT NOT NULL` | `int64` |
| `end_ms` | 结束时间戳毫秒 | `BIGINT NOT NULL` | `int64` |
| `accepted_at` | 接收时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `settled_at` | 结算时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE (assignment_id,meter_epoch,seq)
KEY (settled_at,accepted_at)
FOREIGN KEY (assignment_id) REFERENCES assignments(id)
CHECK(end_ms>start_ms AND seq>0)
UNIQUE(id,assignment_id)
```

## UsageLine · 计费明细与原始用量

表 `usage_lines`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `batch_id` | 批次 | `BINARY(16) NOT NULL` | `[]byte` |
| `line_no` | 明细序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `resource_id` | 目标资源 | `BINARY(16) NOT NULL` | `[]byte` |
| `period_id` | 账期 | `BINARY(16) NOT NULL` | `[]byte` |
| `principal_id` | 代理计量主体 | `BINARY(16)` | `[]byte` |
| `credential_id` | 凭据 | `BINARY(16)` | `[]byte` |
| `generation` | 凭据版本 | `BIGINT UNSIGNED` | `*uint64` |
| `grant_id` | 预发额度 | `BINARY(16)` | `[]byte` |
| `endpoint_id` | 入口 | `BINARY(16)` | `[]byte` |
| `metric` | 计量项 | `VARCHAR(32) NOT NULL` | `string` |
| `upload_bytes` | 客户上传字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `download_bytes` | 客户下行字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `raw_quantity` | 原始数量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `billed_units` | 核销单位数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
PRIMARY KEY(batch_id,line_no)
FOREIGN KEY(batch_id) REFERENCES usage_batches(id)
FOREIGN KEY(project_id,entitlement_id,period_id) REFERENCES quota_members(project_id,entitlement_id,period_id)
FOREIGN KEY(project_id,entitlement_id,principal_id) REFERENCES proxy_principals(project_id,entitlement_id,id)
FOREIGN KEY(principal_id,credential_id,generation) REFERENCES credential_versions(principal_id,credential_id,generation)
FOREIGN KEY(grant_id) REFERENCES quota_grants(id)
FOREIGN KEY(project_id,period_id,metric) REFERENCES quota_periods(project_id,id,metric)
CHECK((credential_id IS NULL AND generation IS NULL) OR (credential_id IS NOT NULL AND generation IS NOT NULL AND principal_id IS NOT NULL))
FOREIGN KEY(project_id,entitlement_id,period_id,grant_id) REFERENCES quota_grants(project_id,entitlement_id,period_id,id)
FOREIGN KEY(batch_id,assignment_id) REFERENCES usage_batches(id,assignment_id)
FOREIGN KEY(grant_id,assignment_id) REFERENCES quota_grants(id,assignment_id)
```

## MeterCheckpoint · 连续序列与缺口跟踪

表 `meter_checkpoints`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `meter_epoch` | 计数器代次 | `BINARY(16) NOT NULL` | `[]byte` |
| `contiguous_seq` | 无缺口最大序号 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `max_seen` | 已见最大序号 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `gaps` | 缺失序号区间 | `JSON NOT NULL` | `json.RawMessage` |
| `finalized_at` | 封账时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(assignment_id,meter_epoch)
CHECK(contiguous_seq<=max_seen)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
```

## UsageAdjustment · 历史用量冲正且保留证据

表 `usage_adjustments`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `batch_id` | 批次 | `BINARY(16) NOT NULL` | `[]byte` |
| `line_no` | 明细序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `source_key` | 来源幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `delta_units` | 有符号调整单位 | `BIGINT NOT NULL` | `int64` |
| `reason` | 原因 | `VARCHAR(253) NOT NULL` | `string` |
| `approved_by` | 批准员工 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(batch_id,line_no,source_key)
FOREIGN KEY(batch_id,line_no) REFERENCES usage_lines(batch_id,line_no)
FOREIGN KEY(batch_id) REFERENCES usage_batches(id)
FOREIGN KEY(approved_by) REFERENCES identities(id)
```

## BandwidthSample · 按站点及副本对齐的带宽窗口

表 `bandwidth_samples`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `site_id` | 站点 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `window_start` | 采样窗口开始 | `DATETIME(6) NOT NULL` | `time.Time` |
| `duration_ms` | 窗口毫秒 | `INT UNSIGNED NOT NULL` | `uint32` |
| `egress_bytes` | 边缘下行字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `complete` | 样本是否完整 | `BOOLEAN NOT NULL` | `bool` |

```sql
UNIQUE(site_id,assignment_id,window_start)
CHECK(duration_ms>0)
FOREIGN KEY(site_id) REFERENCES cdn_sites(id)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
```
