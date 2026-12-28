# AI 扩展

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## AssistantRun · 独立受众的模型任务和预算

表 `assistant_runs`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `actor_id` | 操作主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16)` | `[]byte` |
| `model_ref` | 模型配置引用 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `policy_digest` | 策略摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `budget_units` | 可消费预算 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |
| `redacted_result_ref` | 脱敏结果引用 | `VARBINARY(512)` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
CHECK(audience='staff' OR project_id IS NOT NULL)
FOREIGN KEY(actor_id,audience) REFERENCES identities(id,audience)
FOREIGN KEY(project_id) REFERENCES projects(id)
UNIQUE(id,audience)
```

## ModelProfile · 可选模型端点与数据驻留限制

表 `model_profiles`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `endpoint_ref` | 模型端点引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `region` | 区域 | `VARCHAR(96) NOT NULL` | `string` |
| `allowed_classes` | 允许的数据等级 | `JSON NOT NULL` | `json.RawMessage` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |

```sql
UNIQUE(audience,name)
```

## AssistantTool · 受众独立的工具授权

表 `assistant_tools`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `tool_key` | 工具标识 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `permission` | 权限动作 | `VARCHAR(96) NOT NULL` | `string` |
| `input_schema` | 参数结构 | `JSON NOT NULL` | `json.RawMessage` |
| `result_limit` | 返回字节上限 | `INT UNSIGNED NOT NULL` | `uint32` |

```sql
UNIQUE(audience,tool_key,revision)
CHECK(audience='staff' OR permission NOT LIKE 'staff.%')
UNIQUE(id,audience)
CHECK(permission=LOWER(permission))
```

## AssistantCall · 脱敏工具请求与消耗证据

表 `assistant_calls`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `run_id` | 助手任务 | `BINARY(16) NOT NULL` | `[]byte` |
| `step_no` | 工具步骤序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `tool_id` | 工具 | `BINARY(16)` | `[]byte` |
| `input_digest` | 输入摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `outcome` | 执行结果 | `VARCHAR(96) NOT NULL` | `string` |
| `billed_units` | 核销单位数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `evidence_ref` | 证据引用 | `VARBINARY(512)` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |

```sql
UNIQUE(run_id,step_no)
FOREIGN KEY(run_id) REFERENCES assistant_runs(id)
FOREIGN KEY(tool_id) REFERENCES assistant_tools(id)
FOREIGN KEY(run_id,audience) REFERENCES assistant_runs(id,audience)
FOREIGN KEY(tool_id,audience) REFERENCES assistant_tools(id,audience)
```

## AssistantProposal · 不可由模型直接执行的建议

表 `assistant_proposals`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `run_id` | 助手任务 | `BINARY(16) NOT NULL` | `[]byte` |
| `target_id` | 目标对象 | `BINARY(16) NOT NULL` | `[]byte` |
| `base_rev` | 基线版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `diff_ref` | 差异引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `evidence_digest` | 证据摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL CHECK(audience='staff')` | `string` |

```sql
FOREIGN KEY(run_id) REFERENCES assistant_runs(id)
FOREIGN KEY(run_id,audience) REFERENCES assistant_runs(id,audience)
```
