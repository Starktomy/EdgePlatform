# 协调与审计

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Job · 请求幂等及最终提交决定

表 `jobs`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `client_key` | 请求幂等键 | `VARBINARY(96) NOT NULL` | `[]byte` |
| `request_digest` | 请求摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |
| `decision` | 最终决定 | `VARCHAR(16)` | `*string` |
| `deadline` | 操作截止 | `DATETIME(6) NOT NULL` | `time.Time` |
| `decided_at` | 决策时间 | `DATETIME(6)` | `*time.Time` |
| `project_id` | 项目 | `BINARY(16)` | `[]byte` |

```sql
UNIQUE (org_id,client_key)
KEY (state,deadline)
FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id)
```

## CoordinatorLease · 协调器租约和旧主隔离

表 `coordinator_leases`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `scope_id` | 授权范围 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `owner` | 持有者 | `BINARY(16) NOT NULL` | `[]byte` |
| `epoch` | 租约代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `lease_until` | 租约截止 | `DATETIME(6) NOT NULL` | `time.Time` |

## OutboxEvent · 事务内产生的待投递事件

表 `event_outbox`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `event_id` | 事件 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `destination` | 投递目标 | `VARCHAR(32) NOT NULL` | `string` |
| `aggregate_id` | 事件聚合根 | `BINARY(16) NOT NULL` | `[]byte` |
| `seq` | 序号 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `event_type` | 事件类型 | `VARCHAR(48) NOT NULL` | `string` |
| `payload_ref` | 消息负载引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `claimed_by` | 领取实例 | `BINARY(16)` | `[]byte` |
| `claim_until` | 任务占有期限 | `DATETIME(6)` | `*time.Time` |
| `due_at` | 预定时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `attempts` | 已尝试次数 | `INT UNSIGNED NOT NULL DEFAULT 0` | `uint32` |
| `delivered_at` | 投递完成时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE (destination,aggregate_id,seq)
KEY (destination,delivered_at,due_at)
```

## InboxEvent · 多副本消费去重

表 `event_inbox`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `source_id` | 事件来源 | `BINARY(16) NOT NULL` | `[]byte` |
| `event_id` | 事件 | `BINARY(16) NOT NULL` | `[]byte` |
| `digest` | 完整性摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `accepted_at` | 接收时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
PRIMARY KEY (source_id,event_id)
```

## AuditEntry · 运营和客户操作的脱敏证据

表 `platform_audit`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `principal` | 审计操作者 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `action` | 操作 | `VARCHAR(64) NOT NULL` | `string` |
| `resource_id` | 目标资源 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_id` | 请求标识 | `BINARY(16) NOT NULL` | `[]byte` |
| `before_digest` | 变更前摘要 | `BINARY(32)` | `[]byte` |
| `after_digest` | 变更后摘要 | `BINARY(32)` | `[]byte` |
| `recorded_at` | 记录时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
KEY (org_id,resource_id,recorded_at)
```

## ChangeSet · 变更计划差异和风险级别

表 `change_sets`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `target_id` | 目标对象 | `BINARY(16) NOT NULL` | `[]byte` |
| `base_rev` | 基线版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `plan_digest` | 计划摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `risk` | 风险等级 | `VARCHAR(96) NOT NULL` | `string` |
| `author_id` | 提交者 | `BINARY(16) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `job_id` | 任务 | `BINARY(16)` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL DEFAULT 'staff' CHECK(audience='staff')` | `string` |

```sql
FOREIGN KEY(author_id) REFERENCES identities(id)
FOREIGN KEY(job_id) REFERENCES jobs(id)
FOREIGN KEY(author_id,audience) REFERENCES identities(id,audience)
UNIQUE(id,plan_digest)
```

## ChangeApproval · 绑定差异摘要的变更审批

表 `change_approvals`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `change_id` | 变更单 | `BINARY(16) NOT NULL` | `[]byte` |
| `reviewer_id` | 审批人 | `BINARY(16) NOT NULL` | `[]byte` |
| `plan_digest` | 计划摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `decision` | 最终决定 | `VARCHAR(96) NOT NULL` | `string` |
| `decided_at` | 决策时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL DEFAULT 'staff' CHECK(audience='staff')` | `string` |

```sql
UNIQUE(change_id,reviewer_id,plan_digest)
FOREIGN KEY(change_id) REFERENCES change_sets(id)
FOREIGN KEY(reviewer_id) REFERENCES identities(id)
FOREIGN KEY(reviewer_id,audience) REFERENCES identities(id,audience)
FOREIGN KEY(change_id,plan_digest) REFERENCES change_sets(id,plan_digest)
```

## IdempotencyKey · 按主体动作及范围重放写入响应

表 `idempotency_keys`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `actor_id` | 操作主体 | `BINARY(16) NOT NULL` | `[]byte` |
| `scope_id` | 授权范围 | `BINARY(16) NOT NULL` | `[]byte` |
| `action_key` | 动作代码 | `VARCHAR(96) NOT NULL` | `string` |
| `client_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `request_digest` | 请求摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `result_ref` | 结果引用 | `VARBINARY(512)` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(actor_id,scope_id,action_key,client_key)
```

## Operation · 可重试部署阶段操作

表 `operations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `job_id` | 任务 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `phase` | 执行阶段 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `attempt` | 尝试序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |
| `coordinator_epoch` | 协调者代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `delivered_session_epoch` | 投递会话代次 | `BIGINT UNSIGNED` | `*uint64` |

```sql
UNIQUE (job_id,assignment_id,phase,attempt)
FOREIGN KEY (job_id) REFERENCES jobs(id)
FOREIGN KEY (assignment_id,revision) REFERENCES desired_versions(assignment_id,revision)
```

## OperationReceipt · 机器执行证据

表 `operation_receipts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `receipt_id` | 回执 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `operation_id` | 部署操作 | `BINARY(16) NOT NULL` | `[]byte` |
| `result_state` | 执行结果码 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `digest` | 完整性摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `executed_under_epoch` | 执行会话代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `coordinator_epoch` | 协调者代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `active_rev` | 生效版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `active_digest` | 生效摘要 | `BINARY(32)` | `[]byte` |
| `error_code` | 错误代码 | `VARCHAR(64)` | `*string` |
| `evidence_digest` | 证据摘要 | `BINARY(32)` | `[]byte` |
| `received_at` | 接收时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE (operation_id,result_state)
FOREIGN KEY (operation_id) REFERENCES operations(id)
```
