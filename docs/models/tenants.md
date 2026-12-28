# 组织与项目

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Organization · 付款组织

表 `organizations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `name` | 名称 | `VARCHAR(128) NOT NULL` | `string` |

## Project · 组织下的资源隔离边界

表 `projects`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(org_id,id)
UNIQUE(org_id,name)
FOREIGN KEY (org_id) REFERENCES organizations(id)
UNIQUE(id,org_id)
```

## ServiceAccount · 项目内程序身份

表 `service_accounts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `scopes` | 授权动作集 | `JSON NOT NULL` | `json.RawMessage` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(project_id,name)
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## ServiceKey · 机器调用密钥摘要及权限失效时间

表 `service_keys`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `service_account_id` | 服务账号 | `BINARY(16) NOT NULL` | `[]byte` |
| `key_digest` | 密钥摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `last_used_at` | 最后使用时间 | `DATETIME(6)` | `*time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(key_digest)
FOREIGN KEY(service_account_id) REFERENCES service_accounts(id)
```

## SupportGrant · 员工限时支援授权

表 `support_grants`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `staff_id` | 员工 | `BINARY(16) NOT NULL` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `reason` | 原因 | `VARCHAR(253) NOT NULL` | `string` |
| `scopes` | 授权动作集 | `JSON NOT NULL` | `json.RawMessage` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
CHECK(audience='staff')
FOREIGN KEY(staff_id,audience) REFERENCES identities(id,audience)
FOREIGN KEY(project_id) REFERENCES projects(id)
FOREIGN KEY(staff_id) REFERENCES identities(id)
```

## MemberInvite · 组织入组邀请

表 `member_invites`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `inviter_id` | 邀请人 | `BINARY(16) NOT NULL` | `[]byte` |
| `email_digest` | 邮箱摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `token_digest` | 令牌摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `role_key` | 角色标识 | `VARCHAR(96) NOT NULL` | `string` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `accepted_at` | 接收时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(token_digest)
FOREIGN KEY(org_id,inviter_id) REFERENCES memberships(org_id,user_id)
FOREIGN KEY(org_id) REFERENCES organizations(id)
FOREIGN KEY(inviter_id) REFERENCES identities(id)
```
