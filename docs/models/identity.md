# 身份与访问

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Identity · 客户和员工独立认证主体

表 `identities`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `email_key` | 规范邮箱 | `VARBINARY(254) NOT NULL` | `[]byte` |
| `password_hash` | 用户或员工登录密码哈希 | `VARBINARY(512)` | `[]byte` |
| `auth_epoch` | 凭据撤销代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL DEFAULT 'active'` | `string` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)` | `time.Time` |

```sql
UNIQUE (audience,email_key)
UNIQUE(id,audience)
```

## LoginSession · 可单独撤销的受众会话

表 `login_sessions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `identity_id` | 身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `token_digest` | 令牌摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `auth_epoch` | 凭据撤销代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `last_seen_at` | 最近活动时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(token_digest)
FOREIGN KEY(identity_id,audience) REFERENCES identities(id,audience)
FOREIGN KEY(identity_id) REFERENCES identities(id)
```

## IdentityFactor · 已验证的多因素认证方式

表 `identity_factors`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `identity_id` | 身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `material_ref` | 认证材料引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `enrolled_at` | 绑定时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `disabled_at` | 禁用时间 | `DATETIME(6)` | `*time.Time` |

```sql
KEY(identity_id,disabled_at)
FOREIGN KEY(identity_id) REFERENCES identities(id)
```

## AuthChallenge · 单次验证及找回凭据

表 `auth_challenges`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `identity_id` | 身份 | `BINARY(16)` | `[]byte` |
| `purpose` | 用途 | `VARCHAR(96) NOT NULL` | `string` |
| `destination_digest` | 接收方摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `proof_digest` | 验证材料摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `attempts` | 已尝试次数 | `INT UNSIGNED NOT NULL` | `uint32` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `consumed_at` | 消费时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(destination_digest,purpose,proof_digest)
FOREIGN KEY(identity_id) REFERENCES identities(id)
```

## StaffRole · 员工平台角色与可操作资源范围

表 `staff_roles`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `identity_id` | 身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `role_key` | 角色标识 | `VARCHAR(96) NOT NULL` | `string` |
| `scope_id` | 授权范围 | `BINARY(16) NOT NULL` | `[]byte` |
| `valid_until` | 授权截止 | `DATETIME(6)` | `*time.Time` |

```sql
CHECK(audience='staff')
FOREIGN KEY(identity_id,audience) REFERENCES identities(id,audience)
UNIQUE(identity_id,scope_id,role_key)
FOREIGN KEY(identity_id) REFERENCES identities(id)
```

## RolePermission · 角色到动作白名单

表 `role_permissions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `role_key` | 角色标识 | `VARCHAR(96) NOT NULL` | `string` |
| `permission` | 权限动作 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(audience,role_key,permission)
CHECK(audience='staff' OR permission NOT LIKE 'staff.%')
CHECK(permission=LOWER(permission))
```

## Membership · 客户组织成员及所有者

表 `memberships`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `user_id` | 客户身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL DEFAULT 'customer'` | `string` |
| `role_key` | 角色标识 | `VARCHAR(32) NOT NULL` | `string` |

```sql
PRIMARY KEY (org_id,user_id)
CHECK(audience='customer')
FOREIGN KEY(user_id,audience) REFERENCES identities(id,audience)
FOREIGN KEY(org_id) REFERENCES organizations(id)
```

## ProjectRole · 项目内授权

表 `project_roles`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `user_id` | 客户身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `role_key` | 角色标识 | `VARCHAR(32) NOT NULL` | `string` |

```sql
PRIMARY KEY (project_id,user_id,role_key)
FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id)
FOREIGN KEY(org_id,user_id) REFERENCES memberships(org_id,user_id)
```
