# 客服和消息

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Ticket · 项目工单与处理状态

表 `tickets`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `opened_by` | 发起身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `subject` | 主题 | `VARCHAR(253) NOT NULL` | `string` |
| `priority` | 优先级 | `INT UNSIGNED NOT NULL` | `uint32` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `assigned_to` | 负责员工 | `BINARY(16)` | `[]byte` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
KEY(project_id,state,created_at)
FOREIGN KEY(project_id) REFERENCES projects(id)
FOREIGN KEY(opened_by) REFERENCES identities(id)
FOREIGN KEY(assigned_to) REFERENCES identities(id)
```

## TicketMessage · 不可变工单消息与内部备注

表 `ticket_messages`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `ticket_id` | 工单 | `BINARY(16) NOT NULL` | `[]byte` |
| `sender_id` | 发信人 | `BINARY(16) NOT NULL` | `[]byte` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL` | `string` |
| `content_ref` | 内容引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `sent_at` | 发送时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
KEY(ticket_id,sent_at)
FOREIGN KEY(ticket_id) REFERENCES tickets(id)
FOREIGN KEY(sender_id) REFERENCES identities(id)
```

## ContentEntry · 多语言公告和知识库

表 `content_entries`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `slug` | 内容路径 | `VARCHAR(96) NOT NULL` | `string` |
| `locale` | 语言地区 | `VARCHAR(96) NOT NULL` | `string` |
| `category` | 分类 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `content_ref` | 内容引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `published_at` | 发布时间 | `DATETIME(6)` | `*time.Time` |
| `expires_at` | 到期时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(kind,slug,locale,revision)
```

## NotificationTemplate · 邮件及消息模板版本

表 `notification_templates`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `channel` | 投递渠道 | `VARCHAR(96) NOT NULL` | `string` |
| `locale` | 语言地区 | `VARCHAR(96) NOT NULL` | `string` |
| `event_type` | 事件类型 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `body_ref` | 消息正文引用 | `VARBINARY(512) NOT NULL` | `[]byte` |

```sql
UNIQUE(channel,locale,event_type,revision)
```

## NotificationPreference · 客户提醒偏好

表 `notification_preferences`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `identity_id` | 身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `event_type` | 事件类型 | `VARCHAR(96) NOT NULL` | `string` |
| `channel` | 投递渠道 | `VARCHAR(96) NOT NULL` | `string` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |

```sql
UNIQUE(identity_id,event_type,channel)
FOREIGN KEY(identity_id) REFERENCES identities(id)
```

## Delivery · 单条消息外部投递状态

表 `deliveries`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `event_id` | 事件 | `BINARY(16) NOT NULL` | `[]byte` |
| `recipient_digest` | 收件人摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `channel` | 投递渠道 | `VARCHAR(96) NOT NULL` | `string` |
| `template_id` | 模板 | `BINARY(16) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `attempts` | 已尝试次数 | `INT UNSIGNED NOT NULL` | `uint32` |
| `next_try` | 下次投递 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(event_id,recipient_digest,channel)
FOREIGN KEY(template_id) REFERENCES notification_templates(id)
```

## TelegramBinding · 绑定的聊天标识及撤销状态

表 `telegram_bindings`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `identity_id` | 身份 | `BINARY(16) NOT NULL` | `[]byte` |
| `chat_digest` | 聊天身份摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `chat_ref` | 聊天地址引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `verified_at` | 验证完成时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(chat_digest)
FOREIGN KEY(identity_id) REFERENCES identities(id)
```

## Webhook · 项目事件订阅及签名密钥引用

表 `webhooks`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `endpoint` | 回调地址 | `VARCHAR(253) NOT NULL` | `string` |
| `signing_ref` | 签名密钥引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `topics` | 订阅事件 | `JSON NOT NULL` | `json.RawMessage` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |

```sql
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## WebhookAttempt · 签名事件投递与退避证据

表 `webhook_attempts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `webhook_id` | 事件回调 | `BINARY(16) NOT NULL` | `[]byte` |
| `event_id` | 事件 | `BINARY(16) NOT NULL` | `[]byte` |
| `attempt` | 尝试序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `status_code` | HTTP状态码 | `INT UNSIGNED` | `*uint32` |
| `next_try` | 下次投递 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(webhook_id,event_id,attempt)
FOREIGN KEY(webhook_id) REFERENCES webhooks(id)
```
