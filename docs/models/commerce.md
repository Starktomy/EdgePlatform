# 订单、收款和履约

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Quote · 不可修改的计价和折抵依据

表 `quotes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `quote_digest` | 报价摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `snapshot` | 价格明细快照 | `JSON NOT NULL` | `json.RawMessage` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id)
UNIQUE(project_id,id)
FOREIGN KEY(org_id) REFERENCES organizations(id)
FOREIGN KEY(project_id) REFERENCES projects(id)
```

## Order · 客户订单与金额快照

表 `orders`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_key` | 请求幂等键 | `VARBINARY(96) NOT NULL` | `[]byte` |
| `request_digest` | 请求摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `quote` | 报价快照 | `JSON NOT NULL` | `json.RawMessage` |
| `quote_id` | 报价 | `BINARY(16)` | `[]byte` |

```sql
UNIQUE(org_id,request_key)
KEY orders_by_org(org_id,id)
UNIQUE(project_id,id)
FOREIGN KEY(org_id,project_id) REFERENCES projects(org_id,id)
UNIQUE(quote_id)
FOREIGN KEY(project_id,quote_id) REFERENCES quotes(project_id,id)
```

## OrderItem · 新购续费变更和重置明细

表 `order_items`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `order_id` | 订单 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `plan_version` | 商品版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `action_key` | 动作代码 | `VARCHAR(24) NOT NULL` | `string` |

```sql
UNIQUE(project_id,id,plan_version)
FOREIGN KEY(project_id,order_id) REFERENCES orders(project_id,id)
FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
UNIQUE(id,project_id)
```

## InventoryHold · 明细的库存预约

表 `inventory_holds`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `pool_id` | 资源池 | `BINARY(16) NOT NULL` | `[]byte` |
| `item_id` | 订单行 | `BINARY(16) NOT NULL` | `[]byte` |
| `quantity` | 计量数量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(pool_id,item_id)
CHECK(quantity>0)
FOREIGN KEY(pool_id) REFERENCES inventory_pools(id)
FOREIGN KEY(item_id) REFERENCES order_items(id)
```

## PaymentChannel · 支付渠道和商户密钥引用

表 `payment_channels`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `method` | 渠道方式 | `VARCHAR(96) NOT NULL` | `string` |
| `account_key` | 商户或科目键 | `VARCHAR(96) NOT NULL` | `string` |
| `signing_ref` | 签名密钥引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(method,account_key)
```

## PaymentAttempt · 下单渠道尝试及查询凭据

表 `payment_attempts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `order_id` | 订单 | `BINARY(16) NOT NULL` | `[]byte` |
| `merchant_id` | 收款商户 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(merchant_id,request_key)
FOREIGN KEY(order_id) REFERENCES orders(id)
FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
```

## PaymentEvent · 签名校验后回调去重

表 `payment_events`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `merchant_id` | 收款商户 | `BINARY(16) NOT NULL` | `[]byte` |
| `event_id` | 事件 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `digest` | 完整性摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `accepted_at` | 接收时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
PRIMARY KEY(merchant_id,event_id)
FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
```

## Payment · 渠道交易凭证

表 `payments`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `order_id` | 订单 | `BINARY(16) NOT NULL` | `[]byte` |
| `merchant_id` | 收款商户 | `BINARY(16) NOT NULL` | `[]byte` |
| `transaction_id` | 渠道交易号 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |

```sql
UNIQUE(merchant_id,transaction_id)
FOREIGN KEY(order_id) REFERENCES orders(id)
FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
```

## Refund · 原交易的部分或全额退款

表 `refunds`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `payment_id` | 支付交易 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `reason` | 原因 | `VARCHAR(253) NOT NULL` | `string` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `channel_ref` | 渠道回执 | `VARBINARY(128)` | `[]byte` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(payment_id,request_key)
CHECK(amount_minor>0)
FOREIGN KEY(payment_id) REFERENCES payments(id)
```

## Contract · 合同期限和首购明细

表 `contracts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `original_item` | 初始订单行 | `BINARY(16) NOT NULL UNIQUE` | `[]byte` |
| `plan_version` | 商品版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `valid_until` | 授权截止 | `DATETIME(6)` | `*time.Time` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |

```sql
UNIQUE(project_id,id,plan_version)
FOREIGN KEY(project_id,original_item,plan_version) REFERENCES order_items(project_id,id,plan_version)
UNIQUE(id,project_id)
```

## ContractChange · 续费升级和重置履约历史

表 `contract_changes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `contract_id` | 合同 | `BINARY(16) NOT NULL` | `[]byte` |
| `item_id` | 订单行 | `BINARY(16) NOT NULL` | `[]byte` |
| `action_key` | 动作代码 | `VARCHAR(96) NOT NULL` | `string` |
| `effective_at` | 生效时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `before_digest` | 变更前摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `after_digest` | 变更后摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(item_id)
FOREIGN KEY(contract_id) REFERENCES contracts(id)
FOREIGN KEY(item_id) REFERENCES order_items(id)
FOREIGN KEY(contract_id,project_id) REFERENCES contracts(id,project_id)
FOREIGN KEY(item_id,project_id) REFERENCES order_items(id,project_id)
```

## Entitlement · 按明细激活的项目权益

表 `entitlements`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `contract_id` | 合同 | `BINARY(16) NOT NULL` | `[]byte` |
| `plan_version` | 商品版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `line_no` | 明细序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `kind` | 业务类型 | `VARCHAR(24) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |

```sql
UNIQUE(contract_id,line_no)
UNIQUE(project_id,id)
UNIQUE(project_id,id,kind)
FOREIGN KEY(project_id,contract_id,plan_version) REFERENCES contracts(project_id,id,plan_version)
FOREIGN KEY(plan_version,line_no,kind) REFERENCES plan_items(plan_version,line_no,kind)
UNIQUE(id,project_id)
```

## RenewalMandate · 客户授权的自动续费约定

表 `renewal_mandates`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `contract_id` | 合同 | `BINARY(16) NOT NULL` | `[]byte` |
| `payment_ref` | 代扣授权引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `max_minor` | 金额上限最小单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `next_due_at` | 下次扣费时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
KEY(contract_id,next_due_at)
FOREIGN KEY(contract_id) REFERENCES contracts(id)
```

## Fulfillment · 订单行内每份权益的独立交付

表 `fulfillments`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `item_id` | 订单行 | `BINARY(16) NOT NULL` | `[]byte` |
| `entitlement_id` | 服务权益 | `BINARY(16) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `job_id` | 任务 | `BINARY(16)` | `[]byte` |
| `next_retry_at` | 下次重试 | `DATETIME(6)` | `*time.Time` |
| `error_code` | 错误代码 | `VARCHAR(96)` | `*string` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(item_id,entitlement_id)
FOREIGN KEY(item_id) REFERENCES order_items(id)
FOREIGN KEY(entitlement_id) REFERENCES entitlements(id)
FOREIGN KEY(job_id) REFERENCES jobs(id)
FOREIGN KEY(entitlement_id,project_id) REFERENCES entitlements(id,project_id)
FOREIGN KEY(item_id,project_id) REFERENCES order_items(id,project_id)
```
