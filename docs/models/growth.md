# 营销与推广

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Campaign · 适用条件和活动时间

表 `campaigns`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `starts_at` | 开始时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `ends_at` | 结束时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `conditions` | 匹配条件 | `JSON NOT NULL` | `json.RawMessage` |

```sql
CHECK(ends_at>starts_at)
```

## CouponCode · 优惠码及核销计数

表 `coupon_codes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `campaign_id` | 营销活动 | `BINARY(16) NOT NULL` | `[]byte` |
| `code_digest` | 兑换或邀请代码摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `max_uses` | 最大核销次数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `uses` | 已使用次数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `discount` | 折扣规则 | `JSON NOT NULL` | `json.RawMessage` |

```sql
UNIQUE(code_digest)
CHECK(uses<=max_uses)
FOREIGN KEY(campaign_id) REFERENCES campaigns(id)
```

## CouponUse · 订单折扣锁定记录

表 `coupon_uses`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `coupon_id` | 优惠码 | `BINARY(16) NOT NULL` | `[]byte` |
| `order_id` | 订单 | `BINARY(16) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(coupon_id,order_id)
FOREIGN KEY(coupon_id) REFERENCES coupon_codes(id)
FOREIGN KEY(order_id) REFERENCES orders(id)
```

## GiftTemplate · 通用套餐或随机奖励模板

表 `gift_templates`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `campaign_id` | 营销活动 | `BINARY(16) NOT NULL` | `[]byte` |
| `kind` | 业务类型 | `VARCHAR(96) NOT NULL` | `string` |
| `rewards` | 奖励规则 | `JSON NOT NULL` | `json.RawMessage` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
CHECK(kind IN ('general','plan','random'))
FOREIGN KEY(campaign_id) REFERENCES campaigns(id)
```

## GiftBatch · 礼品码发行批次

表 `gift_batches`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `template_id` | 模板 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `quantity` | 计量数量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(template_id,request_key)
FOREIGN KEY(template_id) REFERENCES gift_templates(id)
```

## GiftCode · 单次礼品码摘要

表 `gift_codes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `batch_id` | 批次 | `BINARY(16) NOT NULL` | `[]byte` |
| `code_digest` | 兑换或邀请代码摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(code_digest)
FOREIGN KEY(batch_id) REFERENCES gift_batches(id)
```

## Redemption · 实领权益和不可重抽结果

表 `redemptions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `code_id` | 发行码 | `BINARY(16) NOT NULL` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `reward_snapshot` | 已兑现奖励 | `JSON NOT NULL` | `json.RawMessage` |
| `redeemed_at` | 兑换时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(code_id)
FOREIGN KEY(code_id) REFERENCES gift_codes(id)
FOREIGN KEY(org_id) REFERENCES organizations(id)
```

## ReferralCode · 推广码和访问统计

表 `referral_codes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `code_digest` | 兑换或邀请代码摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `visit_count` | 访问次数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(code_digest)
FOREIGN KEY(org_id) REFERENCES organizations(id)
```

## Referral · 邀请来源归因

表 `referrals`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `code_id` | 发行码 | `BINARY(16) NOT NULL` | `[]byte` |
| `invited_org_id` | 被邀请组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `accepted_at` | 接收时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(invited_org_id)
FOREIGN KEY(code_id) REFERENCES referral_codes(id)
FOREIGN KEY(invited_org_id) REFERENCES organizations(id)
```

## Commission · 多级佣金与冲回依据

表 `commissions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `order_id` | 订单 | `BINARY(16) NOT NULL` | `[]byte` |
| `beneficiary_id` | 受益组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `level_no` | 返佣层级 | `INT UNSIGNED NOT NULL` | `uint32` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `settle_after` | 可结算时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(order_id,beneficiary_id,level_no)
CHECK(level_no BETWEEN 1 AND 3)
FOREIGN KEY(order_id) REFERENCES orders(id)
FOREIGN KEY(beneficiary_id) REFERENCES organizations(id)
```

## PayoutRequest · 佣金提现审核及转出

表 `payout_requests`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_key` | 请求幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `beneficiary_ref` | 收款资料引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `reviewed_by` | 审核人 | `BINARY(16)` | `[]byte` |

```sql
UNIQUE(org_id,request_key)
CHECK(amount_minor>0)
FOREIGN KEY(org_id) REFERENCES organizations(id)
FOREIGN KEY(reviewed_by) REFERENCES identities(id)
```
