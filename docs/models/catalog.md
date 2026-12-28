# 目录与定价

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Product · 商品展示及可售状态

表 `products`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `sort_order` | 展示顺序 | `INT UNSIGNED NOT NULL` | `uint32` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

## PlanVersion · 不可变商品版本和合同条款

表 `plan_versions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `product_id` | 商品 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `terms` | 合同条款 | `JSON NOT NULL` | `json.RawMessage` |

```sql
UNIQUE(product_id,revision)
FOREIGN KEY(product_id) REFERENCES products(id)
```

## PlanItem · 一个版本内可交付的客户权益

表 `plan_items`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `plan_version` | 商品版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `line_no` | 明细序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `kind` | 业务类型 | `VARCHAR(24) NOT NULL` | `string` |
| `policy` | 权益或授权策略 | `JSON NOT NULL` | `json.RawMessage` |

```sql
PRIMARY KEY(plan_version,line_no)
UNIQUE(plan_version,line_no,kind)
CHECK(kind IN ('subscription','forward','cdn'))
FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
```

## Price · 周期和币种价格快照

表 `prices`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_version` | 商品版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `period_key` | 价格周期 | `VARCHAR(96) NOT NULL` | `string` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `reset_rule` | 重置规则 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(plan_version,period_key,currency)
CHECK(period_key IN ('month','quarter','half_year','year','two_year','three_year','once','reset'))
FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
```

## CatalogPublication · 已上架价格版本及地区

表 `catalog_publications`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_version` | 商品版本 | `BINARY(16) NOT NULL` | `[]byte` |
| `region` | 区域 | `VARCHAR(96) NOT NULL` | `string` |
| `starts_at` | 开始时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `ends_at` | 结束时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(plan_version,region,starts_at)
CHECK(ends_at IS NULL OR ends_at>starts_at)
FOREIGN KEY(plan_version) REFERENCES plan_versions(id)
```

## InventoryPool · 可售单位及预占量

表 `inventory_pools`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `sku` | 库存单元 | `VARCHAR(96) NOT NULL` | `string` |
| `region` | 区域 | `VARCHAR(96) NOT NULL` | `string` |
| `capacity` | 总容量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `held` | 预占库存 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `allocated` | 已分配数量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(sku,region)
CHECK(held+allocated<=capacity)
```
