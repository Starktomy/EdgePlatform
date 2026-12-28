# 复式账务

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## LedgerAccount · 按组织币种和用途隔离的会计科目

表 `ledger_accounts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `account_key` | 商户或科目键 | `VARCHAR(96) NOT NULL` | `string` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(org_id,currency,account_key)
UNIQUE(org_id,currency,id)
FOREIGN KEY(org_id) REFERENCES organizations(id)
```

## JournalEntry · 一次不可变的业务记账事务

表 `journal_entries`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `reason` | 原因 | `VARCHAR(32) NOT NULL` | `string` |
| `source_key` | 来源幂等键 | `VARBINARY(160) NOT NULL` | `[]byte` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `posted_at` | 入账时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(org_id,reason,source_key)
FOREIGN KEY(org_id) REFERENCES organizations(id)
UNIQUE(org_id,currency,id)
```

## Posting · 带正负号的复式分录

表 `postings`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `entry_id` | 账务凭证 | `BINARY(16) NOT NULL` | `[]byte` |
| `line_no` | 明细序号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `account_id` | 账本科目 | `BINARY(16) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT NOT NULL CHECK(amount_minor<>0)` | `int64` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |

```sql
PRIMARY KEY(entry_id,line_no)
FOREIGN KEY(entry_id) REFERENCES journal_entries(id)
FOREIGN KEY(org_id,currency,entry_id) REFERENCES journal_entries(org_id,currency,id)
FOREIGN KEY(org_id,currency,account_id) REFERENCES ledger_accounts(org_id,currency,id)
```

## BalanceHold · 结账或提现前冻结金额

表 `balance_holds`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `account_id` | 账本科目 | `BINARY(16) NOT NULL` | `[]byte` |
| `reason` | 原因 | `VARCHAR(96) NOT NULL` | `string` |
| `source_key` | 来源幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `amount_minor` | 金额最小货币单位 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(account_id,reason,source_key)
CHECK(amount_minor>0)
FOREIGN KEY(account_id) REFERENCES ledger_accounts(id)
```

## Invoice · 组织周期结算单

表 `invoices`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `period_start` | 账期开始 | `DATETIME(6) NOT NULL` | `time.Time` |
| `period_end` | 账期结束 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `amount_minor` | 金额最小货币单位 | `BIGINT NOT NULL` | `int64` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `issued_at` | 签发时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(org_id,currency,period_start,period_end,revision)
CHECK(period_end>period_start)
FOREIGN KEY(org_id) REFERENCES organizations(id)
UNIQUE(id,org_id)
```

## InvoiceLine · 分项目和计量项列示的账单行

表 `invoice_lines`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `invoice_id` | 结算单 | `BINARY(16) NOT NULL` | `[]byte` |
| `project_id` | 项目 | `BINARY(16) NOT NULL` | `[]byte` |
| `source_key` | 来源幂等键 | `VARBINARY(128) NOT NULL` | `[]byte` |
| `quantity` | 计量数量 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `amount_minor` | 金额最小货币单位 | `BIGINT NOT NULL` | `int64` |
| `rate_snapshot` | 费率快照 | `JSON NOT NULL` | `json.RawMessage` |
| `org_id` | 组织 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(invoice_id,source_key)
FOREIGN KEY(invoice_id) REFERENCES invoices(id)
FOREIGN KEY(project_id) REFERENCES projects(id)
FOREIGN KEY(invoice_id,org_id) REFERENCES invoices(id,org_id)
FOREIGN KEY(project_id,org_id) REFERENCES projects(id,org_id)
```

## Reconciliation · 渠道对账及偏差处置

表 `reconciliations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `merchant_id` | 收款商户 | `BINARY(16) NOT NULL` | `[]byte` |
| `business_day` | 对账营业日 | `DATE NOT NULL` | `time.Time` |
| `currency` | 币种 | `CHAR(3) NOT NULL` | `string` |
| `reported_minor` | 渠道金额最小单位 | `BIGINT NOT NULL` | `int64` |
| `booked_minor` | 入账金额最小单位 | `BIGINT NOT NULL` | `int64` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `evidence_ref` | 证据引用 | `VARBINARY(512) NOT NULL` | `[]byte` |

```sql
UNIQUE(merchant_id,business_day,currency)
FOREIGN KEY(merchant_id) REFERENCES payment_channels(id)
```
