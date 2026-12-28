# 运营网络

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## RouterPlan · 平台路由意图及本地自治配置

表 `router_plans`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |
| `engine` | 路由引擎 | `VARCHAR(96) NOT NULL` | `string` |
| `bgp_enabled` | 是否允许BGP | `BOOLEAN NOT NULL` | `bool` |
| `local_asn` | 本地自治系统号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `router_ip` | 路由器ID | `VARBINARY(16) NOT NULL` | `[]byte` |
| `fib_mode` | FIB安装模式 | `VARCHAR(96) NOT NULL` | `string` |
| `module` | 执行模块 | `SMALLINT UNSIGNED NOT NULL DEFAULT 2 CHECK(module=2)` | `uint16` |

```sql
UNIQUE(assignment_id,revision)
CHECK(engine='bird' AND local_asn>0 AND OCTET_LENGTH(router_ip)=4)
CHECK(fib_mode IN ('full','filtered','default','none'))
UNIQUE(id,enabled,bgp_enabled)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
FOREIGN KEY(assignment_id,module) REFERENCES assignments(id,module)
CHECK(bgp_enabled=0 OR enabled=1)
```

## RoutePolicy · 导入导出白名单及过滤规则

表 `route_policies`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_id` | 路由计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `direction` | 方向 | `VARCHAR(96) NOT NULL` | `string` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `rules` | 策略规则集 | `JSON NOT NULL` | `json.RawMessage` |
| `default_action` | 默认动作 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(plan_id,direction,name)
CHECK(direction IN ('import','export') AND default_action='reject')
UNIQUE(plan_id,id)
FOREIGN KEY(plan_id) REFERENCES router_plans(id)
```

## BGPPeer · 外部或内部邻居参数

表 `bgp_peers`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_id` | 路由计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `peer_asn` | 对端自治系统号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `family` | 地址族 | `INT UNSIGNED NOT NULL` | `uint32` |
| `local_ip` | 本地地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `peer_ip` | 对端地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `multihop` | 邻居跳数 | `INT UNSIGNED NOT NULL` | `uint32` |
| `max_prefixes` | 路由数量上限 | `INT UNSIGNED NOT NULL` | `uint32` |
| `import_id` | 导入策略 | `BINARY(16) NOT NULL` | `[]byte` |
| `export_id` | 导出策略 | `BINARY(16) NOT NULL` | `[]byte` |
| `auth_ref` | 邻居认证材料引用 | `VARBINARY(512)` | `[]byte` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |

```sql
UNIQUE(plan_id,family,peer_ip)
FOREIGN KEY(plan_id,import_id) REFERENCES route_policies(plan_id,id)
FOREIGN KEY(plan_id,export_id) REFERENCES route_policies(plan_id,id)
CHECK(family IN (4,6) AND peer_asn>0 AND max_prefixes>0 AND multihop BETWEEN 1 AND 255 AND OCTET_LENGTH(peer_ip)=IF(family=4,4,16) AND OCTET_LENGTH(local_ip)=OCTET_LENGTH(peer_ip))
FOREIGN KEY(plan_id) REFERENCES router_plans(id)
```

## PrefixAuthorization · 平台持有前缀及用途授权

表 `prefix_authorizations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `prefix` | 网络地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `prefix_len` | 掩码长度 | `INT UNSIGNED NOT NULL` | `uint32` |
| `origin_asn` | 起源自治系统号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `max_len` | 允许的最大前缀长度 | `INT UNSIGNED NOT NULL` | `uint32` |
| `purpose` | 用途 | `VARCHAR(96) NOT NULL` | `string` |
| `evidence_ref` | 证据引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
CHECK(prefix_len<=max_len AND OCTET_LENGTH(prefix) IN (4,16) AND max_len<=8*OCTET_LENGTH(prefix))
UNIQUE(prefix,prefix_len,origin_asn)
```

## OriginPolicy · 前缀可发布的邻居和健康条件

表 `origin_policies`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `authorization_id` | 前缀授权 | `BINARY(16) NOT NULL` | `[]byte` |
| `peer_id` | 邻居 | `BINARY(16) NOT NULL` | `[]byte` |
| `health_policy` | 健康判定策略 | `JSON NOT NULL` | `json.RawMessage` |
| `approved_by` | 批准员工 | `BINARY(16) NOT NULL` | `[]byte` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |
| `audience` | 身份受众 | `ENUM('customer','staff') NOT NULL DEFAULT 'staff' CHECK(audience='staff')` | `string` |

```sql
UNIQUE(authorization_id,peer_id)
FOREIGN KEY(authorization_id) REFERENCES prefix_authorizations(id)
FOREIGN KEY(peer_id) REFERENCES bgp_peers(id)
FOREIGN KEY(approved_by) REFERENCES identities(id)
FOREIGN KEY(approved_by,audience) REFERENCES identities(id,audience)
```

## BackboneLink · 两端均为已启用路由部署的内核隧道

表 `backbone_links`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `left_plan` | 隧道左端计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `right_plan` | 隧道右端计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `enabled` | 运行开关 | `BOOLEAN NOT NULL` | `bool` |
| `bgp_enabled` | 是否允许BGP | `BOOLEAN NOT NULL` | `bool` |
| `mtu` | 最大传输单元 | `INT UNSIGNED NOT NULL` | `uint32` |
| `cost` | 路由成本 | `INT UNSIGNED NOT NULL` | `uint32` |
| `key_generation` | 密钥代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
CHECK(enabled=1 AND bgp_enabled=1 AND left_plan<right_plan AND mtu>=1280 AND cost>0)
FOREIGN KEY(left_plan,enabled,bgp_enabled) REFERENCES router_plans(id,enabled,bgp_enabled)
FOREIGN KEY(right_plan,enabled,bgp_enabled) REFERENCES router_plans(id,enabled,bgp_enabled)
UNIQUE(left_plan,right_plan,key_generation)
UNIQUE(id,left_plan,right_plan)
```

## WireGuardEnd · 隧道公钥与端点地址

表 `wireguard_ends`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `link_id` | 骨干链路 | `BINARY(16) NOT NULL` | `[]byte` |
| `plan_id` | 路由计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `public_key` | 公钥 | `BINARY(32) NOT NULL` | `[]byte` |
| `endpoint_ip` | 传输端点地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `port` | 端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `tunnel_ip` | 隧道地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `allowed_prefixes` | 路由白名单 | `JSON NOT NULL` | `json.RawMessage` |
| `left_plan` | 隧道左端计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `right_plan` | 隧道右端计划 | `BINARY(16) NOT NULL` | `[]byte` |

```sql
UNIQUE(link_id,plan_id)
CHECK(port>0)
FOREIGN KEY(link_id) REFERENCES backbone_links(id)
FOREIGN KEY(plan_id) REFERENCES router_plans(id)
FOREIGN KEY(link_id,left_plan,right_plan) REFERENCES backbone_links(id,left_plan,right_plan)
CHECK(plan_id=left_plan OR plan_id=right_plan)
```

## BFDProfile · BIRD BFD 定时参数

表 `bfd_profiles`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `peer_id` | 邻居 | `BINARY(16) NOT NULL` | `[]byte` |
| `tx_ms` | 发送间隔毫秒 | `INT UNSIGNED NOT NULL` | `uint32` |
| `rx_ms` | 接收间隔毫秒 | `INT UNSIGNED NOT NULL` | `uint32` |
| `multiplier` | 失效倍数 | `INT UNSIGNED NOT NULL` | `uint32` |

```sql
UNIQUE(peer_id)
CHECK(tx_ms>0 AND rx_ms>0 AND multiplier BETWEEN 1 AND 255)
FOREIGN KEY(peer_id) REFERENCES bgp_peers(id)
```

## RPKICache · RPKI 验证源及过期策略

表 `rpki_caches`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_id` | 路由计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `host` | 域名或地址 | `VARCHAR(253) NOT NULL` | `string` |
| `port` | 端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `stale_after_s` | 最长陈旧秒数 | `INT UNSIGNED NOT NULL` | `uint32` |
| `fail_policy` | 失效处理策略 | `VARCHAR(96) NOT NULL` | `string` |

```sql
UNIQUE(plan_id,host,port)
FOREIGN KEY(plan_id) REFERENCES router_plans(id)
```

## StaticRoute · 静态路由和底层保活路径

表 `static_routes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_id` | 路由计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `prefix` | 网络地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `prefix_len` | 掩码长度 | `INT UNSIGNED NOT NULL` | `uint32` |
| `table_no` | 内核路由表编号 | `INT UNSIGNED NOT NULL` | `uint32` |
| `nexthops` | 下一跳集合 | `JSON NOT NULL` | `json.RawMessage` |
| `protected_path` | 受保护底层路径 | `BOOLEAN NOT NULL` | `bool` |

```sql
UNIQUE(plan_id,table_no,prefix,prefix_len)
FOREIGN KEY(plan_id) REFERENCES router_plans(id)
```

## RouteObservation · 邻居状态及实际收发路由数量

表 `route_observations`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `peer_id` | 邻居 | `BINARY(16) NOT NULL` | `[]byte` |
| `sampled_at` | 采样时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `state` | 业务状态 | `VARCHAR(96) NOT NULL` | `string` |
| `accepted_count` | 接受前缀数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `exported_count` | 已宣告前缀数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `fib_count` | BIRD 内核通道导出路由数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(peer_id,sampled_at)
FOREIGN KEY(peer_id) REFERENCES bgp_peers(id)
```

## PlanSpec · 路由变更的加密配置和脱敏摘要

表 `routing_plan_specs`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `change_id` | 变更单 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `plan_id` | 路由计划 | `BINARY(16) NOT NULL` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `config_ref` | 配置引用 | `MEDIUMBLOB NOT NULL` | `[]byte` |
| `summary` | 摘要文本 | `JSON NOT NULL` | `json.RawMessage` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(plan_id)
FOREIGN KEY(change_id) REFERENCES change_sets(id)
FOREIGN KEY(plan_id) REFERENCES router_plans(id)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## Release · 路由制品的加密下发和验证回执

表 `routing_releases`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `operation_id` | 部署操作 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `module` | 执行模块 | `SMALLINT UNSIGNED NOT NULL DEFAULT 2 CHECK(module=2)` | `uint16` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `change_id` | 变更单 | `BINARY(16) NOT NULL` | `[]byte` |
| `artifact_id` | 制品 | `BINARY(16) NOT NULL UNIQUE` | `[]byte` |
| `cert_digest` | 设备证书摘要 | `BINARY(32)` | `[]byte` |
| `instruction` | 序列化的版本指令 | `VARBINARY(1024) NOT NULL` | `[]byte` |
| `sealed_artifact` | 仅目标机器可解密的配置制品 | `MEDIUMBLOB` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `first_epoch` | 首次下发时的设备会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `last_dispatch_epoch` | 最近下发时的设备会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `receipt_id` | 回执 | `BINARY(16) UNIQUE` | `[]byte` |
| `result_digest` | 执行回执摘要 | `BINARY(32)` | `[]byte` |
| `verified` | 执行并通过验证 | `BOOLEAN` | `*bool` |
| `error_code` | 错误代码 | `VARCHAR(64)` | `*string` |
| `executed_under_epoch` | 执行会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `received_at` | 接收时间 | `DATETIME(6)` | `*time.Time` |

```sql
UNIQUE(machine_id,revision)
CHECK(first_epoch<=last_dispatch_epoch)
FOREIGN KEY(machine_id,assignment_id) REFERENCES assignments(machine_id,id)
FOREIGN KEY(assignment_id,module) REFERENCES assignments(id,module)
FOREIGN KEY(change_id) REFERENCES change_sets(id)
```
