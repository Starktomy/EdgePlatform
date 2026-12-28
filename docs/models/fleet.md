# 设备与部署

[全部业务域](README.md) · [建表定义](../../db/schema.sql)

主键必填。未标记 NOT NULL 的非主键列可空。生成列由数据库维护。金额为最小货币单位，时间为 UTC。

## Machine · 运营设备和会话代次

表 `machines`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 运营方标识 | `BINARY(16) NOT NULL` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `fault_domain` | 故障域 | `VARCHAR(96) NOT NULL` | `string` |
| `lifecycle` | 设备生命周期 | `VARCHAR(24) NOT NULL` | `string` |
| `session_epoch` | 会话代次 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `auth_epoch` | 凭据撤销代次 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `capabilities` | 能力清单 | `JSON NOT NULL` | `json.RawMessage` |

```sql
UNIQUE (org_id,name)
KEY (org_id,fault_domain,lifecycle)
UNIQUE(org_id,id)
```

## MachineCredential · 设备证书与撤销记录

表 `machine_credentials`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `cert_digest` | 设备证书摘要 | `BINARY(32) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `public_key_digest` | 公钥摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `leaf_der` | 设备公钥证书 DER 编码 | `VARBINARY(2048) NOT NULL` | `[]byte` |
| `request_id` | 请求标识 | `BINARY(16) NOT NULL UNIQUE` | `[]byte` |
| `request_digest` | 请求摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `parent_digest` | 上一代设备证书摘要 | `BINARY(32) UNIQUE` | `[]byte` |
| `auth_epoch` | 凭据撤销代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `revoked_at` | 撤销时间 | `DATETIME(6)` | `*time.Time` |

```sql
KEY (machine_id,expires_at)
FOREIGN KEY (machine_id) REFERENCES machines(id)
UNIQUE(machine_id,cert_digest)
```

## Enrollment · 一次性注册及幂等恢复申请

表 `enrollments`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `token_digest` | 令牌摘要 | `BINARY(32) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `request_id` | 请求标识 | `BINARY(16) UNIQUE` | `[]byte` |
| `request_digest` | 请求摘要 | `BINARY(32)` | `[]byte` |
| `expires_at` | 到期时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `certificate_ref` | 证书引用 | `VARBINARY(512)` | `[]byte` |
| `consumed_at` | 消费时间 | `DATETIME(6)` | `*time.Time` |

```sql
FOREIGN KEY (machine_id) REFERENCES machines(id)
```

## MachineSession · 唯一有效的设备控制流

表 `machine_sessions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `session_id` | 会话 | `BINARY(16) NOT NULL UNIQUE` | `[]byte` |
| `epoch` | 租约代次 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `owner_api` | 持有连接的API实例 | `BINARY(16) NOT NULL` | `[]byte` |
| `cert_digest` | 设备证书摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `lease_until` | 租约截止 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
FOREIGN KEY (machine_id) REFERENCES machines(id)
KEY (owner_api,lease_until)
FOREIGN KEY(machine_id,cert_digest) REFERENCES machine_credentials(machine_id,cert_digest)
```

## MachinePool · 平台资源池及放置约束

表 `machine_pools`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `name` | 名称 | `VARCHAR(96) NOT NULL` | `string` |
| `region` | 区域 | `VARCHAR(96) NOT NULL` | `string` |
| `allowed_modules` | 允许的模块 | `JSON NOT NULL` | `json.RawMessage` |
| `constraints_json` | 放置限制 | `JSON NOT NULL` | `json.RawMessage` |

```sql
UNIQUE(name,region)
```

## PoolMember · 机器与资源池关系

表 `pool_members`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `pool_id` | 资源池 | `BINARY(16) NOT NULL` | `[]byte` |
| `drain` | 是否排空 | `BOOLEAN NOT NULL` | `bool` |
| `weight` | 权重 | `INT UNSIGNED NOT NULL` | `uint32` |

```sql
UNIQUE(machine_id,pool_id)
FOREIGN KEY(machine_id) REFERENCES machines(id)
FOREIGN KEY(pool_id) REFERENCES machine_pools(id)
```

## CapacitySample · 机器资源和负载采样

表 `capacity_samples`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `sampled_at` | 采样时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `cpu_millis` | 已用CPU毫核 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `ram_bytes` | 已用内存字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `disk_bytes` | 已用磁盘字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `open_fds` | 打开文件数 | `BIGINT UNSIGNED NOT NULL` | `uint64` |

```sql
UNIQUE(machine_id,sampled_at)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## MachineInventory · 节点最近一次系统身份和资源上报

表 `machine_inventory`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `boot_id` | 节点本次启动标识 | `BINARY(16) NOT NULL` | `[]byte` |
| `sequence` | 节点上报序号 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `agent_version` | 节点代理版本 | `VARCHAR(128) NOT NULL` | `string` |
| `hostname` | 节点主机名 | `VARCHAR(253) NOT NULL` | `string` |
| `os` | 操作系统 | `VARCHAR(64) NOT NULL` | `string` |
| `arch` | 处理器架构 | `VARCHAR(64) NOT NULL` | `string` |
| `logical_cpus` | 逻辑处理器数量 | `INT UNSIGNED NOT NULL` | `uint32` |
| `cpu_model` | 处理器型号 | `VARCHAR(255) NOT NULL` | `string` |
| `memory_total_bytes` | 内存总容量字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `disk_total_bytes` | 磁盘总容量字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `sampled_at` | 采样时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `received_at` | 接收时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
CHECK(sequence>0)
CHECK(logical_cpus BETWEEN 1 AND 4096)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## MachineWorkerHealth · 节点工作进程最近一次健康探测

表 `machine_worker_health`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `module` | 执行模块 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `reachable` | 工作进程是否可达 | `BOOLEAN NOT NULL` | `bool` |
| `ready` | 就绪标志 | `BOOLEAN NOT NULL` | `bool` |
| `build_id` | 工作进程构建标识 | `VARCHAR(128) NOT NULL` | `string` |
| `features` | 工作进程能力列表 | `JSON NOT NULL` | `json.RawMessage` |
| `active_resource_id` | 生效资源 | `BINARY(16)` | `[]byte` |
| `active_assignment_id` | 生效副本 | `BINARY(16)` | `[]byte` |
| `active_revision` | 已确认的生效版本 | `BIGINT UNSIGNED` | `*uint64` |
| `active_digest` | 生效摘要 | `BINARY(32)` | `[]byte` |
| `reason_code` | 诊断代码 | `VARCHAR(64) NOT NULL` | `string` |
| `last_probe_unix_ms` | 最近探测时间毫秒 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `updated_at` | 最近更新时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
PRIMARY KEY(machine_id,module)
CHECK(module IN (2,3,4))
CHECK(last_probe_unix_ms>0)
CHECK(active_revision IS NULL OR active_revision>0)
CHECK((active_resource_id IS NULL AND active_assignment_id IS NULL AND active_revision IS NULL AND active_digest IS NULL)
OR (active_resource_id IS NOT NULL AND active_assignment_id IS NOT NULL AND active_revision IS NOT NULL AND active_digest IS NOT NULL))
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## Assignment · 资源到机器的一次副本部署

表 `assignments`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `org_id` | 运营方标识 | `BINARY(16) NOT NULL` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `module` | 执行模块 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `resource_id` | 目标资源 | `BINARY(16) NOT NULL` | `[]byte` |
| `desired_rev` | 期望版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `active_rev` | 生效版本 | `BIGINT UNSIGNED NOT NULL DEFAULT 0` | `uint64` |
| `active_digest` | 生效摘要 | `BINARY(32)` | `[]byte` |
| `state` | 业务状态 | `VARCHAR(24) NOT NULL` | `string` |
| `retired_at` | 退役时间 | `DATETIME(6)` | `*time.Time` |
| `active_slot` | 在用占位 | `TINYINT AS (IF(retired_at IS NULL, 1, NULL)) STORED` | `*int8` |
| `router_slot` | 唯一路由占位 | `TINYINT AS (IF(module=2 AND retired_at IS NULL,1,NULL)) STORED` | `*int8` |

```sql
UNIQUE (machine_id,module,resource_id,active_slot)
KEY (org_id,module,resource_id)
FOREIGN KEY (machine_id) REFERENCES machines(id)
FOREIGN KEY(org_id,machine_id) REFERENCES machines(org_id,id)
CHECK(module IN (2,3,4))
UNIQUE(machine_id,id)
UNIQUE(id,module)
UNIQUE(machine_id,router_slot)
```

## PortLock · 监听地址冲突串行化

表 `port_locks`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `netns_id` | 网络命名空间 | `BINARY(16) NOT NULL` | `[]byte` |
| `transport` | 传输协议 | `VARCHAR(8) NOT NULL` | `string` |
| `port` | 端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |

```sql
PRIMARY KEY (machine_id,netns_id,transport,port)
```

## ListenerClaim · 协议端口和地址归属

表 `listener_claims`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `netns_id` | 网络命名空间 | `BINARY(16) NOT NULL` | `[]byte` |
| `transport` | 传输协议 | `VARCHAR(8) NOT NULL` | `string` |
| `port` | 端口 | `SMALLINT UNSIGNED NOT NULL` | `uint16` |
| `bind_ip` | 监听地址 | `VARBINARY(16) NOT NULL` | `[]byte` |
| `v6_only` | 仅IPv6 | `BOOLEAN NOT NULL` | `bool` |
| `status` | 资源状态 | `VARCHAR(24) NOT NULL` | `string` |

```sql
KEY (machine_id,netns_id,transport,port)
FOREIGN KEY (assignment_id) REFERENCES assignments(id)
FOREIGN KEY(machine_id,assignment_id) REFERENCES assignments(machine_id,id)
```

## Artifact · 发布签名摘要及制品定位

表 `artifacts`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `digest` | 完整性摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `object_ref` | 对象存储引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `signer_ref` | 签名者引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `signature_ref` | 签名引用 | `VARBINARY(512) NOT NULL` | `[]byte` |
| `size_bytes` | 文件大小字节 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
UNIQUE(digest)
UNIQUE(id,digest)
```

## HealthSample · 已生效版本与探测结果

表 `health_samples`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `id` | 主键 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `sampled_at` | 采样时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `ready` | 就绪标志 | `BOOLEAN NOT NULL` | `bool` |
| `reason_code` | 诊断代码 | `VARCHAR(96) NOT NULL` | `string` |

```sql
KEY(assignment_id,sampled_at)
FOREIGN KEY(assignment_id) REFERENCES assignments(id)
```

## MachineProbe · 只读控制链路探测及回执

表 `machine_probes`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `job_id` | 任务 | `BINARY(16) PRIMARY KEY` | `[]byte` |
| `machine_id` | 物理或虚拟设备 | `BINARY(16) NOT NULL` | `[]byte` |
| `nonce` | 探测请求随机值 | `BINARY(32) NOT NULL` | `[]byte` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |
| `delivered_session_epoch` | 投递会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `receipt_id` | 回执 | `BINARY(16) UNIQUE` | `[]byte` |
| `executed_under_epoch` | 执行会话代次 | `BIGINT UNSIGNED` | `*uint64` |
| `received_at` | 接收时间 | `DATETIME(6)` | `*time.Time` |

```sql
KEY (machine_id,received_at,created_at)
FOREIGN KEY(job_id) REFERENCES jobs(id)
FOREIGN KEY(machine_id) REFERENCES machines(id)
```

## DesiredVersion · 期望版本及不可变制品

表 `desired_versions`

| 字段 | 含义 | SQL 定义 | Go 类型 |
| --- | --- | --- | --- |
| `assignment_id` | 副本部署 | `BINARY(16) NOT NULL` | `[]byte` |
| `revision` | 版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `base_rev` | 基线版本 | `BIGINT UNSIGNED NOT NULL` | `uint64` |
| `content_digest` | 内容摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `artifact_id` | 制品 | `BINARY(16) NOT NULL` | `[]byte` |
| `artifact_digest` | 制品摘要 | `BINARY(32) NOT NULL` | `[]byte` |
| `schema_version` | 格式版本 | `INT UNSIGNED NOT NULL` | `uint32` |
| `created_at` | 创建时间 | `DATETIME(6) NOT NULL` | `time.Time` |

```sql
PRIMARY KEY (assignment_id,revision)
FOREIGN KEY (assignment_id) REFERENCES assignments(id)
FOREIGN KEY(artifact_id,artifact_digest) REFERENCES artifacts(id,digest)
```
