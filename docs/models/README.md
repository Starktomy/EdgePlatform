# 数据模型索引

按业务域查看表、字段、类型、生成列、主外键和约束。每个 Go 类型仅代表持久化行。业务状态及 API 返回值另行定义。

| 业务域 | 表 | 字段 | Go 包 |
| --- | ---: | ---: | --- |
| [身份与访问](identity.md) | 8 | 47 | `identity` |
| [组织与项目](tenants.md) | 6 | 32 | `tenants` |
| [目录与定价](catalog.md) | 6 | 31 | `catalog` |
| [订单、收款和履约](commerce.md) | 14 | 97 | `commerce` |
| [复式账务](ledger.md) | 7 | 49 | `ledger` |
| [营销与推广](growth.md) | 11 | 61 | `growth` |
| [代理与凭据](proxy.md) | 25 | 167 | `proxy` |
| [站点与证书](cdn.md) | 18 | 140 | `cdn` |
| [计量与额度](metering.md) | 11 | 88 | `metering` |
| [设备与部署](fleet.md) | 16 | 128 | `fleet` |
| [协调与审计](release.md) | 10 | 83 | `release` |
| [运营网络](routing.md) | 13 | 111 | `routing` |
| [客服和消息](support.md) | 9 | 60 | `support` |
| [平台自动化](operations.md) | 11 | 68 | `operations` |
| [AI 扩展](assistant.md) | 5 | 42 | `assistant` |

共 15 个业务域，170 个持久化模型，1204 个字段。
