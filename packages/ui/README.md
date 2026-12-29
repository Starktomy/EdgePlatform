# 公共前端组件

[客户站](../../apps/portal/README.md)与[员工站](../../apps/console/README.md)直接引入本目录的 Vue 与 TypeScript 源码。修改后在两个应用目录各运行一次 `npm run build` 进行类型检查和打包。

- `AuthPanel.vue` 和 `Brand.vue` 提供登录页与品牌标识，`base.css` 定义两个站点的配色和响应式布局。
- `AccessPolicyDialog.vue` 和 `proxyPolicy.ts` 提供代理账号访问限制编辑、来源网段输入及限速换算。调用方传入完整接口地址和当前策略版本。
- `RecordsPanel.vue` 处理翻页、刷新、加载和错误状态。`OrderTable.vue` 通过插槽接收订单操作，`SettlementTable.vue` 展示客户交易流水或员工入账记录。`UsagePanel.vue` 按调用方传入的地址展示用量批次。`format.ts` 使用整数最小货币单位格式化订单金额。
- `http.ts` 封装同源 JSON 请求、错误处理和列表读取，支持 `PATCH`/`PUT` 及调用方提供的 `If-Match` 条件。`pager.ts` 使用服务端游标翻页，并取消过期请求。

本目录不保存会话、令牌或具体业务地址。两个应用各自传入请求路径和当前会话的 CSRF 令牌。
