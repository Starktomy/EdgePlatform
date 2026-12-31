# 公共前端组件

[客户站](../../apps/portal/README.md)与[员工站](../../apps/console/README.md)直接引入本目录的 Vue 与 TypeScript 源码。修改后在两个应用目录各运行一次 `npm run build` 进行类型检查和打包。

- `DashboardShell.vue` 提供可折叠侧栏、移动端抽屉、二级导航和功能搜索。应用先按角色筛选菜单，再把可用页面传给 `navigation.ts`。路由片段只写页面键，不附加组织、项目或订单编号。服务端仍需逐次校验授权。
- 按 `Ctrl+K`、`⌘K` 或在输入框外按 `/` 打开搜索。用上下方向键选择，回车进入，Esc 关闭。浏览器前进、后退和刷新会恢复有权访问的页面。
- `AuthPanel.vue`、`PasswordInput.vue` 和 `Brand.vue` 提供登录布局、密码显隐和品牌标识。`Icon.vue` 使用本地线框图标。`base.css` 定义亮暗配色和响应式布局。`ThemeSwitch.vue` 初始使用系统配色，手动切换后只把外观偏好写入 `localStorage` 的 `edge.appearance`，存储不可用时仅当前页面生效。
- `NetworkGlobe.vue` 将 [Natural Earth 1:110m 陆地轮廓](https://www.naturalearthdata.com/downloads/110m-physical-vectors/110m-land/)经正射投影采样得到的本地 `earth.svg` 用作遮罩。图中的圆点与连线只作装饰，组件无需定位信息或外部地图服务。
- `AccessPolicyDialog.vue` 和 `proxyPolicy.ts` 提供代理账号访问限制编辑、来源网段输入及限速换算。调用方传入完整接口地址和当前策略版本。
- `RecordsPanel.vue` 处理翻页、刷新、加载和错误状态。`OrderTable.vue` 通过插槽接收订单操作，`SettlementTable.vue` 展示客户交易流水或员工入账记录。`UsagePanel.vue` 按调用方传入的地址展示用量批次。`format.ts` 使用整数最小货币单位格式化订单金额。
- `http.ts` 封装同源 JSON 请求、错误处理和列表读取，支持 `PATCH`/`PUT` 及调用方提供的 `If-Match` 条件。`pager.ts` 使用服务端游标翻页，并取消过期请求。

本目录不保存会话、令牌或具体业务地址。两个应用各自传入请求路径和当前会话的 CSRF 令牌。
