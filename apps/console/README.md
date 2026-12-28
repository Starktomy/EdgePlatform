# EdgeConsole

员工站使用 Vue 3、TypeScript、Vite，独立于客户站构建。现有流程包括员工密码登录、邮箱二次验证、会话恢复、退出登录、平台订单与入账记录翻页查询。可以按关联订单核对收款金额、入账时间和状态。后端仅向具备 `finance` 角色的员工开放订单与收款数据。

在本目录使用 Node.js 22.12+ 和 npm 运行以下命令。

```sh
npm ci
npm run build
```

构建先做类型检查，再生成 `dist/`。通过员工站的 HTTPS 服务同时提供静态目录和同源 `/api/v1/admin/` 接口。`npm run dev` 仅启动本地 Vite，完整联调需要后端提供会话 Cookie 和同源校验。请参考[仓库说明](../../README.md)。

员工站与客户站使用不同域名和会话。机器管理、网络审批、审计等规划见[目标架构](../../docs/architecture.md)第 3 节。
