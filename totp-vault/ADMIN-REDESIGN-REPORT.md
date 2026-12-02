# 管理员页面 UI 重做报告

完成日期：2026-11-20（UTC）。

## 交付结果

已重做并部署 `/admin`，采用浅色背景、蓝色主操作、统一卡片、清晰的标题层级与间距。用户目录和新建账号分区独立，邮箱验证与账号角色使用文字加颜色徽章，保留 ID、邮箱、创建时间及所有操作。

部署地址：https://totp-vault.qfzf.workers.dev/admin

页面验收标记：`data-admin-ui="redesign-v1"`，主标题为「账号与权限」。

## 修改文件

| 文件 | 内容 |
| --- | --- |
| `public/admin.html` | 新的品牌导航、访问状态卡片、用户列表卡片、账号创建区域和恢复码提示；增加表格标题、标签关联及动态提示可访问性属性。 |
| `public/admin.css` | 新增独立后台样式，含卡片、按钮、徽章、表格、焦点样式和响应式布局；窄屏表格在卡片内横向滚动，表单改为单列。 |
| `public/admin.js` | 仅调整用户行呈现：状态徽章、邮箱与时间样式、列表数量及空列表提示。 |
| `ADMIN-REDESIGN-REPORT.md` | 本报告。 |

未修改管理员 API、认证逻辑、TOTP、共享密码学模块、数据库迁移或部署配置。主保管箱继续使用原有 `styles.css`。未增加项目依赖或构建步骤。

## 功能保留与验证

使用真实 Chromium 浏览器加载本地静态文件，所有 `/api/**` 请求均被模拟拦截，仅使用虚构测试账号。浏览器验证脚本位于本次工作环境的 `/tmp/totp-admin-check.cjs`，未加入项目依赖或测试命令。

- 用户列表显示 ID、邮箱、验证状态、管理员状态与创建时间。
- 「标记已验证」仍调用原有 POST verify 端点，列表刷新后更新徽章。
- 「设为管理员 / 取消管理员」仍发送原有 `is_admin` 布尔参数，验证两个方向的操作和列表刷新。
- 新建账号保留邮箱必填及主密码至少 12 位检查；执行原有浏览器本地密钥派生，验证请求只携带 `email / login_salt / login_hash / vault_salt`，两个盐不同。
- 创建成功后展示全部 10 个模拟恢复码，清空输入框，刷新用户列表；恢复码提示文字与现有显示流程保留。
- 验证空列表、未登录 401 和非管理员 403 的页面状态。
- 验证 1440px 桌面、390px 与 320px 手机宽度；页面无整体横向溢出，表格独立滚动，创建操作可见；检查桌面及手机截图。截图保存在本次环境的 `/tmp/totp-admin-desktop.png` 和 `/tmp/totp-admin-mobile.png`。
- 浏览器无未捕获脚本错误。

以上账号写操作仅作用于模拟数据，未登录真实管理员账号，也未修改真实用户数据。

## 项目检查

| 检查 | 结果 |
| --- | --- |
| `npm test` | 通过：1 个测试文件、2 个测试，包含现有 RFC 6238 向量。 |
| `npm run typecheck` | 通过，`tsc --noEmit` 无错误。 |
| `git diff --check` | 通过。 |
| Chromium 模拟交互 | 上述操作、响应式与状态检查全部通过。 |

## 部署与线上检查

使用 `~/.cloudflare-env` 提供的认证执行 `npm run deploy`（Wrangler），部署成功。认证信息未写入代码或报告。

- Worker：`totp-vault`。
- 部署版本：`41a2e8f2-64c0-42a0-a418-62f274e9d6b8`。
- 上传三个新增或修改的静态资源：`admin.html`、`admin.js`、`admin.css`。
- Wrangler 提示现有版本可升级，本次保持项目现有工具版本，部署成功。

curl 实测结果：

| 请求 | 结果 |
| --- | --- |
| `GET /admin` | HTTP 200，包含新版 UI 标记、标题与 `/admin.css` 引用。 |
| `GET /admin.css` | HTTP 200。 |
| `GET /admin.js` | HTTP 200。 |
| 未登录 `GET /api/admin/users` | HTTP 401，`{"error":"unauthorized"}`。 |
| 未登录 `POST /api/admin/users`，请求体 `{}` | HTTP 401，同上。 |
| 未登录 `POST /api/admin/users/redesign-anonymous-check/verify`，请求体 `{}` | HTTP 401，同上。 |
| 未登录 `POST /api/admin/users/redesign-anonymous-check/admin`，请求体 `{}` | HTTP 401，同上。 |

线上 HTML、CSS、JS 与本地文件逐字节比较一致。另用 Chromium 以 390px 宽度访问线上 `/admin`，确认新样式生效、显示未登录提示、管理区域隐藏，且无脚本错误或 CSP 拒绝提示。

线上仅验证公开页面、静态资源及未登录拒绝访问；已登录管理员的写操作通过本地模拟验证，以遵守不改动真实用户数据的要求。

## Git 提交

本次 UI 与报告使用一条提交信息提交：`Redesign admin console UI with responsive cards and status badges`。输入任务文件 `TASK-admin-redesign.md` 保持原样，不纳入本次提交。
