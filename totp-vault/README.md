# TOTP 保管箱 — 一期 MVP 脚手架

按最初需求开发：Cloudflare Workers 上的端到端加密 TOTP 保管箱，
密码验证 + 防爆破，服务器只存密文，验证码只在浏览器本地算。

## 已实现（一期 MVP）

- **注册 / 登录 / 退出 / 改密 / 恢复码**：邮箱账号，PBKDF2-SHA256 600,000 次，
  登录盐与保管箱盐双盐、双派生。主密码不离开浏览器，保管箱密钥永不发送。
- **会话**：服务端只存令牌 SHA-256，Cookie 为 HttpOnly / Secure / SameSite=Strict，
  默认 7 天，改密后全部会话失效，支持查看与强制下线其他会话。
- **防爆破（三层中的两层在代码里，一层在控制台）**：
  - 账号层：Durable Object `LoginLimiter`，15 分钟失败 5 次锁定 30 分钟，
    锁定期内即使密码正确也不放行，登录成功清零。
  - 组合层 / 边缘层：请在 Cloudflare 控制台开启 WAF Rate Limiting
    （`/api/login` 同 IP 5 分钟超 20 次拦截）、Turnstile、Bot Fight Mode。
  - Turnstile 服务端复验在 `src/auth.ts` 登录处留了注释位置，
    生产上线前必须接通 `TURNSTILE_SECRET`，不要只靠前端。
- **保管箱**：增删改查只传密文（AES-GCM，每条独立 IV），
  新建支持幂等键，更新带 `updated_at` 版本校验（旧版本返回 409），
  越权按 404 处理，不泄露他人条目是否存在。
- **前端 TOTP**：RFC 6238，HMAC-SHA1、6 位，默认 30 秒窗口，倒计时、
  搜索、隐私模式、复制（30 秒后尝试清空剪贴板）、扫码链接解析、
  加密 JSON 导出、5 分钟无操作自动锁定（清空内存密钥）。
- **账号时间步长**：添加时可选 30 / 60 秒或输入 10–300 秒的整数；
  `otpauth://` 导入采用链接的 `period`，缺省为 30 秒，非法值拒绝并提示。
  每条账号的验证码、复制和倒计时使用各自步长；`period` 随账号内容加密保存，
  旧账号缺少该字段时仍按 30 秒处理，无需数据库迁移。
- **测试**：`npm test` 用 RFC 6238 官方向量核对 TOTP。

## 设计文档里三个待决事项，本脚手架的定版

1. **账号体系：只用邮箱。**
2. **恢复模型（MVP）：恢复码重置密码并清空保管箱。**
   没有服务端后门密钥。想保留旧数据需要备份密钥方案，必须单独安全评审，
   在此之前不要把“客服找回”或服务端解密写进代码。
3. **PBKDF2 参数：600,000 次，SHA-256，浏览器端派生。**
   上线前在低端手机上实测登录耗时（目标约 300-600ms），再锁定。

## 登录流程（为什么有个 /api/auth/salt）

登录校验值需要 `login_salt` 才能派生，所以客户端登录前先
`GET /api/auth/salt?email=...` 取盐。未知邮箱返回按邮箱派生的
固定 dummy 盐，响应形状与真实账号一致，猜密码仍受登录限流保护。
登录成功后服务端返回 `vault_salt`，客户端再派生保管箱密钥。
页面刷新或自动锁定后，会话仍在时走解锁屏：`GET /api/auth/me`
取 `vault_salt`，重新输入主密码派生密钥，密钥从不持久化。

## 管理员

管理员接口（`/api/admin/*`）要求带有效会话且对应用户 `is_admin=1`：
无会话返回 401，非管理员返回 403，返回的用户信息只含
`id / email / email_verified / is_admin / created_at`，绝不含盐、哈希或令牌。
管理员不能取消自己的管理员身份。**没有自助提权接口**，第一位管理员必须由
运维方直接写入 D1：

```bash
npx wrangler d1 execute totp-vault --remote \
  --command "UPDATE users SET is_admin=1, email_verified=1 WHERE email='ops@example.com';"
```

`email_verified=1` 一并置上，因为当前建条目等操作要求邮箱已验证。

### 管理页面

登录后主页面顶部会出现「管理」链接（`/admin`），仅登录用户可见。
该页面复用 `/styles.css`，调用上面已有的 `/api/admin/*` 接口：

- 用户列表：展示 `id / email / email_verified / is_admin / created_at`，
  无会话显示未登录提示（401），非管理员显示无权限（403）。
- 行内操作：标记已验证、设为 / 取消管理员；操作后自动刷新，
  后端返回的错误（如 `cannot_demote_self`、`email_exists`）原样展示。
- 新建账号：主密码在浏览器本地按 PBKDF2 600k 派生，只发送
  `login_salt / login_hash / vault_salt`；成功后把 10 个一次性恢复码
  明确展示一次。页面不展示、也不拼造任何盐、哈希或令牌字段。

## 本地开发

```bash
npm install
npm run typecheck
npm test

# 先建库（只做一次，记下 database_id / kv id 填回 wrangler.toml）
npx wrangler d1 create totp-vault
npx wrangler kv namespace create BLOCKLIST
npx wrangler d1 migrations apply totp-vault --local
npm run dev
# 打开 http://localhost:8787 ，注册 -> 登录 -> 添加条目 -> 看 6 位码
```

生产部署前：

```bash
npx wrangler d1 migrations apply totp-vault --remote
npx wrangler secret put TURNSTILE_SECRET   # 接通后在 auth.ts 中复验
npm run deploy
```

发布检查：用 `wrangler deployments status` 和 `wrangler versions view <version-id>`
核对线上版本和 `LOGIN_LIMITER` 绑定。使用一次性测试账号，先确认正常登录，再确认前五次
错误凭证返回 `401`、第六次用正确凭证也返回 `429`（包含 `Retry-After`，且没有新会话）。
只有通过此检查才算完成发布；普通 `/api/health` 不检查 DO，不能代替该步骤。
不要对管理员执行此检查。验证后清理临时账号及其会话和恢复码。

然后在 Cloudflare 控制台绑定域名（强制 HTTPS + HSTS），
开启 WAF 限流、Turnstile、Bot Fight Mode，并做一次受控爆破自测：
同 IP 高频、同账号分布式、锁定期正确密码三种情形都要符合第 6 章策略。

## 还没做的事（不在一期 MVP 里，别误以为已上线可用）

- 邮箱验证链接（注册时 `email_verified` 默认为 0，当前未拦截建条目，
  生产前请补上验证完成前禁止建条目的检查）。
- Turnstile 服务端复验、异常登录邮件告警、审计日志落盘（目前只打日志）。
- 摄像头扫码（当前支持 otpauth 链接粘贴与手动密钥，摄像头为后续项）。
- 独立安全评审与受控渗透测试。文中数值均为推荐初始值，不构成绝对安全承诺。
