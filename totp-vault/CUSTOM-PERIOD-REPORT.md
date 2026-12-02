# 自定义 TOTP 时间步长交付报告

完成日期：2026-11-20（UTC）。

## 实现结果

- 添加账号时默认使用 30 秒，提供「30 秒」「60 秒」快捷按钮，也支持输入 10–300 秒之间的整数。空值、非数字、小数和越界值均拒绝保存，并在页面显示错误。
- 新账号的加密内容包含数值型 `period` 字段，与发行方、账号和密钥一起通过原有 AES-GCM 流程保存。API 仍只接收密文、IV 和幂等键，服务器无法读取时间步长。
- 读取旧账号时，缺少 `period` 自动按 30 秒处理；只在浏览器内存中补默认值，不重写旧密文。
- 列表显示验证码、复制验证码时均向 `totp()` 传入该账号的 `period`；每条账号独立调用 `secondsLeft()`，显示剩余时间及步长。删除原来固定 30 秒的全局倒计时，以免混合步长时误导用户。
- `otpauth://` 导入解析并使用 URL 的 `period`；参数缺失时使用 30 秒，非法值拒绝保存。页面说明了链接参数优先于手动输入。
- 项目当前没有独立账号详情页，本次没有新增详情页。
- 沿用 HMAC-SHA1、6 位验证码；未改动 digits、算法、认证或管理员功能。

## 数据兼容与迁移

账号业务字段原本位于加密 JSON 中，D1 只保存 `encrypted_blob` 和 `iv` 等元数据。增加 `period` 不需要更改表结构，因此未新增数据库迁移，也未执行远程数据库写入或迁移。已有加密备份可继续解密；旧条目缺字段时按 30 秒运行，新条目的加密备份自然包含 `period`。

## 修改文件

| 文件 | 修改内容 |
| --- | --- |
| `public/index.html` | 添加步长数字输入、30/60 秒按钮及导入优先级说明，移除固定步长的全局倒计时占位。 |
| `public/app.js` | 解密后补齐默认步长；验证码、复制和逐账号倒计时传入步长；校验并加密保存步长；处理表单和导入错误。 |
| `public/totp.js` | 新增共用的 `validatePeriod()`，并在 `parseOtpauth()` 中解析、校验 period。底层 HOTP/TOTP 算法保持原样。 |
| `public/totp.d.ts` | 补充校验函数和 URL 解析结果的 period 类型。 |
| `public/styles.css` | 账号行允许换行，使新增倒计时在窄屏正常显示。 |
| `test/totp.test.ts` | 保留原有向量测试，增加固定时间戳、自定义步长、倒计时边界、默认值、合法及非法输入、URL 导入测试。 |
| `test/app.test.js` | 增加表单保存、快捷按钮、旧新账号混排、验证码显示与复制参数、独立倒计时及回滚、隐私模式、URL 导入和拒绝非法输入测试。 |
| `test/crypto.test.js` | 使用真实 AES-GCM 验证 period 随账号内容加密往返，旧结构保持不变。 |
| `README.md` | 记录自定义步长、导入规则和兼容方式。 |
| `CUSTOM-PERIOD-REPORT.md` | 本报告。 |

## 测试结果

| 检查 | 结果 |
| --- | --- |
| `npm test` | 全部通过：3 个测试文件，41 项测试。 |
| `npm run typecheck` | 通过，`tsc --noEmit` 无错误。 |
| `git diff --check` | 通过。 |
| 真实 Chromium 浏览器交互 | 通过，下述场景全部验证。 |

固定时间戳测试使用 RFC 测试密钥 `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` 和 Unix 时间 59 秒：

- 60 秒步长：手工计算 counter = `floor(59 / 60) = 0`，对应 HOTP 官方向量 `755224`；`totp(secret, 59000, 6, 60)` 的结果相同。
- 30 秒步长：counter = `floor(59 / 30) = 1`，结果为 `287082`，与 60 秒步长不同；省略 period 仍得到原来的 30 秒结果。
- 60 秒倒计时在 59 秒时剩余 1 秒，60 秒边界回到 60 秒，61 秒时剩余 59 秒；同一时刻默认 30 秒账号剩余 29 秒。

浏览器验证脚本：`/tmp/totp-period-check.cjs`。使用本地静态页面、真实浏览器 PBKDF2/AES-GCM/TOTP，以及拦截模拟的 API；没有创建或修改线上真实账号。

- 加载无 period 的旧账号，验证码为 30 秒结果，倒计时为 29 秒。
- 通过快捷按钮创建 60 秒账号，验证页面验证码、复制结果、59 秒倒计时，以及请求密文解密后的 `period: 60`。网络请求不含明文 period 或密钥。
- 自定义 75 秒账号显示自己的倒计时。
- 表单空值、9、301、30.5 均拒绝保存并显示错误；URL 的 period=301 同样拒绝。
- 导入 period=60 的 URL，即使表单仍为 75，也按 60 秒保存和显示。
- 隐私模式隐藏验证码，同时保留正确倒计时；推进模拟时钟至边界后，60 秒倒计时重新从 60 开始。
- 检查 1440px 桌面和 320px 手机截图，手机页面无整体横向溢出；无未捕获脚本错误。

截图保存在当前工作环境：`/tmp/totp-period-desktop.png`、`/tmp/totp-period-mobile.png`。浏览器脚本与截图未加入项目依赖或提交。

## 部署与线上验证

使用 `~/.cloudflare-env` 中的认证执行 `npm run deploy`，Wrangler 部署成功。认证信息未写入代码、报告或 Git。

- Worker：`totp-vault`。
- 地址：`https://totp-vault.qfzf.workers.dev`。
- 部署版本：`9eedfa30-db94-4404-b006-c57f4d3d4aba`。
- 上传 5 个变更静态资源：`index.html`、`app.js`、`totp.js`、`totp.d.ts`、`styles.css`。
- Wrangler 提示现有工具版本可升级；本次保持项目原有版本并成功部署。

curl 实测：

| 请求 | 结果 |
| --- | --- |
| `GET /` | HTTP 200。 |
| `GET /admin` | HTTP 200。 |
| 未登录 `GET /api/admin/users` | HTTP 401，`{"error":"unauthorized"}`。 |
| 未登录 `POST /api/admin/users`，请求体 `{}` | HTTP 401。 |
| 未登录 `POST /api/admin/users/period-anonymous-check/verify`，请求体 `{}` | HTTP 401。 |
| 未登录 `POST /api/admin/users/period-anonymous-check/admin`，请求体 `{}` | HTTP 401。 |

五个变更资源均通过 curl 获取并与本地文件逐字节比较一致，最终响应均为 HTTP 200。获取 `/index.html` 时使用 `curl --location` 跟随静态资源的规范路径重定向。

线上验证限于公开页面、资源和未登录拒绝访问；账号创建与加密保存流程由上述真实浏览器加模拟 API 验证。

## Git 提交

本次功能、测试、说明和报告使用一条提交信息提交：`Support per-account TOTP periods with validation and backward compatibility`。

原有未跟踪任务文件 `TASK-admin-redesign.md`、`TASK-custom-period.md` 保持原样，不纳入本次提交。
