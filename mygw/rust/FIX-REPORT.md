# Rust mygw 兼容性修复报告

2026-11-19（UTC）本地验证通过。`REVERIFY.md` §4 编号 1–6 均已修复，独立冒烟 12/12 通过。

## 修复与回归测试

| 编号 | 修改 | 回归测试 |
| --- | --- | --- |
| 1 | Trojan 按 Go 布局读取，命令、地址类型、地址分别从偏移 58、59、60 开始。测试夹具在摘要后生成一组 CRLF。`src/server.rs:651`、`src/server.rs:835` | 标准格式可鉴权并拨号，额外 CRLF 会被拒绝。`src/server.rs:1040`、`src/server.rs:1063` |
| 2 | 启动时将允许列表中的 VLESS UUID 转为 ASCII 小写，README 明确十六进制字母不区分大小写。`src/main.rs:30`、`README.md:44` | 配置加载接受大写 UUID。启动真实二进制后，大写配置下客户端可鉴权并回显。`src/config.rs:109`、`tests/e2e.rs:268` |
| 3 | 跨 WebSocket 数据消息累积 VLESS 和 Trojan 首部。仅在首部缺字节时继续读，首部无效则关闭。首部结束后的同消息负载按原顺序转发。`src/server.rs:305`、`src/server.rs:614` | VLESS 首部拆成三条完整 Binary 消息，断言鉴权响应及最后一条消息中所带负载的回显。独立冒烟另测两条 Binary 消息。`src/server.rs:969` |
| 4 | 首部读取接受合法 UTF-8 Text 的字节，跳过前导 Pong 和空数据消息，收到 Ping 会立即刷出 Pong。`src/server.rs:305` | 先检查 Ping 的 Pong 回复，再发送 Pong、空 Binary、空 Text 和非空 Text 首部，验证鉴权响应。独立冒烟另验证 Text 首包负载的实际回显。`src/server.rs:990` |
| 5 | WebSocket 路径在路径检查和代理参数提取前做百分号解码，路径中的 `+` 保留原义。查询键和值做百分号解码，原始 `+` 解码为空格。`src/server.rs:245`、`src/proxy.rs:69`、`src/proxy.rs:84` | 覆盖编码的查询键、端口分隔符、凭据和 `+`，以及编码后的 WebSocket 路径和 `proxyip` 实际路由。独立冒烟确认 `%3A` 查询值触发带认证的 SOCKS 拨号。`src/proxy.rs:188`、`src/server.rs:1007` |
| 6 | 按 `socks5` → `proxyip` → `http` 的优先级跳过空值，均为空或缺失时采用 direct。`src/proxy.rs:21` | 覆盖空 SOCKS 参数后走 direct、继续选 `proxyip` 或 `http`，以及空路径参数和重复查询键的优先级。独立冒烟确认空 SOCKS 参数下回显成功且无新增 SOCKS 拨号。`src/proxy.rs:201` |

## 范围

`REVERIFY.md` §4 编号 7–20 的 14 项保持原有行为，以下是修复首部和 URL 解码直接涉及的边界。

- **第 11 项**。为了让 Trojan 结尾跨消息读取，服务器现在等到首部末尾两个字节都到齐才拨号。摘要后的 CRLF 仍须匹配，结尾两字节仍仅检查长度。
- **第 14、19 项**。原有 120 秒首帧读取时限现在覆盖整个首部读取。首部阶段 flush 自动 Pong，转发阶段的保活与超时不变。
- **第 16、17 项**。百分号解码只用于 WebSocket 升级请求。普通 GET 对任何路径返回 decoy 的行为保持原样，HTTP 头部大小限制与预分类逻辑保持原样。Rust 的 URL 参数继续使用 UTF-8 字符串，解码结果无效时拒绝该路径或忽略该查询字段。
- **第 4 项的边界**。首部处理完成后，后续 Text 消息仍沿用原有处理逻辑。

## 验证结果

| 检查 | 结果 | 记录 |
| --- | --- | --- |
| `cargo build --release` | 成功，零警告 | `/tmp/mygw-reverify/fix/build.log` |
| `cargo test` | 77 项单元测试和 4 项集成测试全部通过，0 失败 | `/tmp/mygw-reverify/fix/test.log` |
| 独立二进制冒烟 | **12/12 通过** | `/tmp/mygw-reverify/fix/smoke.log`、`/tmp/mygw-reverify/fix/smoke-results.json` |

冒烟复用了 `/tmp/mygw-reverify/smoke.py` 的副本。原来的两项额外 CRLF 诊断分别调整为验证旧格式被拒绝和验证 Go 格式 Trojan 经带认证 SOCKS 完成回显。其余检查覆盖两条 decoy 路径、VLESS 直连、标准 Trojan 直连、带认证 SOCKS、拆分首部、合法 Text、编码查询参数、空参数回退和大写 UUID。编码查询测试确认新增一条带认证的 SOCKS 拨号，随后空 SOCKS 参数测试的拨号计数保持不变。

构建和测试设置 `TMPDIR=/tmp/mygw-reverify`、`CARGO_TARGET_DIR=/tmp/mygw-reverify/target`。独立冒烟结束时已回收它启动的三个网关子进程，并关闭两个测试监听器。验证仅使用本机回环地址，生产配置、运行服务和部署均未改动。
