# mygw Rust 优化验收报告

六项优化均已完成。仅修改 Rust crate，未部署、未重启现有服务、未修改生产配置，未访问香港服务器或修改 Go 原版。

## 变更

| 项目 | 实现 |
| --- | --- |
| 下行缓冲 | 直接将上游数据读入 64 KiB `BytesMut`，用 `split().freeze()` 将同一内存交给 WebSocket，每次读取仍对应一个 Binary 帧。升级 `tokio-tungstenite` 至 0.26.2 以支持 `Bytes` 消息；移除了网关的逐帧 `to_vec()`，不代表 WebSocket 内部序列化不拷贝。入站 WebSocket 读取缓冲维持 4 KiB。 |
| Release | 启用 `opt-level = 3`、`lto = true`、`codegen-units = 1`、`strip = true`。 |
| TCP | 入站 accept 后与出站共享拨号函数均设置 `TCP_NODELAY`。通过 `socket2` 为出站设置 keep-alive，空闲 30 秒开始探测，覆盖直连、SOCKS5、HTTP CONNECT 和 proxyip。拨号、握手与转发超时未变。 |
| Trojan 鉴权 | 校验 56 个 ASCII 十六进制字符及之后的 CRLF，用栈缓冲将摘要转成 ASCII 小写，再做一次 `HashSet::contains` 查找。标准握手布局和大小写兼容性不变。 |
| 日志 | `log` + `env_logger`，默认 `info`，由 `RUST_LOG` 调整。记录连接建立、协议与鉴权结果、目标、拨号失败、上下行有效载荷字节数和断开原因。字节数按完成写入的载荷累计，含握手帧末尾随附的数据，不含协议头或控制帧。过滤依赖日志，不输出原始请求、认证材料或可能含凭据的上游错误文本。 |
| Decoy | 用 `include_str!` 内嵌 `decoy.example.html`，未配置或文件不可读时返回相同的 HTML，不暴露网关标识。文件可读时仍在每次普通 GET 中重新读取。 |

45 秒 WebSocket Ping、120 秒空闲超时、上游写侧半关闭及既有兼容用例保持不变。

## 构建与测试

- `cargo build --release` 成功，零警告。
- `cargo test`：**79 个单元测试 + 4 个集成测试，全部通过**（基线 77 + 4）。新增 Trojan 大写摘要真实回显和跨 64 KiB 缓冲边界回归；加强了缺失 decoy 文件时的内容校验和出站 TCP 选项断言。

## 本地冒烟

用 `target/release/mygw`、临时配置和本地 TCP 回显服务在 `127.0.0.1` 测试：

- 普通 `GET /` 返回 `200` 和内嵌 HTML，无 `EdgeTunnel-Rust`；临时文件创建、替换、删除后，下次 GET 立即反映变化。
- VLESS 返回 `101` 和版本应答，正确回显载荷；错误 UUID 被拒绝，拨号失败时关闭隧道。
- Trojan 标准握手及大写摘要握手均正确回显载荷。
- `RUST_LOG=trace` 下确认连接、鉴权、目标、字节数和断开/拨号失败日志可见，未输出测试 UUID、Trojan 密码、摘要或依赖原始日志。

冒烟结束后仅清理本次启动的临时进程、回显监听器和临时配置。
