# mygw Rust 性能 + 运维优化任务

工作目录：/data/service/codex/mygw/rust。只改这个 crate，不动 Go 原版，不部署、不重启任何服务、不改生产配置、不碰香港服务器。

背景：Rust 版已部署香港机 8080 并验证通过（REVERIFY.md 的 1–6 号兼容问题已修，见 FIX-REPORT.md）。现在做 6 项优化，分性能 4 项、运维 2 项。

## 性能

1. 下行转发缓冲与拷贝（src/server.rs `downlink_task`）：现在 `vec![0u8; 16 * 1024]`，每帧 `buf[..n].to_vec()` 拷一份。改成 64 KiB 缓冲，并去掉每帧的额外拷贝（用 `bytes::Bytes` 或复用缓冲，语义不变：每次读到的数据发一帧 Binary）。需要就加 `bytes` 依赖。
2. 发布配置（Cargo.toml `[profile.release]`）：现在只有 `opt-level = 2`。改成 `opt-level = 3`，加 `lto = true`、`codegen-units = 1`、`strip = true`。
3. TCP_NODELAY 与 keep-alive：出站拨号（src/upstream.rs `TcpStream::connect`，含 direct/SOCKS/HTTP 三路）与监听接受的入站连接都要设 `set_nodelay(true)`；出站加 30 秒 TCP keep-alive（对齐 Go 原版 SOCKS 拨号器的 30 秒 keep-alive；tokio 1 可用 `socket2` crate 或 `TcpSocket` 实现，选干净的做法）。不要改超时数值。
4. Trojan 认证 O(1)（src/server.rs `parse_trojan` 约 659 行）：现在是 `users.iter().any(|hash| trojan_auth_ok(&data[..58], hash))` 线性扫描。改成：取前 56 字节摘要转 ASCII 小写后用 `HashSet::contains` 直接查；仍须校验摘要后两字节是 CRLF（保持 `trojan_auth_ok` 的校验语义）。摘要大小写均可接受（REVERIFY 已确认）。

## 运维

5. 日志：现在除启动行外几乎无日志，协议/上游失败都是静默关连接。加轻量日志（`log` + `env_logger`，或 `tracing`，选一个）：连接建立、协议与认证结果、目标地址、上行/下行字节数、断开原因、上游拨号失败。`RUST_LOG` 控制级别，默认 info。绝不记密钥、UUID、Trojan 密码、摘要原文（可记前几位掩码或只记成功/失败）。README 里写一句怎么用。
6. decoy 兜底：现在 `decoy_page` 文件缺失/不可读时返回 `EdgeTunnel-Rust: WebSocket proxy gateway...`，自报身份。改成把 `decoy.example.html` 用 `include_str!` 编译进二进制，文件读不到时返回编译进的示例页；文件能读到时仍每次请求重读文件（换文件不重启的行为不变）。

## 约束

- 不改协议行为，不动 REVERIFY.md 1–6 号已修的兼容逻辑，不动 decoy 每次重读、45 秒 Ping、120 秒空闲超时等现有语义。
- 不部署、不重启服务、不改生产 config、不碰香港机。

## 验收

- `cargo build --release` 零警告；`cargo test` 全部通过（基线 77 单元 + 4 集成，新增回归测试后数量只增不减）。
- 新增回归测试至少覆盖：Trojan 大写摘要认证通过、decoy 文件缺失时返回编译进的示例页（不含 EdgeTunnel-Rust 字样）。
- 本地冒烟：起一个二进制，验证普通 GET 迷惑页、VLESS 回显、Trojan 标准握手回显都通（可复用 /tmp/mygw-reverify/smoke.py 的思路，只用回环地址）。
- 写报告 `/data/service/codex/mygw/rust/OPTIMIZE-REPORT.md`：每项改了什么、测试结果、冒烟结果。
