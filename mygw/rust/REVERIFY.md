# Rust mygw 重新验证报告

验证日期：2026-11-19，UTC。开始读取与构建记录时间 09:34:31，主要验证完成于 09:47。目录：`/data/service/codex/mygw/rust`；对照：`/data/service/codex/mygw/go/main.go`。

**结论：不通过。** Release 构建成功且零警告，现有测试 **75/75** 通过，但独立二进制冒烟复现了 Go 格式 Trojan 握手失败、大写 UUID 配置认证失败、跨 WebSocket 消息的协议头失败等问题。香港机的迷惑页与本地一致；运行中二进制的精确版本因 SSH 认证失败未能确认。

本次只做验证，未修复源码、修改生产配置、部署或重启服务。仓库内仅新增本报告。构建输出、独立客户端、测试配置、端口清单、测试密钥与日志位于 `/tmp/mygw-reverify/`。首次 `cargo test` 的临时目录设置偏差见末节，不能声称整个执行过程严格满足了所有临时文件路径限制。

## 1. 阅读项目与配置

实际命令：

```bash
pwd
rg --files -g AGENTS.md -g README.md -g Cargo.toml -g config.example.json -g decoy.example.html -g Cargo.lock -g '*.rs' -g '*.go' -g '*.sh' -g '*.md' -g '*.json'
cat README.md Cargo.toml config.example.json decoy.example.html
rustc --version
cargo --version
```

还检查了 `/data` 到项目目录的祖先 `AGENTS.md`，以及 `src`、`tests`、Go 原版下的 `AGENTS.md`，未找到适用文件。初次工具执行因 `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted` 失败，后续通过工具批准的沙箱外执行完成。

实际输出摘要：

- 包名 `mygw`，版本 `0.1.0`，Rust edition 2021，release `opt-level = 2`。
- 依赖 tokio、tokio-tungstenite 0.24、futures-util、serde、serde_json、sha2、uuid、http、base64。
- 七个源码文件：`main.rs`、`config.rs`、`auth.rs`、`address.rs`、`proxy.rs`、`upstream.rs`、`server.rs`；集成测试 `tests/e2e.rs`。
- 配置字段 `listen`、`users.vless`、`users.trojan`、`ws_path`、可选 `decoy_page`。Trojan 配置存明文密码，启动时计算 SHA-224。
- 示例监听 `0.0.0.0:8080`，WS 路径 `/ws`，`decoy_page` 指向 `decoy.example.html`。
- 迷惑页 655 字节，标题 `Alex Morgan`，正文为个人写作与设计介绍，无代理说明。源码仅在成功读取该文件时返回 HTML；缺失/不可读则返回带代理特征的内置文本。
- 工具链 `rustc 1.99.1 (58cf8f9c3 2026-10-13)`，本机目标 `aarch64-unknown-linux-gnu`。
- `git status --short` 返回 `fatal: not a git repository (or any of the parent directories): .git`，因此不使用 Git 提交号作为版本证据。

四个要求阅读的文件全文及工具版本已记录在 `/tmp/mygw-reverify/step1.log`。

## 2. Release 构建

实际命令（保持项目已有 target 不变）：

```bash
{ /usr/bin/time -p env CARGO_TARGET_DIR=/tmp/mygw-reverify/target cargo build --release; } > /tmp/mygw-reverify/build.log 2>&1
```

实际输出末尾：

```text
   Compiling mygw v0.1.0 (/data/service/codex/mygw/rust)
    Finished `release` profile [optimized] target(s) in 22.05s
real 22.07
user 59.66
sys 5.85
BUILD_EXIT=0
```

**成功，零警告。** 从独立空 target 目录重新编译依赖，墙钟耗时 **22.07 秒**。本地冒烟使用该次实际生成的 `/tmp/mygw-reverify/target/release/mygw`。

## 3. 全部测试

首次实际命令：

```bash
{ /usr/bin/time -p env CARGO_TARGET_DIR=/tmp/mygw-reverify/target cargo test; } > /tmp/mygw-reverify/test.log 2>&1
```

实际输出摘要：

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 19.79s
running 72 tests
test result: ok. 72 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.42s
running 3 tests
test wrong_uuid_disconnects_without_reply ... ok
test decoy_page_served_and_ws_still_works ... ok
test vless_handshake_and_echo_roundtrip ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s
real 20.30
user 48.29
sys 7.45
TEST_EXIT=0
```

随后为确保测试自身 `std::env::temp_dir()` 也指向指定目录，执行：

```bash
{ /usr/bin/time -p env TMPDIR=/tmp/mygw-reverify CARGO_TARGET_DIR=/tmp/mygw-reverify/target cargo test; } > /tmp/mygw-reverify/test-contained.log 2>&1
```

再次 **72 单元 + 3 e2e = 75 通过，0 失败，0 忽略**，退出码 0，墙钟 0.53 秒。两次均无编译警告。当前测试总数已不是背景中旧的 71 项。

现有测试没有失败输出。第 5 步独立客户端发现的兼容性失败不在这些测试覆盖范围内，不能用 75/75 推断协议完全对等。

## 4. 与 Go 原版逐项对照

实际检查命令包括：

```bash
ls -la /data/service/codex/mygw/go
cat /data/service/codex/mygw/go/*.go
cat src/config.rs src/auth.rs src/address.rs src/proxy.rs
sed -n '155,570p' /data/service/codex/mygw/go/main.go
sed -n '142,305p' src/server.rs
sed -n '610,670p' src/server.rs
sed -n '510,680p' /data/service/codex/mygw/go/main.go
sed -n '1,135p' src/proxy.rs
cat src/main.rs
```

另分段读取了 `upstream.rs`、地址解析、转发循环、配置测试与 e2e；关键行号提取保存在 `/tmp/mygw-reverify/parity.log`。以下区分“已独立复现”和“源码确认”；未构建/运行 Go 原版，因为给定 Go 目录只有 `main.go`，没有在原目录添加模块或依赖。

| 核对项 | 相同部分 | 不一致及结果 |
| --- | --- | --- |
| VLESS | 首字节 0 分流；16 字节 UUID；支持 addons；只接受 TCP CONNECT；相同 IPv4/域名/IPv6 类型；回复 `[version,0]`；可处理头后粘包数据 | Rust 要求完整头位于第一条 Binary 消息；Go 通过流适配器跨消息读取。分拆首部在 Rust 失败，已复现。 |
| Trojan | 明文配置转 SHA-224；摘要大小写均可；只接受 CONNECT；域名/IPv4/IPv6 地址类型相同 | **Rust 多跳过两个字节**，详见问题 1；Go 格式报文失败、额外插入一组 CRLF 后成功，均已复现。 |
| WebSocket | 指定路径精确/带 `/` 边界子路径匹配；不校验 Origin；45 秒 Ping；基本读超时 120 秒；下行 Binary | Go 流适配器读取 Text 和 Binary，Rust 第一条只接受 Binary，后续 Text 忽略；合法 UTF-8 的 Text 首包失败已复现。Rust 首条 Ping/Pong/空消息也不能作为协议前导；Go 会处理控制帧并继续取数据。 |
| decoy/普通 HTTP | 均能响应普通 HTTP | Go 先校验路径，不匹配返回 404；匹配路径返回固定 `EdgeTunnel-Go Service Running...`。Rust 普通 GET 不校验 WS 路径，`/`、`/outside` 均返回 decoy；这是为普通浏览器访问增加的有意差异。 |
| 配置字段 | `listen`、`users.vless`、`users.trojan`、`ws_path`，默认配置路径和命令行参数一致；均拒绝空 listen/空 Trojan 密码 | Rust 新增 `decoy_page`；Rust 要求 `users` 存在，Go 缺失时为零值。Rust 严格验证 UUID，Go 仅检查字符串长度 36；Rust 却未在启动建表时将合法大写 UUID 归一化，导致实际认证失败。 |
| 出站/SOCKS | direct、SOCKS5、proxyip、HTTP CONNECT；优先级 SOCKS5 > proxyip > HTTP；路径参数优先；支持 SOCKS 用户名密码和 HTTP Basic | 两者均通过每个 WS 请求的 URL 选择出站，**配置 JSON 没有 SOCKS 网关字段，也没有持久连接池复用**。本次用 URL 指向测试 SOCKS，复用该网关服务，每条隧道独立拨号。编码、空值等差异见问题 5–10。 |
| 认证 | VLESS 允许列表；Trojan SHA-224；认证失败不返回应用层成功数据 | Go 将 UUID 转小写后存储、查询；Rust 配置原样存入 HashSet、请求格式化成小写，因而大写配置失效。Trojan Go 为 map 查找，Rust 对所有用户 `iter().any(...)`，随用户数线性增长，比较也非恒定时间。 |
| 错误处理 | 配置错误退出失败；不支持命令、地址错误、认证失败、拨号失败均结束连接 | Go 记录 WS 升级、认证、地址、上游错误；Rust 多数通过 `None`、`.ok()?`、`return` 静默关闭，诊断信息明显更少。HTTP 方法/大小/连接复用、超时及 IPv6 差异见下列清单。 |

### 问题与差异清单

1. **阻断：Trojan 报文布局与 Go 不兼容（已复现）。** Go `main.go:230` 读取 `[hash56][CRLF2][cmd1][atyp1][addr][port2][CRLF2]`。Rust `src/server.rs:619` 使用 `cmd=data[60]`、`atyp=data[61]`、地址起点 62；对应 Go 的位置应是 58、59、60。Rust 单元测试 `trojan_frame` 自身在 hash 后构造两组 CRLF（`src/server.rs:801`），因此测试与错误实现互相匹配，未发现问题。独立客户端按 Go 布局发送后立即 EOF；添加额外 CRLF 后直连与 SOCKS 均成功。
2. **阻断：大写 VLESS UUID 配置被接受但认证必败（已复现）。** `src/config.rs` 验证允许大小写；`src/main.rs:30` 原样 `.cloned().collect()`；`parse_vless` 生成小写 UUID 后做区分大小写的集合查询。Go `main.go:79` 会在建表时 `strings.ToLower`。这也与 README 及配置校验测试所表达的接受范围不一致。
3. **兼容性：跨 WebSocket 消息拆分协议头失败（已复现）。** Rust `src/server.rs:269` 只从第一条 Binary 解析整个首部；Go 用 `bufio.Reader` + `io.ReadFull` 跨消息读取。将一个合法 VLESS 头拆成两条完整 Binary 消息会断开。这里不是 WebSocket 单条消息内部的 continuation 分片；底层库通常会重组后者，本次未对后者另作实测。
4. **兼容性：Text 和前导控制/空消息处理不同。** 合法 UTF-8 的 VLESS Text 首包在 Rust 失败（已复现）；Go `WSConnAdapter.Read` 忽略消息类型，按字节流读取。Rust 后续 Text 不转发。前导 Ping/Pong/空 Binary 的差异由源码确认，未单独实测。
5. **兼容性：URL 解码不对等（已复现其中 query 场景）。** Go 的 `r.URL.Path` 和 `r.URL.Query()` 使用解析后的路径、query，query 会做 `%xx` 与 `+` 解码；Rust 保留原始路径/query，代理值不解码。将 SOCKS 地址中的 `:` 写成 `%3A` 后，Rust 无法拨号。
6. **兼容性：空代理参数抑制后续候选（已复现）。** Go 只选择非空参数；Rust `Some("")` 也被选中。`/ws?socks5=` 在 Go 会走 direct（或继续检查 proxyip/HTTP），Rust 选择空地址 SOCKS 并断开。
7. **有意修正：路径内 scheme 的截断不同（源码确认且现有 Rust 测试覆盖）。** `/ws/http=http://host:port/...`，Go 按 `/` 截成 `http:`，Rust 保留 `http://host:port` 并提取正确地址。
8. **凭据解析边界不同（源码确认）。** Go 使用 `url.Parse`，对 URL userinfo 解码和 URL 语法检查；Rust 手动切分，不做对应解码/验证，且可能把 `?`、`#` 当 authority 的一部分。无 scheme 的 `a:b@c@host`，Rust 按最后一个 `@` 拆为用户 `a`、密码 `b@c`、主机 `host`；Go 因 `@` 分段超过两项而整体保留为地址。普通单个 `user:pass@host` 对等。
9. **proxyip 参数语义不同（源码确认）。** Go 将 proxyip 原值直接作为主机；Rust 对所有代理类型都先 `parse_creds`，因此带 scheme 或凭据的 proxyip 会被改变。Rust 对任意包含 `:` 的 proxyip 再加 `[]`，已加括号的 IPv6 会出现双括号；Go `net.JoinHostPort` 也不应输入已加括号的主机，两者都需注意输入形式。
10. **更细的路径参数提取不同（源码确认）。** Rust 用 `/key=` 标记位置提取值；Go 先检查该标记是否存在，再对整个 path 按 `key=` 分段，前面若另有不带 `/` 的同名片段，可能取错值。两者不能视为任意 URL 输入下完全等价。
11. **Trojan 首尾校验不同（源码确认）。** Rust 严格校验 hash 后第一组 CRLF，Go 只消耗两字节；Rust 不校验额外两字节内容。两者都不严格比较结尾 CRLF 内容；Rust 计算 `header_len` 时甚至不检查结尾两字节是否实际存在，而 Go `io.ReadFull` 要求读足。Rust 尾字节缺失时仍可能拨号。
12. **IPv6 目标格式化不同（源码确认，未作 IPv6 网络实测）。** Rust `TargetAddress::Display` 和出站格式化会加 `[]`。Go 读取 IPv6 后用 `fmt.Sprintf("%s:%d", host, port)`，缺少括号，影响 direct/SOCKS/HTTP 目标及 proxyip 的端口提取；这是 Rust 相对原版的修正。
13. **TCP keep-alive 不同（源码确认）。** Go SOCKS 转发拨号器显式配置 30 秒 keep-alive；Rust 未显式设置 TCP keep-alive。其他 Go 拨号路径还受 Go 网络库默认行为影响，不能将此差异只等同于 WS Ping。
14. **超时范围不同（源码确认）。** Rust SOCKS TCP 建连与协议协商各有一次 10 秒限制；Go 显式给转发 `net.Dialer` 10 秒，但该源码没有为 SOCKS 协商另设显式 deadline。Rust 转发时上下行分别有 120 秒读超时、上游写入 10 秒超时；Go 主要是 WS 读超时/WS 写超时，不对上游读写设置相同限制。因此持续单向流量或长时间无下行的连接生命周期可能不同。两者 HTTP CONNECT 均有建连后握手限制。
15. **HTTP CONNECT 响应边界不同（源码确认）。** Rust 单响应行有约 8 KiB 上限，Go `ReadString` 未设同等上限；Rust 状态行用 `split_whitespace`，Go 按单个空格 `SplitN`，对非标准空白的接受范围不同；Rust 只将 `\r\n` 或 `\n` 视为空行，Go 使用 `TrimSpace`。两者实际服务器入口均保留 CONNECT 后缓冲数据，不能将 README 中的相关实现说明误报为生产路径丢包。
16. **HTTP 路径、方法和连接语义不同（源码确认；普通 GET 已复现）。** Rust 普通 GET 对任意路径可返回 decoy；Go 路径不匹配 404。Go 匹配路径的 HEAD/POST 等也进入说明响应，Rust 非 GET 直接关连接。Rust 普通响应后关闭 TCP，未实现 Go `net/http` 的持久连接/完整 HTTP 处理；请求目标规范化、异常请求响应也不相同。
17. **HTTP 大小与语法接受范围不同（源码确认）。** Rust peek 限制请求头 8 KiB，要求头部 UTF-8，使用简化请求行解析；Go 由 `net/http` 解析，未在源码中设置同样的 8 KiB 上限。Rust Upgrade 预分类仅查 `Upgrade: websocket`，Go `IsWebSocketUpgrade` 同时考虑 Connection，异常升级请求的处理分支可能不同。
18. **配置 JSON 宽容度不同（源码确认）。** Rust serde 要求字段类型匹配，对必需字段缺失、数组为 null、尾随另一段 JSON 等拒绝；Go 零值结构体和单次 `Decoder.Decode` 在这些输入上的行为不同。Go JSON 字段匹配可忽略大小写，Rust 配置字段按声明名称匹配；两者均未配置“拒绝所有未知字段”。
19. **日志与资源结束行为不同（源码确认）。** Rust 对多数协议/上游失败静默关闭，Go 会记录原因；Rust Trojan 用户查找 O(n)，Go O(1)。Go 原始 Close/读取错误最终走全连接回收，Rust 对正常 Close/EOF 显式半关闭上游并等待下行，异常则中止任务，不能认为所有关闭场景完全相同。Ping/Pong 分别由 gorilla 与 tungstenite 驱动，细节也有库差异。
20. **decoy 与文档差异。** decoy 是 Rust 增加的能力，Go 原版没有；Rust 文件缺失或未配置时会暴露 `EdgeTunnel-Rust: WebSocket proxy gateway...`，并非无条件迷惑页。README 内嵌配置示例没展示 `decoy_page`，而实际 `config.example.json` 包含它；README 后文才说明该字段。默认 Rust 说明文本与 Go 服务名、内容也不同。

## 5. 本地二进制端到端冒烟

实际命令：

```bash
python3 /tmp/mygw-reverify/smoke.py > /tmp/mygw-reverify/smoke.log 2>&1
```

独立脚本只使用 Python 标准库，手工生成带掩码的 WS 客户端帧并校验 `Sec-WebSocket-Accept`；未复制 Rust 测试里的 Trojan 构造函数。临时 echo 服务提供真实 TCP 回显，临时 SOCKS5 服务强制用户名密码认证并真实连接 echo，再双向转发。该测试验证本地完整数据通路，不代表公网出口或生产 SOCKS 的可用性。

最终一次的端口（均绑定 `127.0.0.1`）：

| 用途 | 端口/文件 |
| --- | --- |
| 主 mygw | 34191，`smoke.json` |
| echo | 20000 |
| 强制认证 SOCKS5 | 41269 |
| 合法 UTF-8 Text 首包实验 mygw | 34253，`text-message.json` |
| 大写 UUID 实验 mygw | 54317，`uppercase.json` |

UUID、Trojan 密码、SOCKS 账号密码与主端口集中存放 `/tmp/mygw-reverify/credentials-and-ports.json`；各实例配置均在同目录，decoy 是复制到该目录的 `decoy.html`。报告不重复测试密钥。SOCKS 通过 `/ws?socks5=user:pass@127.0.0.1:41269` 选择。

实际输出（完整见 `smoke.log`）：

```text
ports gateway=34191 echo=20000 socks=41269
PASS browser GET / decoy: HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 655
PASS GET outside ws_path also serves decoy: HTTP/1.1 200 OK
PASS VLESS HTTP 101 + authenticated echo: HTTP 101; received=0000766c6573732d6469726563742d736d6f6b65
FAIL Trojan Go-format handshake + echo: EOFError: peer closed connection
PASS Trojan extra CRLF workaround: HTTP 101; received=74726f6a616e2d65787472612d63726c662d736d6f6b65
PASS VLESS authenticated SOCKS route + real echo: HTTP 101; received=000061757468656e746963617465642d736f636b732d736d6f6b65; socks_events=1
PASS Trojan extra CRLF through SOCKS: HTTP 101; received=74726f6a616e2d736f636b732d736d6f6b65; socks_events=2
FAIL VLESS header split across Binary messages: EOFError: peer closed connection
FAIL VLESS header as valid UTF-8 Text message: EOFError: peer closed connection
FAIL SOCKS percent-encoded query value: EOFError: peer closed connection
FAIL empty socks5 parameter falls back to direct: EOFError: peer closed connection
FAIL uppercase UUID configuration authenticates: EOFError: peer closed connection
SOCKS_EVENTS=[{"host": "127.0.0.1", "port": 20000, "authenticated": true}, {"host": "127.0.0.1", "port": 20000, "authenticated": true}]
CLEANUP={"processes": [{"pid": 164885, "returncode": -15}, {"pid": 164897, "returncode": -15}, {"pid": 164902, "returncode": -15}], "servers_closed": 2}
SMOKE_EXIT=1
```

要求的四项结果：普通 GET 迷惑页通过；VLESS HTTP 101 加真实协议响应/回显通过；**Go 格式 Trojan 握手失败**；带认证 SOCKS 出站通过。HTTP 101 只证明 WS 升级，不能代替 Trojan 认证成功。额外 CRLF 仅用于定位原因，不视为修复或验收通过。

总计 12 个独立检查，6 成功、6 失败；其中四个必需项目 3 成功、1 失败。JSON 结果与 SOCKS 访问事件在 `smoke-results.json`。最终再以 `os.kill(pid,0)` 检查三个子进程均不存在，并尝试连接全部五个唯一端口，均不再监听。echo/SOCKS 服务均关闭。未停止或重启本机原有 PID 973 `/data/service/mygw/mygw`。

实验过程补充：为确保 Text 测试本身合法，先前一次增加 UTF-8 校验时发现随机 echo 端口编码不是有效 UTF-8，该次脚本报 `UnicodeDecodeError`，finally 已停止该次全部子进程；随后只调整临时脚本选择可编码的本地端口，得到上述最终有效复现。此客户端实验错误不计为 mygw 问题。

## 6. 源码、已有产物与香港部署核对

实际命令：

```bash
sha256sum Cargo.toml Cargo.lock README.md config.example.json decoy.example.html src/*.rs tests/e2e.rs
file /tmp/mygw-reverify/target/release/mygw target/release/mygw target/x86_64-unknown-linux-gnu/release/mygw target/x86_64-unknown-linux-musl/release/mygw
sha256sum /tmp/mygw-reverify/target/release/mygw target/release/mygw target/x86_64-unknown-linux-gnu/release/mygw target/x86_64-unknown-linux-musl/release/mygw
stat -c '%n size=%s mtime=%y' src/*.rs decoy.example.html target/release/mygw target/x86_64-unknown-linux-gnu/release/mygw target/x86_64-unknown-linux-musl/release/mygw
strings target/x86_64-unknown-linux-gnu/release/mygw | rg -o 'decoy_page|EdgeTunnel-Rust: WebSocket proxy gateway|text/html; charset=utf-8' | sort -u
```

已有 native 产物为 aarch64，mtime `2026-11-13 03:22:32 UTC`；已有 x86_64 GNU 产物 mtime `2026-11-19 05:43:31 UTC`，大小 1,830,680 字节。musl 目录存在但没有最终 `release/mygw`，`file`/`sha256sum`/`stat` 对该路径分别报告不存在；不能把该目录当作成功静态构建。

为确认当前源码是否对应今天已有的 x86_64 产物，额外执行：

```bash
{ /usr/bin/time -p env TMPDIR=/tmp/mygw-reverify CARGO_TARGET_DIR=/tmp/mygw-reverify/target CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc cargo build --release --target x86_64-unknown-linux-gnu; } > /tmp/mygw-reverify/build-x86.log 2>&1
sha256sum /tmp/mygw-reverify/target/x86_64-unknown-linux-gnu/release/mygw target/x86_64-unknown-linux-gnu/release/mygw
```

实际输出：

```text
    Finished `release` profile [optimized] target(s) in 17.42s
real 17.44
user 48.07
sys 3.74
X86_BUILD_EXIT=0
624db0076881691facdb48784bbc34004ca81010ab01dfefd405152b9ec61a1d  /tmp/mygw-reverify/target/x86_64-unknown-linux-gnu/release/mygw
624db0076881691facdb48784bbc34004ca81010ab01dfefd405152b9ec61a1d  target/x86_64-unknown-linux-gnu/release/mygw
```

该交叉构建成功、零警告。对照结果：

| 对象 | SHA-256 | 判断 |
| --- | --- | --- |
| 本次新构建 aarch64 / 已有 native | `c764eb7e947f06e7b68407f3b3c1a5a12d93065f04a9be51b5389a7b24e66b26` | 两者逐字节一致 |
| 本次新构建 x86_64 / 今天已有 GNU 产物 | `624db0076881691facdb48784bbc34004ca81010ab01dfefd405152b9ec61a1d` | 两者逐字节一致 |
| 本地 decoy / 香港 HTTP GET 正文 | `c853a7822a1df571050a9437cd041e67707fc2cd7e4bbe0da5dc1575516f6aab` | 两者逐字节一致 |

已有 x86_64 产物中实际找到 `decoy_page`、`text/html; charset=utf-8`、`EdgeTunnel-Rust: WebSocket proxy gateway` 字符串；结合新旧产物完全相同，可确认本地今天的 GNU 构建包含 decoy 功能。

香港仅做只读访问：

```bash
curl --noproxy '*' --max-time 10 --silent --show-error -D /tmp/mygw-reverify/remote-http.headers -o /tmp/mygw-reverify/remote-http.body http://216.236.7.202:8080/
sha256sum /tmp/mygw-reverify/remote-http.body decoy.example.html
ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/home/ubuntu/.ssh/known_hosts -o GlobalKnownHostsFile=/dev/null -o ControlMaster=no -o ControlPath=none ubuntu@216.236.7.202 'uname -m; pgrep -x mygw'
```

实际结果：

```text
REMOTE_HTTP_EXIT=0
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 655
ubuntu@216.236.7.202: Permission denied (publickey,password).
REMOTE_SSH_EXIT=255
```

无 SSH agent，现有 `.ssh` 没有可用客户端私钥；没有进一步猜密码、修改 SSH 配置或尝试部署。SSH 未执行远端命令，无法读取远端 `/proc/<pid>/exe` 或部署路径的 SHA-256、systemd ExecStart、配置字段，也无法凭本次证据独立确认 xray 共存状态。

**版本核对结论：当前源码可精确复现今天本地已有的 x86_64 构建；该构建包含 decoy；香港 8080 正在提供与本地完全相同的 decoy 页面。尚不能证明远端正在运行的完整二进制就是该哈希，亦没有证据证明它不同。该项为“部分确认，运行中产物版本未确认”，不能写成完整一致性验收通过。**

## 执行约束、留存证据与最终判断

- 所有人工创建的临时配置、客户端、密钥、日志和新增构建输出均在 `/tmp/mygw-reverify/`；仓库已有构建产物未覆盖。
- **执行偏差：首次 `cargo test` 未显式设置 TMPDIR，进程默认 `/tmp`，现有测试会短暂在 `/tmp` 根下生成 `mygw-test-config-*`、`mygw-e2e-*`、`mygw-decoy-*`，随后按测试原逻辑删除。** 发现后显式设置 TMPDIR 复跑全部测试；没有修改测试源码。最终检查上述临时文件模式未发现残留。后续独立冒烟始终使用指定目录。这一偏差不影响协议失败结论，但不应隐去。
- 未更改生产配置、未部署、未修改/重启香港服务；远端只发送普通 GET 和一次认证失败的 SSH 尝试。
- `artifacts.log` 保存源码/配置/文档及产物哈希。最终重新计算 13 个源码、测试、依赖清单和示例文件的哈希，全部与核对时记录一致；`final-checks.json` 保存文件完整性、进程与端口结果。
- 主要原始证据：`step1.log`、`build.log`、`test.log`、`test-contained.log`、`parity.log`、`smoke.py`、`smoke.log`、`smoke-results.json`、`artifacts.log`、`build-x86.log`、`remote-http.headers`、`remote-http.body`、`remote-ssh.log`、`final-checks.json`。
- **最终结论：不通过。** 构建与现有 75 项测试通过；标准布局 Trojan、本报告列明的兼容性问题，以及尚未完成的运行中部署产物精确核对，使本轮完整重验不能判定通过。以上问题均未修复，符合只验证的任务范围。
