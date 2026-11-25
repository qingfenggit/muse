# mygw Rust XHTTP 实现与验证报告

日期：2026-11-25（UTC）。工作目录：`/data/service/codex/mygw`。

当前状态：实现及 Debug/Release Rust 测试通过；标准客户端矩阵 16/16 通过（本地 8 组＋Cloudflare Worker 反代 8 组）；正式 Cloudflare Tunnel 复测 8/8 通过（见新增一节）。分支 `xhttp` 已创建，本提交补上 Tunnel 验证。

## 实现方式

实现 Xray 原生 XHTTP **`packet-up`**：多个 POST 上传有序二进制分包，单个 GET 持续下载。
同一监听器支持 HTTP/1.1 和 HTTP/2 prior knowledge（h2c）；外部 HTTPS/TLS 由 Cloudflare
Tunnel 或 TLS 反向代理处理。服务端不伪造 WebSocket 或另外设计 HTTP 隧道协议。

协议依据是 Xray-core **v26.11.9 / 676eaf6** 的
`transport/internet/splithttp/{hub.go,config.go,upload_queue.go,client.go}`，实际互通客户端
为现有 `/tmp/xray` 的同版本 Linux ARM64 核心。读取了官方 GitHub release API 与上述
固定 tag 源码；没有替换既有 Xray 可执行文件。

请求与响应：

- `GET /xhttp/<session-id>` 立即返回下载响应头，在整个连接中持续发送原始字节。
- `POST /xhttp/<session-id>/<sequence>` 上传分包，序号从 `0` 开始，响应 `200`。
  支持 POST 先于 GET、HTTP/2 并发与乱序、协议首部跨包及协议头后粘连应用数据。
- 下载响应设置 `Content-Type: text/event-stream`、`Cache-Control: no-store, no-transform`、
  `X-Accel-Buffering: no`、`X-Padding`；没有固定 Content-Length，不加入 SSE 文本包装。
- VLESS/Trojan 的首部解析、认证与 `direct/http/socks5/proxyip` 出站拨号复用原有实现。
  未认证连接不会拨号目标；VLESS 返回 `[0, 0]`，Trojan 无额外协议响应头。
- 出站参数使用客户端 XHTTP path 的 query，例如
  `/xhttp?socks5=user%3Apass%40127.0.0.1%3A1080`；GET 与各 POST 的路由参数必须一致。
  优先级维持 `socks5 > proxyip > http > direct`。
- 排队分包按数量和全局字节数限制，不以序号差限制乱序窗口。下载取消、结束或双向流量
  空闲会清理会话；上传后未建立 GET 的会话最多保留 `min(30, session_timeout_secs)` 秒。

关键文件：

| 文件 | 内容 |
| --- | --- |
| `rust/src/xhttp.rs` | HTTP/1.1、HTTP/2 服务，会话管理、分包重组、双向流式转发与资源清理 |
| `rust/src/server.rs` | 保留 WS 路径；共享协议解析、迷惑页和完整出站连接，包括 CONNECT 预读缓存 |
| `rust/src/config.rs` | 可选 `xhttp` 配置、默认值、模式与资源参数校验 |
| `rust/src/main.rs` | 注册 XHTTP 模块 |
| `rust/Cargo.toml`、`rust/Cargo.lock` | Hyper HTTP/1.1、HTTP/2 和 body 依赖 |
| `rust/tests/xhttp.rs` | 真实监听器及 HTTP/1.1/HTTP/2 集成测试 |
| `rust/scripts/xhttp_e2e.py` | 真正的 Xray 客户端、四出站验证及独立 Cloudflare CDN + Worker 路径、正式命名 Tunnel 路径测试 |
| `rust/config.xhttp.example.json` | 独立 `127.0.0.1:18080` 服务端配置 |
| `rust/xray.xhttp.example.json` | VLESS + XHTTP + TLS/H2 客户端模板；Trojan 替换方式见 README |
| `rust/README.md` | 完整配置、协议范围、运行和复测说明 |

## 配置与原有功能

原 `config.example.json` 保持不变。新增 `"xhttp": {}` 才启用 XHTTP，未配置或为 `null`
时继续运行原 WS 服务。启用后同端口保留 `/ws`、普通 GET 迷惑页、迷惑页文件热更新，
不可读时回退内置 HTML。原有用户认证及出站参数解析保持共用。

默认值：`path=/xhttp`、`mode=packet-up`、`no_sse_header=false`、`max_post_bytes=1000000`、
`max_buffered_posts=30`、`max_buffered_bytes=67108864`、`max_sessions=256`、
`session_timeout_secs=120`。单 POST 读取最长 30 秒，最多同时读取 64 个上传；
上游写入和下行发送最长等待 10 秒。队列/会话上限返回 `429`，重复 GET、重复/过旧序号或
同会话路由冲突返回 `409`，过大 POST 返回 `413`。

当前支持 `packet-up`、默认 path session/sequence、POST body 数据与默认 padding。
明确不支持 `stream-up`、`stream-one`、HTTP/3 直入站、自定义 metadata/data placement、
UDP/XUDP、VLESS Vision 和 Mux。客户端应显式选择 `packet-up`，不能依赖 `auto`。
`no_sse_header` 对应 Xray 的 `noSSEHeader`，默认仍发送 SSE 响应头；它不能解决本次
quick tunnel 的持续流缓冲问题。默认与省略 SSE 头两条分支均有本地集成测试。

## Rust 测试证据

在开发机使用隔离回环监听器执行：

```bash
cargo test --manifest-path rust/Cargo.toml
cargo test --release --manifest-path rust/Cargo.toml
rustfmt --edition 2021 --check rust/src/xhttp.rs rust/tests/xhttp.rs
python3 -m py_compile rust/scripts/xhttp_e2e.py
/tmp/xray run -test -config rust/xray.xhttp.example.json
```

Debug 与 Release 各 **88 项通过，0 失败**：80 项单元测试、4 项原 WS e2e、4 项新增
XHTTP 集成测试。完整日志是 `XHTTP-EVIDENCE/cargo-test.log` 和
`XHTTP-EVIDENCE/cargo-test-release.log`。客户端模板校验结果 `Configuration OK`。

新增测试覆盖 HTTP/1.1 与 HTTP/2 混合上传/下载、VLESS/Trojan、跨分包首部、乱序上传、
错误凭据不拨号、过大载荷、非法序号、重复包/GET、路由冲突、全局排队字节上限、会话
额度、等待 GET 会话过期、取消释放、迷惑页热更新/回退，以及启用 XHTTP 时 WS 仍可传输。

## 标准客户端及 Cloudflare 最终复测

执行命令：

```bash
python3 rust/scripts/xhttp_e2e.py --binary rust/target/release/mygw --cloudflare --worker-zone ad.us.ci
```

最终结果（2026-11-25 04:41–04:43 UTC 执行完成）：16 组全部通过，0 失败——本地 8 组（VLESS/Trojan × direct/http/socks5/proxyip）与 Cloudflare 路径 8 组同矩阵。证据在 `XHTTP-EVIDENCE/standard-client-results.json`、
`standard-client-run.log`、`gateway.log` 及每个协议/出站对应的 Xray 日志。Cloudflare 8 组走的是橙云域名 + Worker 流式反向代理（见下文第 8 条），不是原生 CDN 源站链路，也不是正式 Tunnel。

每组都通过真实 SOCKS 入站 → Xray VLESS/Trojan → XHTTP → Rust mygw → 目标 HTTP 服务。
每组先在不关闭上游 TCP 连接的情况下完成两次持续双向 echo，再校验 3,263,000 字节上传
和 2,097,152 字节下载：

```text
upload SHA-256:   4bb876f1ad8e1b99dbad58a360af8ded741670929d0a25b3f7d4d5b1b762d926
download SHA-256: 91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938
```

HTTP CONNECT 与 SOCKS5 走独立的带用户名/密码测试代理，校验实际连接事件；proxyip
将目标 `127.0.0.2:<port>` 改写为仅监听 `127.0.0.1` 的测试服务。直连模式还通过
`https://api.ipify.org` 比较测试机与隧道内访问的公网出口。

## 正式 Cloudflare Tunnel 复测

执行命令（本地 8 组已于 04:41 通过，本次只跑 Tunnel 路）：

```bash
python3 rust/scripts/xhttp_e2e.py --binary rust/target/release/mygw --named-tunnel --tunnel-zone ad.us.ci --skip-local
```

执行时间：2026-11-25 05:40–05:41 UTC。**8 组全部通过，0 失败**（VLESS/Trojan × direct/http/socks5/proxyip），与本地、Worker 路使用同一校验：上传 3,263,000 字节 SHA-256 `4bb876f1ad8e1b99dbad58a360af8ded741670929d0a25b3f7d4d5b1b762d926`、下载 2,097,152 字节 SHA-256 `91d3beb88a9b2f778a6c44a1c53b63d3c79931845a9aef84b3fb414610bd1938` 一致，出口 IP `140.245.37.133` 对得上，每组在 EOF 前完成 2 次持续双向 echo。

- Tunnel：`mygw-xhttp-tunnel-de419efc723b`（id `eaf0a743-ea72-4729-9430-275e4b1649d8`），hostname `mygw-xhttp-tunnel-de419efc723b.ad.us.ci`，`config_src=cloudflare`，边缘 IP `172.67.132.243`、`104.21.5.43`，HTTP/2 TLS。
- SSE 探针：`GET` 返回 `HTTP/2 200`、`Content-Type: text/event-stream`，235 字节，见 `XHTTP-EVIDENCE/named-tunnel/sse-response-headers.txt`。正式 Tunnel 支持 SSE（官方文档的 SSE 限制只针对 quick tunnel）。
- 首趟因空 body 探针缺 SSE 头判 FAIL，未计入通过；证据移入 `XHTTP-EVIDENCE/named-tunnel/attempt-1-empty-body-probe/`，第二趟用有效 VLESS 首包重跑后 PASS。日志末尾 `TUNNEL-VERDICT: PASS`。
- 清理：connector 已停、DNS 记录 `c62096348288e75de68f814970e3489d` 已删、Tunnel 已删，`cleanup_errors` 为空。见 `XHTTP-EVIDENCE/named-tunnel/tunnel-cleanup.json`。
- 证据：`XHTTP-EVIDENCE/named-tunnel/standard-client-results.json`、`standard-client-run.log`、`gateway.log`、`cloudflared.log` 及每组 Xray 日志；脚本新增 `--named-tunnel` / `--tunnel-zone` 模式（`rust/scripts/xhttp_e2e.py` 的 `named_tunnel()`）。
- 说明：本节由验收方按证据补写。Codex 在写报告前因进程检查输出中出现 Tunnel connector 凭据而中止（该 Tunnel 已删，凭据随之失效；日志中 1 处已清掉）。API token 未轮换（用户决定），现只走环境变量、不再读凭据文件。

## 调试中发现并处理的问题

保留了失败尝试，未将它们算作通过：

1. quick tunnel 建立后 DNS 仍可能暂时返回 NXDOMAIN；开发机系统解析器的缓存会延长
   此现象。测试脚本现在等待 Cloudflare DoH 返回有效 A 记录，并将其仅写进本次 Xray
   `dns.hosts`，TLS SNI、HTTP Host 仍使用实际 Tunnel 域名；curl 探测用同一 A 记录与
   `--resolve`。没有修改系统 DNS。见 `attempt-1-dns/`、`attempt-3-dns-propagation/`。
2. DoH JSON 接口需要正确的 `Accept: application/dns-json`。已补齐请求头，见
   `attempt-2-doh-header/`。
3. 单独配置 Xray 的 UDP DNS 服务器会被默认代理出站捕获，产生不支持的 UDP 请求。
   已改为测试进程内的静态 DNS host 映射。见 `attempt-4-xray-dns-routing/`。
4. 初版以序号差限制窗口，Cloudflare 并发重排时会错误返回 `409`。已改成与 Xray 队列
   含义一致的待消费分包数量限制，并增加序号 42 提前到达的回归检查；最终脚本使用
   Xray 默认 `scMinPostsIntervalMs=30`，同时以 16 KiB 分包验证约 200 次 POST 的上传。
   旧失败记录在 `attempt-5-upload-pacing/`。
5. 增加持续 echo 与公网 TLS 测试后发现 quick tunnel 会等待 EOF，文件传输成功不能
   证明持续代理流可用；`no_sse_header=true` 也未解决。相关证据：
   `attempt-6-live-tls-timeout/`、`diagnose-live-stream/`、`diagnose-no-sse/`。
   官方文档也明确列出 quick tunnel 不支持 SSE：
   <https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/>。
6. 尝试创建独立正式 Tunnel 时，当前 Cloudflare token 的创建请求返回 `403 Authentication
   error`，未创建资源；见 `diagnose-named-tunnel-run.log`。2026-11-25 用户补加 `Account → Cloudflare Tunnel → Edit` 权限后复测通过（首趟缺 SSE 头 FAIL，第二趟 PASS），见「正式 Cloudflare Tunnel 复测」一节。
7. 为新随机子域名尝试标准 CDN `:2083` HTTPS 源站时返回 `522`，开发机本机仅临时
   放行 Cloudflare 官方 IPv4 来源仍不可达，说明主机规则之外还有网络访问限制。
   所有新 DNS 和 15 条带专属标记的临时防火墙规则已清理，见 `diagnose-cdn/cdn-cleanup.json`。
8. 香港机仅执行一次只读 `curl` 探测，确认开发机独立 `:18083` 公网端口可达。
   随后使用新橙云域名 + 新独立 Worker 的普通 HTTP 流式反向代理连接该测试端口。
   预验收已通过持续 echo、双向大文件和公网 TLS，见 `diagnose-worker/`；最终矩阵另行记录。

## GitHub 分支与提交状态

目标仓：`qingfenggit/muse`，分支 `xhttp`：<https://github.com/qingfenggit/muse/tree/xhttp>。

- `15008ff1`：XHTTP 实现与验证（本地 8 组＋Worker 反代 8 组）。
- `762a230b`：补填最终 16/16 矩阵结果。
- 本提交：补上正式 Tunnel 复测（8/8 通过）及验证脚本的 `--named-tunnel` 模式。

推送走 GitHub API（细粒度 token 只圈 muse 仓、Contents 读写，存于 custom.github 连接器，读不出原文，git 命令行推不了）。没有初始化本地 git 仓库，没有写 `main`，不合并进 `main`。

## 生产环境与遗留事项

测试网关、代理和 Xray 均为开发机独立实例。回环测试使用随机端口；最终 CDN 源站是
开发机 `0.0.0.0:18083`，用户和密码均为本次随机测试凭据。之前失败的独立 TLS `:2083`
探测实例和临时防火墙规则已清理。香港机仅执行以下一次只读外连探测：

```bash
curl -fsS --connect-timeout 5 --max-time 10 http://140.245.37.133:18083/
```

没有改动香港机文件、服务配置或生产进程，没有替换香港 `:8080` 的 mygw，也没有操作
生产 Xray 或已有 cloudflared。测试脚本只结束它自己创建的进程。所有试建的 quick
tunnel 均已关闭；正式 Tunnel（`mygw-xhttp-tunnel-de419efc723b`）已验证通过并清理完毕。

遗留事项：无。Worker 路与正式 Tunnel 路均已验证通过；Worker 路是橙云域名＋Worker 流式反代，不是原生 CDN 源站链路。默认 quick tunnel 路径在本次环境不合格（官方不支持 SSE）。
