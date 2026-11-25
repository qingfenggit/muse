# mygw（EdgeTunnel Rust 重建）

`mygw` 是 Go 版 EdgeTunnel 的 Rust 功能对等重建：支持 WebSocket，以及可选的
Xray XHTTP `packet-up` 传输。两种传输均识别 **VLESS** 或 **Trojan** 协议，
复用鉴权、目标地址解析、上游拨号与双向转发。

## 构建

```bash
cargo build              # 调试构建
cargo build --release    # 发布构建，产物：./target/release/mygw
```

构建、运行零警告，测试通过：

```bash
cargo test               # 单元测试 + 端到端冒烟测试
cargo test --release     # 以 release 形态再跑一遍
```

## 配置

默认读取当前目录下的 `config.json`，也可通过命令行参数指定路径。
`config.example.json` 内容如下：

```json
{
  "listen": "0.0.0.0:8080",
  "users": {
    "vless": [
      "b831381d-6324-4d53-ad4f-8cda48b30811"
    ],
    "trojan": [
      "your-trojan-password"
    ]
  },
  "ws_path": "/ws"
}
```

字段说明：

- `listen`：服务监听的地址，`host:port` 形式，不能为空。
- `users.vless`：允许的 VLESS 用户 UUID 列表，每项须为合法的 8-4-4-4-12 UUID，十六进制字母不区分大小写。
- `users.trojan`：允许的 Trojan 密码列表，密码以**明文**写入配置，进程启动时
  在内存中转换为 SHA-224 十六进制摘要用于鉴权，配置文件中不存放摘要。
- `ws_path`：WebSocket 路径。允许该路径本身，或以其加 `/` 为前缀的子路径；
  未配置（空串）时任意路径均可发起 WebSocket 连接（启动时会打印警告）。

## 运行

```bash
./target/release/mygw config.json
```

不带参数时使用默认路径 `config.json`。

日志默认以 `info` 级别写入标准错误；可用 `RUST_LOG=debug` 查看更多连接细节，或用 `RUST_LOG=warn` 仅看警告和错误。

## 支持的协议

- 入站：**VLESS**、**Trojan** over WebSocket / XHTTP `packet-up`（TCP CONNECT）。
- 出站：`direct`（直连）、`http`（HTTP CONNECT）、`socks5`、`proxyip` 四种模式。
  通过 WebSocket 请求目标里的参数选择，优先级为 `socks5` > `proxyip` > `http`，
  均未提供时按 `direct` 处理；凭据支持 `user:pass@host` 与
  `scheme://user:pass@host` 两种写法。

## XHTTP（显式启用）

不配置 `xhttp` 或设置为 `null` 时，仍运行原有 WS 服务。新增 `"xhttp": {}` 即启用
默认的 `/xhttp`，同时保留同一监听端口上的 `/ws` 与迷惑页。
完整的隔离测试配置见 `config.xhttp.example.json`，默认绑定 `127.0.0.1:18080`。

```bash
cargo build --release
./target/release/mygw config.xhttp.example.json
```

服务端直接接受 HTTP/1.1 与 HTTP/2 prior knowledge（h2c），由 Cloudflare 或 TLS
反向代理终结外部 HTTPS。外部路径必须原样转发，下载响应不得缓存或缓冲。
本次验证的 Cloudflare 路径是专用橙云 DNS 域名 + 临时 Worker 的原始 HTTP 流式反向代理，
客户端到 Cloudflare 使用验证证书的 TLS/H2，Worker 到隔离测试源站使用 HTTP/1.1。
Worker 只转发请求和响应流，不解析或重写 XHTTP 数据。正式 Tunnel 未完成实测；
quick tunnel 实测可传输在 EOF 结束的 HTTP 文件，但持续小数据与 TLS 会话会缓冲超时，
因此没有把它算作通过。详细域名、完整拓扑及失败证据见 `../XHTTP-REPORT.md`。

协议对标 Xray-core v26.11.9 的 `transport/internet/splithttp`：

- `GET /xhttp/<session-id>`：持续下载，响应立即发送 `200`、`Content-Type: text/event-stream`、
  `Cache-Control: no-store, no-transform`、`X-Accel-Buffering: no`、`X-Padding`。
  响应体是原始协议字节，与 Xray 一致，不添加 SSE `data:` 包装。
- `POST /xhttp/<session-id>/<sequence>`：上传原始二进制分包；序号从 `0` 开始，按序重组。
  支持上传先于 GET、协议首部跨分包、乱序到达与持续双向传输；每个 POST 返回 `200`。
- VLESS 与 Trojan 鉴权成功后，使用同一套 `direct/http/socks5/proxyip` 拨号函数。
  VLESS 下载前缀为 `[0, 0]`；Trojan 不添加响应前缀。未认证流量不会拨号上游。
- 下载结束、客户端取消或双向流量空闲超时会释放会话；没有 GET 的上传最多保留
  `min(30, session_timeout_secs)` 秒。`packet-up` 不提供额外的自定义 EOF 分包。

当前仅支持 `packet-up`、默认 path 会话/序号、POST body 载荷及默认 padding 兼容。
客户端必须设置 `mode: "packet-up"`；不要使用 `auto`、`stream-up` 或 `stream-one`。
不支持 HTTP/3 直入站、自定义 session/sequence/data placement、UDP/XUDP、VLESS Vision
或 Mux。传输是 Xray 原生 XHTTP，不是自行定义的 HTTP 封装。

`xhttp` 的可配置字段如下；未知字段或无效模式会拒绝启动。

| 字段 | 默认值 | 含义 |
| --- | --- | --- |
| `path` | `/xhttp` | 绝对路径，尾 `/` 自动规范化；不包含 query、fragment 或转义 |
| `mode` | `packet-up` | 本版本唯一支持的模式 |
| `no_sse_header` | `false` | 省略 `text/event-stream` 响应头，对应 Xray 的 `noSSEHeader`；不能解决本次 quick tunnel 的缓冲限制 |
| `max_post_bytes` | `1000000` | 单个 POST 的上限；最大可配置 16 MiB |
| `max_buffered_posts` | `30` | 每个会话待消费分包数上限，按包数限制，不按序号差限制 |
| `max_buffered_bytes` | `67108864` | 所有会话排队载荷的总上限，至少为 `max_post_bytes` |
| `max_sessions` | `256` | 包含未完成认证及等待 GET 的会话数上限 |
| `session_timeout_secs` | `120` | 协议首部读取期限及已连接会话的双向空闲期限 |

读取 POST body 最多允许 30 秒，全局最多同时读取 64 个上传请求，下载发送及上游写入
最多等待 10 秒。过大载荷返回 `413`，重复/过旧的序号和重复 GET 返回
`409`，队列/会话/全局上传额度耗尽返回 `429`。

Xray VLESS 客户端模板见 `xray.xhttp.example.json`。将域名、UUID 和 TLS serverName
改为测试实例的实际值；若直连本地 HTTP 测试端口，则使用 `security: "none"` 并移除
`tlsSettings`。客户端 `scMaxEachPostBytes` 必须不大于服务端 `max_post_bytes`。

Trojan 客户端保留相同的 `streamSettings`，将 outbound 改为：

```json
{
  "protocol": "trojan",
  "settings": {
    "servers": [{
      "address": "xhttp.example.com",
      "port": 443,
      "password": "your-trojan-password"
    }]
  }
}
```

XHTTP 的出站选择放在客户端 `xhttpSettings.path` 的 query 中，例如
`/xhttp?socks5=user%3Apass%40127.0.0.1%3A1080`、
`/xhttp?http=127.0.0.1%3A3128` 或 `/xhttp?proxyip=203.0.113.10`。
服务端 `xhttp.path` 仍为 `/xhttp`。GET 与所有 POST 须使用相同的出站参数，
不同则返回 `409`。优先级及凭据解析与 WS 完全相同。未提供参数时使用直连。

## XHTTP 验证

```bash
cargo test
cargo test --release
python3 scripts/xhttp_e2e.py --binary target/release/mygw --xray /path/to/xray
python3 scripts/xhttp_e2e.py --binary target/release/mygw --xray /path/to/xray --cloudflare --worker-zone example.com
```

Rust 集成测试覆盖 HTTP/1.1、HTTP/2、VLESS/Trojan、跨包协议头、乱序、鉴权拒绝、
资源上限、会话清理、迷惑页热更新及 WS 共存。脚本使用真实 Xray 客户端，对两种协议与
四种出站分别传输 3,263,000 字节上传和 2,097,152 字节下载，并校验摘要；HTTP CONNECT
与 SOCKS5 测试代理会校验用户名密码并记录实际连接，proxyip 用不可直达的
`127.0.0.2` 目标验证改写。直连公网出口与测试机 `api.ipify.org` 结果比较。

`--cloudflare --worker-zone example.com` 使用环境变量 `CLOUDFLARE_API_TOKEN` 在指定的
已授权 zone 中创建新随机子域名、一个独立 Worker 和精确匹配该子域名的路由。
需要 DNS 与 Workers 的编辑权限。不会改已有 Worker 或已有域名路由；退出时删除自己
创建的 DNS、Worker 和路由，并保存清理记录。源站默认监听 `0.0.0.0:18083`，应预先确保
该测试端口可从公网访问；可通过 `--worker-origin-port` 和 `--origin-ip` 指定源站。

每组另做两次不等 EOF 的持续双向 echo，以发现被 HTTP 文件关闭掩盖的响应缓冲。
测试进程的 `dns.hosts` 独立固定 Cloudflare DoH 的解析结果；curl 探测使用相同结果与
`--resolve`。不修改系统 DNS，不操作现有 Xray 进程。脚本结束时清理测试子进程。
证据默认写在上级目录的 `XHTTP-EVIDENCE/`，可用 `--evidence` 指定独立目录。
`--skip-local`、`--protocols`、`--routes` 用于缩小复测范围，默认跑完整矩阵。

## 与 Go 版的已知差异

- 依赖 tungstenite 的自动 Pong 回包：收到 Ping 时由底层自动排队一个 Pong 并在
  后续写操作发出，业务层对 Ping 不做数据处理；收到 Pong 仅刷新读超时。
- WebSocket 侧没有 TCP 半关闭语义：客户端上行结束时只对上游写侧半关闭（发 FIN），
  下行继续，直到上游 EOF 才回收连接。
- 不校验 Origin：握手回调只做路径校验，对应 Go 版 `CheckOrigin` 恒返回 `true`。
- 可选配置 `decoy_page` 指向迷惑页 HTML 文件；每次普通 GET 都会重新读取文件，替换文件无需重启。未配置、文件缺失或不可读时返回内置的 `decoy.example.html`，而 Go 版固定返回说明文本。
