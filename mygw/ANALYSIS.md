# EdgeTunnel 网关 `go/main.go` 分析

> 目标文件：`/data/service/codex/mygw/go/main.go`（625 行，单文件 `package main`，无 `go.mod`）。
> 依赖：`github.com/gorilla/websocket`、`golang.org/x/net/proxy`。整体是一个把 Cloudflare 终结 TLS 后的**明文 WebSocket** 流量，还原为 VLESS / Trojan 代理协议，再转发到上游的出站网关。

---

## 1. 整体架构与数据流

```
Cloudflare (TLS 终结)
      │  wss://  (明文 WS 到本进程)
      ▼
[http.Server]  Addr=listen, ReadHeaderTimeout=10s, IdleTimeout=120s
      │  路径校验 isPathAllowed -> parseProxyParams
      ▼
mainHandler
   ├─ 非 WS 的 GET         -> 回文案 "EdgeTunnel-Go Service Running. Please use WebSocket Transport."
   └─ WS upgrade (gorilla) -> handleConnection(wsConn, proxyCfg)
                                 │  bufio.Peek(1) 识别协议
                                 ├─ 0x00 -> handleVLESS
                                 └─ 其它 -> handleTrojan
                                       │  解析目标 host:port + 鉴权
                                       ▼
                                 doForward(target, reader, writer, proxyCfg)
                                       │  dialUpstream: direct / socks5 / http / proxyip
                                       ▼
                                 双向 io.Copy + KeepAlive(45s Ping)
```

关键数据流要点：

- **进程模型**：Go 的 `net/http` 为每个连接启动 goroutine；每个存活连接再派生 2 个转发 goroutine（上下行）+ 1 个 KeepAlive goroutine。
- **配置**：进程启动时一次性 `loadConfig`（默认 `config.json`，可用 `os.Args[1]` 覆盖），把用户列表预计算成 map。
- **每连接**：`bufio.Reader` 包裹 WS 适配层做**一次 1 字节 Peek** 用于协议判定——这是核心分发点。
- **转发方向**：`clientReader`（来自 WS，bufio）→ `destConn`（上游 socket）；`destConn` → `clientWriter`（WS 适配层的 Write，加锁串行）。
- **半关闭**：客户端方向 `io.Copy` 正常 EOF 时对上游 `CloseWrite()`，下行继续；否则 `closeAll()` 全量回收。

---

## 2. VLESS 协议（`handleVLESS`）

### 握手 / 结构
请求头（首字节 = `0x00` 已由 `handleConnection` 读出）：

| 字段 | 长度 | 说明 |
|---|---|---|
| Version | 1 | 通常 `0x00`，被留存用于回包 |
| UUID | 16 | 与配置 UUID 比对 |
| AddonsLen | 1 | 附加数据长度 |
| Addons | N | 直接跳过（不解析） |
| Cmd | 1 | 仅接受 `1`(TCP) |
| Port | 2 | **BigEndian** |
| AddrType | 1 | `1`=IPv4, `2`=域名, `3`=IPv6 |
| Address | 变长 | 见下 |

### 鉴权
- UUID 由 16 字节按 8-4-4-4-12 格式化成字符串：
  `fmt.Sprintf("%x-%x-%x-%x-%x", headBuf[1:5], headBuf[5:7], headBuf[7:9], headBuf[9:11], headBuf[11:17])`
- `isValidUser` 用 `strings.ToLower(id)` 在预计算集合中 O(1) 查找。
- 失败仅 `log.Printf`，然后 `return`，**不回任何数据**（直接断开）。

### 地址解析（`readAddress(reader, addrType, "vless")`）
- `1` IPv4：读 4 字节 `net.IP(...).String()`。
- `2` 域名：`readDomain`（1 字节长度 + 内容，校验 0x21..0x7E）。
- `3` IPv6：读 16 字节 → `net.IP(...).String()`。

### 响应
`writer.Write([]byte{headBuf[0], 0x00})` —— 即 `[version, 0x00]`，version echo 请��� version。

### 进入转发
`doForward(host:port, reader, writer, proxyCfg)`。

---

## 3. Trojan 协议（`handleTrojan`）

首字节不是 `0x00` 即进入此分支（Trojan 首字符是 hex 字符 `>` 0x20）。

### 握手 / 结构
| 字段 | 长度 | 说明 |
|---|---|---|
| Password Hash | 56 | hex(SHA224(password)) 的 ASCII，共 56 个字符 |
| CRLF | 2 | `\r\n`，读取后不验证 |
| Cmd | 1 | 仅接受 `1`(CONNECT) |
| Atyp | 1 | `1`=IPv4, `3`=域名, `4`=IPv6 |
| Dest Addr | 变长 | 见下 |
| Dest Port | 2 | **BigEndian** |
| CRLF | 2 | 结尾 `\r\n`，读取后不验证 |

### 鉴权
- `isValidTrojanUser(string(hashBuf))`：把 56 字节原样（含可能的非 hex）做 `strings.ToLower` 后查预计算 map，key 是 `hex.EncodeToString(sha256.Sum224(pwd))`（小写）。
- 失败仅打日志后断开。

### 地址解析（`readAddress(reader, atyp, "trojan")`）
- `1` IPv4（4 字节）
- `3` 域名（`readDomain`）
- `4` IPv6（16 字节）

---

## 4. 上游出站（`dialUpstream`）

超时统一 `10s`（dial）。切换依据来自 `parseProxyParams` 得到的 `ProxyParams{Type, Addr, User, Pass}`。

| Type | 行为 |
|---|---|
| `direct`（默认） | `net.DialTimeout("tcp", target, 10s)` |
| `socks5` | `proxy.SOCKS5("tcp", cfg.Addr, auth, forward)`；`cfg.User != ""` 时才带 `proxy.Auth{User,Pass}`；forward dialer Timeout 10s, KeepAlive 30s；再 `dialer.Dial("tcp", target)` |
| `proxyip` | `net.SplitHostPort(target)` 取 port，`net.DialTimeout("tcp", JoinHostPort(cfg.Addr, port), 10s)` —— **只替换 IP，保留目标端口** |
| `http` | `dialHTTPConnect(target, cfg, 10s)` |

### `dialHTTPConnect`
1. `net.DialTimeout("tcp", cfg.Addr, timeout)`。
2. 构造请求：
   ```
   CONNECT <target> HTTP/1.1\r\n
   Host: <target>
   [\r\nProxy-Authorization: Basic base64(user:pass)]   // 仅当 User != ""
   \r\n\r\n
   ```
3. `SetDeadline(now+timeout)`，写请求。
4. `bufio.Reader` 读状态行（`ReadString('\n')`），`SplitN(" ", 3)`，要求 `fields[1]` 以 `"2"` 开头，否则报错关闭。
5. 循环 `ReadString('\n')` 直到空行（读完响应头）。
6. `SetDeadline(零值)` 清除超时。
7. 返回 `connWithBuf{Conn: c, r: br}`：**Read 走 bufio**，避免隧道数据已进缓冲被丢弃；`CloseWrite` 透传 `*net.TCPConn.CloseWrite`。

---

## 5. URL 代理参数解析（`parseProxyParams` / `getParam`）

优先级：`socks5` > `proxyip` > `http`（`if/else if`）。

`getParam(path, query, key)`：
- 先看 **路径** 是否含 `"/"+key+"="`；若有，则 `strings.Split(path, key+"=")[1]` 再 `Split(...,"/")[0]` 取到下一个 `/` 之前的部分。
- 否则回退 `query.Get(key)`。

注意：路径分词用 `key+"="`（无前导 `/`）做分割，第一个匹配后的首段即为取值；`/socks5=user:pass@host` 形式路径也可解析。

`parseCreds(s)`：
- 含 `"://"`：`url.Parse` → 返回 `(u.Host, u.User.Username(), u.User.Password())`。失败则原样当 host。
- 否则按 `@` 切一次：`user:pass@host` → `(host, user, pass)`；仅当 `creds` 恰好含一个 `:` 才拆分，否则整体视作 host。
- 其它：整体视作 host，无凭据。

---

## 6. WebSocket 适配与保活（`WSConnAdapter`）

- `upgrader`：`CheckOrigin` 恒 true；Read/WriteBufferSize = 4096；`EnableCompression=false`（省 CPU + 降低特征）。
- **Read**（`WSConnAdapter.Read`）：
  - 惰性建立 `NextReader`；每次取新消息前 `SetReadDeadline(now + 120s)`（`wsTimeout`）。
  - 注册 `PongHandler`：收到 pong 时刷新读超时为 `now + 120s`。
  - 消息内 `Read` 得到 `io.EOF` 时置 `a.r=nil` 并 `continue`（循环读下一条，避免递归/栈溢出）。
- **Write**（`WSConnAdapter.Write`）：`wLock` 互斥串行；每次 `SetWriteDeadline(now+10s)`；`WriteMessage(BinaryMessage, p)`；返回 `len(p)`。
- **KeepAlive**：`time.Ticker(45s)`，`ctx.Done()` 退出；每 45s 加锁 `SetWriteDeadline(now+5s)` 发一个 `PingMessage`，失败即退出协程。
- Ping/Pong：gorilla 默认自动回 pong（由 `PongHandler` 刷新 deadline）；应用层只主动发 Ping。
- `doForward` 中：仅当 `clientWriter` 是 `*WSConnAdapter` 才启动 KeepAlive goroutine。

时间常量汇总：读超时 **120s**，Ping 周期 **45s**，Ping 写超时 **5s**，业务写超时 **10s**，上游 dial **10s**，HTTP header 超时 **10s**，Idle **120s**。

---

## 7. 安全细节

- **鉴权表预计算**：`loadConfig` 阶段把 VLESS UUID（`ToLower`）与 Trojan `SHA224` hex（小写）放进 `map[string]struct{}`，实现 O(1) 查表且不逐字节比较、不泄露匹配进度。
- **配置校验（启动即 `log.Fatalf` 退出）**：
  - VLESS UUID 必须 `len==36`（按 8-4-4-4-12 回查格式，长度不符等于无效凭据）。注意：**只校验长度 36，不校验各段 hex 位数与连字符位置**。
  - Trojan 密码不能为空（空密码会进鉴权表 = 开放后门）。
  - `listen` 不能为空（否则 `http.Server` 空 Addr 会静默绑 `:80`）。
- **日志脱敏 `sanitizeLog`**：`strings.Map` 丢弃 `<0x20` 与 `0x7f` 的字符，用于用户名/错误信息/WS 升级失败信息，防日志注入。
- **域名合法字符**：`readDomain` 校验每字节在 `0x21..0x7E`，拒绝控制字符/空格等高字节。
- **ws_path 边界检查 `isPathAllowed`**：`WSPath==""` 放行；否则要求 `HasPrefix(p, WSPath)` 且剩余部分为 `""` 或以 `/` 开头，防 `/wsfoo` 绕过。未通过直接 `http.Error(w, "Not Found", 404)`。
- **超时防御**：`ReadHeaderTimeout` 防慢速 header 攻击；不设 `Read/WriteTimeout` 以免误杀长连接。

---

## 8. Bug / 边界问题 / 与协议规范不一致处

1. **VLESS 域名字段长度取的是首字节，未按协议偏移**：VLESS 实际是 `[Version][UUID16][AddonsLen][Addons][Cmd][Port2][Atyp][Addr]`，代码结构正确；但 `readDomain` 只校验了字符范围，**未做长度上界/合法性（如总长 ≤255、含有 `.`/无空格）**，`0x21..0x7E` 允许 `!` `"` `#` 等非主机名字符。

2. **Trojan 的 `readAddress` atyp 分支不严谨**：`case 2` 仅在 `protocol=="vless"` 时返回，否则**落空到函数末尾**返回 `"未知地址类型"`；同理 `case 4` 仅对 trojan 有效。VLESS 若 atyp=4（某些实现允许）会被判为未知；Trojan atyp=2 也会失败。这与「vless: 1/2/3，trojan: 1/3/4」的枚举一致，但**当协议与 atyp 期望不符时报错信息统一为「未知地址类型」，掩盖了真实原因**。

3. **Trojan hash 大小写处理**：比对用 `ToLower(hash)`；配置侧生成的 hash 已是小写。若客户端发大写 hex，`ToLower` 后可命中——**行为上是宽松的**（规范通常要求小写），属于有意/无意的宽容，需在 Rust 保持一致。

4. **`getParam` 路径解析脆弱**：
   - `strings.Split(path, key+"=")` 对出现多次 `key=` 只取第一个，且 `Split(...,"/")[0]` 会截断含 `/` 的凭据（一般凭据无 `/`，但 IPv6 host 或 URL scheme `http://` 含 `/` 会被截断——实际上 `http://` 形式若放**路径**里，`getParam` 取到 `http://host` 后 `parseCreds` 能识别 `://`，但路径分词 `Split(path,"http=")[1]` 之后 `Split("/")[0]` 会先被按 `/` 截断成 `http:`… **即路径里的 `scheme://` 写法会先被 `/` 截断而失效**）。
   - 字段名与关键字未做 URL 解码，仅 `query.Get` 会解码；路径形式不解码。

5. **`parseCreds` 的 `@` 分支**：用 `strings.Split(s, "@")` 要求恰好 2 段；密码里含 `@` 或用户名/密码含 `:` 都会失败并退化。含 `://` 分支里 `u.User` 可能为 nil（无 userinfo）时 `u.User.Username()` 对 nil 是安全的（Go 中 `(*Userinfo).Username` 有 nil 保护），行为 OK。

6. **keepAlive 与写并发**：`KeepAlive` 用 `wLock` 串行 Ping，与数据写共用锁，正确；但**Ping 的写超时（5s）会覆写数据写的 deadline**，反之亦然——共用同一 conn 的 deadline，正常。

7. **`Read` 中每次新 reader 才重置 deadline**：若单条 WS 消息很大且持续有数据，120s 读超时只在取 reader 时设置、pong 时刷新；**应用层长期无 pong（如客户端不发 pong）时最终会超时断开**，符合预期。但若 auto-pong 由 gorilla 处理，读 deadline 也会被 pong 刷新，注意二者共享同一 goroutine 的读锁（gorilla 的读回调在 NextReader 内部）。

8. **半关闭不对称**：上行 `io.Copy` 出错时直接 `closeAll()`；只有**正常 EOF** 才 `CloseWrite`。下行 `io.Copy` 结束无条件 `closeAll()`（含正常结束）。这是设计选择，但**下行正常结束会立即关闭整个连接**，可能丢掉上行尚未 flush 的数据。

9. **`loadConfig` 的 VLESS UUID 校验过松**：仅 `len==36`，不校验 `^[0-9a-fA-F]{8}-...$` 模式；形如 `"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"` 合法，但 `"not-a-guid-at-all-but-36-chars-ok!"` 也会通过。规范要求 8-4-4-4-12，需注意 Rust 版若加严会导致**行为差异**（任务要求「UUID 必须为 36 字符 8-4-4-4-12 格式」，故 Rust 版会加严，见差异说明）。

10. **无 `go.mod`**：仓库文件里没有模块定义与依赖锁定，无法原样 `go build`（需要补 `go.mod`）。属于交付物完整性问题。

11. **`http` 代理的 `Proxy-Authorization` 仅在 `User != ""` 时添加**；`socks5` 同理（`User != ""` 才带 auth）。

12. **`upgrader.CheckOrigin` 恒 true**：无 Origin 校验（代理场景合理，但等于放弃 CSRF/浏览器侧防护，依赖 ws_path 保密）。

---

## 9. Rust 重建的行为对照清单（供第二阶段实现）

必须逐字节对齐的点：
- VLESS 响应 `[version, 0x00]`；version 取自请求首字节。
- Trojan 56 字节 hash + 两次 CRLF 的解析顺序；hash 比较 `ToLower`。
- 地址类型枚举：vless(1/2/3)、trojan(1/3/4)；非法/错配 → 断开并（可选）日志。
- cmd != 1 一律拒绝。
- 鉴权失败**不写任何字节**。
- `isPathAllowed` 边界匹配；失败 404。
- 非 WS GET 文案（服务名改 `EdgeTunnel-Rust`）。
- 超时：读 120s / Ping 45s / 写 10s / dial 10s / header 10s / idle 120s。
- 出站四种模式与参数解析优先级、`user:pass@host` 与 `scheme://user:pass@host` 两种写法。
- HTTP CONNECT 校验 `2xx` 状态行、读完 header、保留缓冲数据。
- 日志脱敏（去 `<0x20` 与 `0x7f`）。
