# mygw（EdgeTunnel Rust 重建）

`mygw` 是 Go 版 EdgeTunnel 的 Rust 功能对等重建：一个基于 WebSocket 的代理网关，
在配置的 HTTP 路径上完成 WebSocket 握手，随后按首帧内容识别 **VLESS** 或
**Trojan** 协议，完成鉴权、目标地址解析、上游拨号与双向转发。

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

- 入站：**VLESS**、**Trojan** over WebSocket。
- 出站：`direct`（直连）、`http`（HTTP CONNECT）、`socks5`、`proxyip` 四种模式。
  通过 WebSocket 请求目标里的参数选择，优先级为 `socks5` > `proxyip` > `http`，
  均未提供时按 `direct` 处理；凭据支持 `user:pass@host` 与
  `scheme://user:pass@host` 两种写法。

## 与 Go 版的已知差异

- 依赖 tungstenite 的自动 Pong 回包：收到 Ping 时由底层自动排队一个 Pong 并在
  后续写操作发出，业务层对 Ping 不做数据处理；收到 Pong 仅刷新读超时。
- WebSocket 侧没有 TCP 半关闭语义：客户端上行结束时只对上游写侧半关闭（发 FIN），
  下行继续，直到上游 EOF 才回收连接。
- 不校验 Origin：握手回调只做路径校验，对应 Go 版 `CheckOrigin` 恒返回 `true`。
- 可选配置 `decoy_page` 指向迷惑页 HTML 文件；每次普通 GET 都会重新读取文件，替换文件无需重启。未配置、文件缺失或不可读时返回内置的 `decoy.example.html`，而 Go 版固定返回说明文本。
