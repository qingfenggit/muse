//! WebSocket 服务：握手、协议分发、鉴权、上游拨号与双向转发。
//!
//! 本模块对应第 5–6 块：
//! 1. 在 `listen` 上接收连接；
//! 2. peek 请求头，区分普通 HTTP 请求与 WebSocket 升级；
//! 3. 用 `tokio-tungstenite` 完成握手并在回调里校验路径；
//! 4. 跨 WebSocket 数据消息读取协议首部，按首字节分发 VLESS / Trojan 并鉴权；
//! 5. 解析目标地址后按代理参数拨号上游；
//! 6. 首帧头之后粘着的剩余字节先写入上游，再进入双向转发（本块实现 `forward`）。
//!
//! 与 Go 版 doForward 的已知差异：
//! - tungstenite 在收到 Ping 时会自动排队一个 Pong 回应，并由后续写操作发出，
//!   因此收到 Ping 时不做数据处理；收到 Pong 仅刷新读超时。
//! - WebSocket 没有 TCP 半关闭语义，故“半关闭”只作用于上游写侧（发 FIN）；
//!   上行结束后下行继续，直到上游 EOF 才回收连接。

use std::borrow::Cow;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{
    split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, ReadHalf,
    WriteHalf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::{timeout, MissedTickBehavior};
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::address::{read_address, AddressError, Protocol, TargetAddress};
use crate::auth::{is_valid_uuid, trojan_auth_ok, vless_auth_ok};
use crate::config::Config;
use crate::proxy::{decode_url_component, parse_proxy_params, ProxyParams, ProxyType};
use crate::upstream::{dial_http_connect, dial_upstream};

/// 读取请求头的最长时间。
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// 请求头最大字节数：超过仍未出现空行则关闭连接。
const MAX_HEADER_BYTES: usize = 8 * 1024;
/// 读取协议首部的最长时间。
const PROTOCOL_HEADER_TIMEOUT: Duration = Duration::from_secs(120);
/// 写入响应的最长时间。
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// 连接空闲的最长时间（同时作为单次读超时）。
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// 向客户端发送保活 Ping 的间隔。
const PING_PERIOD: Duration = Duration::from_secs(45);
/// 发送保活 Ping 的最长时间。
const PING_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

const DOWNLINK_BUFFER_SIZE: usize = 64 * 1024;
const WS_READ_BUFFER_SIZE: usize = 4 * 1024;
pub(crate) const DEFAULT_DECOY: &str = include_str!("../decoy.example.html");

/// 转发的可调超时参数。生产使用 `Default`（Ping 45s / 空闲 120s），
/// 测试可注入更短的值，从而在不改生产默认值的前提下验证保活与空闲断开。
#[derive(Debug, Clone, Copy)]
struct ForwardOptions {
    /// 向客户端发送保活 Ping 的间隔。
    ping_period: Duration,
    /// 任一方向无收发的空闲超时，也是单次读超时。
    idle_timeout: Duration,
}

impl Default for ForwardOptions {
    fn default() -> Self {
        ForwardOptions {
            ping_period: PING_PERIOD,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// 上游连接。
///
/// HTTP CONNECT 模式保留 `BufReader`，以便保留握手期间可能已读入缓冲区的隧道数据；
/// 其余模式直接持有 `TcpStream`。两种形态都供第 6 块消费。
pub(crate) enum UpstreamConn {
    Plain(TcpStream),
    Buffered(BufReader<TcpStream>),
}

// 统一读取：Plain 走 TcpStream，Buffered 走 BufReader（会先吐出握手期间
// 已读入内部缓冲的隧道数据），保证 HTTP CONNECT 形态不丢数据。
impl AsyncRead for UpstreamConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamConn::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            UpstreamConn::Buffered(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

// 统一写入：两种形态都写到同一个 TcpStream。`poll_shutdown` 实现半关闭，
// 对 Buffered 而言经由 BufReader 转发到底层 TcpStream，等价于对
// `BufReader::get_ref()` 调用 `shutdown(Shutdown::Write)`，只关闭写方向。
impl AsyncWrite for UpstreamConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            UpstreamConn::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            UpstreamConn::Buffered(reader) => Pin::new(reader).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamConn::Plain(stream) => Pin::new(stream).poll_flush(cx),
            UpstreamConn::Buffered(reader) => Pin::new(reader).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            UpstreamConn::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            UpstreamConn::Buffered(reader) => Pin::new(reader).poll_shutdown(cx),
        }
    }
}

/// 启动服务：绑定 `config.listen` 并进入 accept 循环。
pub async fn serve(
    config: Config,
    vless_users: HashSet<String>,
    trojan_users: HashSet<String>,
) -> io::Result<()> {
    let listener = TcpListener::bind(&config.listen).await?;
    log::info!("listening addr={}", listener.local_addr()?);
    if config.xhttp.is_some() {
        return crate::xhttp::serve(listener, config, vless_users, trojan_users).await;
    }
    serve_listener(listener, config.ws_path, config.decoy_page, vless_users, trojan_users).await
}

pub(crate) async fn is_websocket_request(stream: &TcpStream) -> io::Result<bool> {
    let head = peek_request_head(stream)
        .await
        .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
    Ok(parse_request_head(&head).is_some_and(|head| head.upgrade_websocket))
}

pub(crate) async fn handle_websocket(
    stream: TcpStream,
    peer: SocketAddr,
    config: &Config,
    vless_users: &HashSet<String>,
    trojan_users: &HashSet<String>,
) {
    let reason = handle_conn(
        stream,
        peer,
        &config.ws_path,
        &config.decoy_page,
        vless_users,
        trojan_users,
        ForwardOptions::default(),
    )
    .await;
    log::info!("peer={peer} disconnected reason={reason}");
}

/// accept 循环实现。独立成函数便于测试直接注入已绑定的监听器。
async fn serve_listener(
    listener: TcpListener,
    ws_path: String,
    decoy_page: Option<String>,
    vless_users: HashSet<String>,
    trojan_users: HashSet<String>,
) -> io::Result<()> {
    serve_listener_with(
        listener,
        ws_path, decoy_page,
        vless_users,
        trojan_users,
        ForwardOptions::default(),
    )
    .await
}

/// 带可注入转发超时参数的 accept 循环：生产走 `ForwardOptions::default()`，
/// 测试可注入更短的 Ping/空闲参数来验证保活与空闲断开。
async fn serve_listener_with(
    listener: TcpListener,
    ws_path: String,
    decoy_page: Option<String>,
    vless_users: HashSet<String>,
    trojan_users: HashSet<String>,
    forward_options: ForwardOptions,
) -> io::Result<()> {
    let ws_path = Arc::new(ws_path);
    let decoy_page = Arc::new(decoy_page);
    let vless_users = Arc::new(vless_users);
    let trojan_users = Arc::new(trojan_users);

    loop {
        let (stream, peer) = listener.accept().await?;
        if let Err(err) = stream.set_nodelay(true) {
            log::warn!("peer={peer} TCP_NODELAY failed kind={:?}", err.kind());
        }
        let ws_path = Arc::clone(&ws_path);
        let decoy_page = Arc::clone(&decoy_page);
        let vless_users = Arc::clone(&vless_users);
        let trojan_users = Arc::clone(&trojan_users);
        tokio::spawn(async move {
            log::info!("peer={peer} connected");
            let reason = handle_conn(
                stream,
                peer,
                ws_path.as_str(),
                &decoy_page,
                &vless_users,
                &trojan_users,
                forward_options,
            )
            .await;
            log::info!("peer={peer} disconnected reason={reason}");
        });
    }
}

/// 处理单个连接：peek 请求头 →（可选）握手 → 协议分发 → 拨号 → 双向转发。
async fn handle_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    ws_path: &str,
    decoy_page: &Option<String>,
    vless_users: &HashSet<String>,
    trojan_users: &HashSet<String>,
    forward_options: ForwardOptions,
) -> &'static str {
    // 先只 peek 不消费，便于握手阶段重新读取同一批字节。
    let head_bytes = match peek_request_head(&stream).await {
        Ok(bytes) => bytes,
        Err(reason) => return reason,
    };
    let head = match parse_request_head(&head_bytes) {
        Some(head) => head,
        None => return "invalid HTTP request head",
    };

    // 非 WebSocket 升级请求：GET 回说明页，其余方法直接关闭。
    if head.method != "GET" || !head.upgrade_websocket {
        let reason = if head.method == "GET" {
            let body = match decoy_page {
                Some(path) => match tokio::fs::read(path).await {
                    Ok(body) => Cow::Owned(body),
                    Err(err) => {
                        log::debug!("peer={peer} using embedded decoy kind={:?}", err.kind());
                        Cow::Borrowed(DEFAULT_DECOY.as_bytes())
                    }
                },
                None => Cow::Borrowed(DEFAULT_DECOY.as_bytes()),
            };
            let header = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n", body.len());
            match timeout(WRITE_TIMEOUT, async {
                stream.write_all(header.as_bytes()).await?;
                stream.write_all(&body).await
            }).await {
                Ok(Ok(())) => "decoy response complete",
                Ok(Err(_)) => "decoy response write failed",
                Err(_) => "decoy response write timed out",
            }
        } else {
            "non-GET HTTP request"
        };
        // 消费掉已 peek 但未读走的请求字节；带着未读数据关闭会触发 RST，
        // 客户端将拿不到上面写出的响应。
        drain_request(&mut stream, head_bytes.len()).await;
        return reason;
    }

    // 从请求目标（path + query）解析上游代理参数，供拨号使用。
    let Some(path) = decode_url_component(&head.path, false) else {
        return "invalid WebSocket request path";
    };
    let params = parse_proxy_params(&path, &head.query);

    // WebSocket 握手，回调中做路径校验，不通过则返回 404。
    // 不校验 Origin（对应 Go 版 CheckOrigin 恒返回 true），任意来源均可连接。
    let ws = {
        let ws_path = ws_path.to_string();
        let callback = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            if decode_url_component(req.uri().path(), false)
                .is_some_and(|path| is_path_allowed(&ws_path, &path))
            {
                Ok(resp)
            } else {
                Err(http::response::Builder::new()
                    .status(404)
                    .body(None)
                    .expect("构造 404 响应失败"))
            }
        };
        let config = WebSocketConfig::default().read_buffer_size(WS_READ_BUFFER_SIZE);
        match accept_hdr_async_with_config(stream, callback, Some(config)).await {
            Ok(ws) => ws,
            Err(_) => return "WebSocket handshake failed",
        }
    };
    let mut ws = ws;

    let (version, target, data, header_len) = match timeout(
        PROTOCOL_HEADER_TIMEOUT,
        read_protocol_header(&mut ws, peer, vless_users, trojan_users),
    )
    .await {
        Ok(Ok(header)) => header,
        Ok(Err(reason)) => return reason,
        Err(_) => return "protocol header timed out",
    };
    let protocol = if version.is_some() {
        Protocol::Vless
    } else {
        Protocol::Trojan
    };
    log::info!(
        "peer={peer} protocol={protocol} auth=ok target={} route={:?}",
        target_for_log(&target),
        params.proxy_type
    );
    if let Some(version) = version {
        let reply = Message::binary(vec![version, 0x00]);
        if !matches!(timeout(WRITE_TIMEOUT, ws.send(reply)).await, Ok(Ok(()))) {
            log::debug!("peer={peer} VLESS response write failed");
        }
    }
    let head_rest = &data[header_len..];

    // 拨号上游；失败直接关闭 WebSocket。
    let mut upstream = match dial_upstream_conn(&params, &target).await {
        Ok(conn) => conn,
        Err(err) => {
            log::warn!(
                "peer={peer} upstream dial failed target={} route={:?} kind={:?}",
                target_for_log(&target),
                params.proxy_type,
                err.kind()
            );
            return "upstream dial failed";
        }
    };

    // 转发开始前，先把首帧头之后的剩余数据写入上游（无剩余则跳过）。
    if !head_rest.is_empty() {
        match timeout(WRITE_TIMEOUT, upstream.write_all(head_rest)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return "initial upstream write failed",
            Err(_) => return "initial upstream write timed out",
        }
    }

    forward(ws, upstream, forward_options, head_rest.len(), peer).await
}

pub(crate) fn target_for_log(target: &TargetAddress) -> String {
    match target {
        TargetAddress::Domain { domain, port } if !domain.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')
        }) => format!("<redacted>:{port}"),
        _ => target.to_string(),
    }
}

async fn read_protocol_header(
    ws: &mut WebSocketStream<TcpStream>,
    peer: SocketAddr,
    vless_users: &HashSet<String>,
    trojan_users: &HashSet<String>,
) -> Result<(Option<u8>, TargetAddress, Vec<u8>, usize), &'static str> {
    let mut data = Vec::new();
    loop {
        let chunk = match ws.next().await {
            Some(Ok(Message::Binary(bytes))) => bytes,
            Some(Ok(Message::Text(text))) => text.into(),
            Some(Ok(Message::Ping(_))) => {
                if !matches!(timeout(WRITE_TIMEOUT, ws.flush()).await, Ok(Ok(()))) {
                    return Err("protocol header Pong write failed");
                }
                continue;
            }
            Some(Ok(Message::Close(_))) | None => {
                return Err("client closed before protocol header");
            }
            Some(Err(_)) => return Err("WebSocket read failed before protocol header"),
            _ => continue,
        };
        if chunk.is_empty() {
            continue;
        }
        data.extend_from_slice(&chunk);
        let protocol = if data[0] == 0 {
            Protocol::Vless
        } else {
            Protocol::Trojan
        };
        let parsed = parse_protocol_header(&data, vless_users, trojan_users);
        match parsed {
            Ok((version, target, len)) => return Ok((version, target, data, len)),
            Err(HeaderError::Incomplete) => continue,
            Err(HeaderError::Auth) => {
                log::info!("peer={peer} protocol={protocol} auth=failed");
                return Err("authentication failed");
            }
            Err(HeaderError::Invalid) => {
                log::info!("peer={peer} protocol={protocol} auth=ok header=invalid");
                return Err("invalid protocol header");
            }
        }
    }
}

/// 按代理类型拨号上游。HTTP CONNECT 保留 `BufReader`。
pub(crate) async fn dial_upstream_conn(params: &ProxyParams, target: &TargetAddress) -> io::Result<UpstreamConn> {
    match params.proxy_type {
        ProxyType::Http => {
            let reader = dial_http_connect(
                &params.addr,
                &target.to_string(),
                &params.user,
                &params.pass,
            )
            .await?;
            Ok(UpstreamConn::Buffered(reader))
        }
        _ => {
            let stream = dial_upstream(params, target).await?;
            Ok(UpstreamConn::Plain(stream))
        }
    }
}

/// WebSocket 写的共享句柄：数据帧（下行）与保活 Ping 共用同一把写锁，
/// 对应 Go 版的 wLock，保证写串行。
type SharedSink = Arc<Mutex<SplitSink<WebSocketStream<TcpStream>, Message>>>;

/// 双向转发（对应 Go 版 doForward）。
///
/// 上行与下行各跑一个任务，另有第三个任务按 `ping_period` 发送保活 Ping。
/// 任一方向空闲超时、读写错误或下行读到上游 EOF 时，整体关闭两端；上行
/// 读到 Close/流结束则视为客户端 EOF，只对上游做半关闭（发送 FIN），下行
/// 继续运行直到上游 EOF 再一并回收。
async fn forward(
    ws: WebSocketStream<TcpStream>,
    upstream: UpstreamConn,
    opts: ForwardOptions,
    initial_uplink: usize,
    peer: SocketAddr,
) -> &'static str {
    let (sink, stream) = ws.split();
    let sink: SharedSink = Arc::new(Mutex::new(sink));
    // 复用 UpstreamConn 的 AsyncRead/AsyncWrite：Buffered 形态读到的是
    // BufReader（先吐缓冲再读 socket），半关闭经由它在写侧发 FIN。
    let (up_read, up_write) = split(upstream);

    let uplink_bytes = Arc::new(AtomicU64::new(initial_uplink as u64));
    let downlink_bytes = Arc::new(AtomicU64::new(0));
    let mut tasks = JoinSet::new();
    tasks.spawn(uplink_task(
        stream,
        up_write,
        opts.idle_timeout,
        Arc::clone(&uplink_bytes),
    ));
    tasks.spawn(downlink_task(
        up_read,
        Arc::clone(&sink),
        opts.idle_timeout,
        Arc::clone(&downlink_bytes),
    ));
    tasks.spawn(ping_task(Arc::clone(&sink), opts.ping_period));

    let reason = loop {
        match tasks.join_next().await {
            Some(Ok(None)) => log::debug!("peer={peer} client EOF; upstream write half closed"),
            Some(Ok(Some(reason))) => break reason,
            Some(Err(_)) => break "forwarding task failed",
            None => break "forwarding complete",
        }
    };

    // 停止其余任务后独占写锁，尽力发送 Close 帧再释放，连接资源随作用域回收。
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let mut guard = sink.lock().await;
    let _ = timeout(WRITE_TIMEOUT, guard.send(Message::Close(None))).await;
    log::info!(
        "peer={peer} uplink_bytes={} downlink_bytes={}",
        uplink_bytes.load(Ordering::Relaxed),
        downlink_bytes.load(Ordering::Relaxed)
    );
    reason
}

/// 上行任务：客户端 EOF 时半关闭上游，不结束下行；其他错误返回断开原因。
async fn uplink_task(
    mut ws_stream: SplitStream<WebSocketStream<TcpStream>>,
    mut upstream: WriteHalf<UpstreamConn>,
    idle_timeout: Duration,
    bytes: Arc<AtomicU64>,
) -> Option<&'static str> {
    loop {
        match timeout(idle_timeout, ws_stream.next()).await {
            Err(_) => return Some("uplink idle timeout"),
            Ok(Some(Err(_))) => return Some("WebSocket read failed"),
            Ok(None) | Ok(Some(Ok(Message::Close(_)))) => {
                let _ = upstream.shutdown().await;
                return None;
            }
            Ok(Some(Ok(Message::Binary(payload)))) => {
                match timeout(WRITE_TIMEOUT, upstream.write_all(&payload)).await {
                    Ok(Ok(())) => {
                        bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                    }
                    Ok(Err(_)) => return Some("upstream write failed"),
                    Err(_) => return Some("upstream write timed out"),
                }
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// 下行任务：每次上游读取结果对应一帧 WS Binary。
async fn downlink_task(
    mut upstream: ReadHalf<UpstreamConn>,
    sink: SharedSink,
    idle_timeout: Duration,
    bytes: Arc<AtomicU64>,
) -> Option<&'static str> {
    let mut buf = BytesMut::with_capacity(DOWNLINK_BUFFER_SIZE);
    loop {
        buf.reserve(DOWNLINK_BUFFER_SIZE);
        let mut read_buf = (&mut buf).limit(DOWNLINK_BUFFER_SIZE);
        let len = match timeout(idle_timeout, upstream.read_buf(&mut read_buf)).await {
            Err(_) => return Some("downlink idle timeout"),
            Ok(Ok(0)) => return Some("upstream EOF"),
            Ok(Err(_)) => return Some("upstream read failed"),
            Ok(Ok(len)) => len,
        };
        let frame = Message::Binary(buf.split().freeze());
        let mut guard = sink.lock().await;
        match timeout(WRITE_TIMEOUT, guard.send(frame)).await {
            Ok(Ok(())) => {
                bytes.fetch_add(len as u64, Ordering::Relaxed);
            }
            Ok(Err(_)) => return Some("WebSocket write failed"),
            Err(_) => return Some("WebSocket write timed out"),
        }
    }
}

/// 保活任务：每 `ping_period` 发一个空 Ping，写超时 5 秒。
async fn ping_task(sink: SharedSink, ping_period: Duration) -> Option<&'static str> {
    let mut interval = tokio::time::interval(ping_period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval.tick().await; // 丢弃 interval 立即返回的第一次 tick
    loop {
        interval.tick().await;
        let mut guard = sink.lock().await;
        match timeout(PING_WRITE_TIMEOUT, guard.send(Message::Ping(Bytes::new()))).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Some("WebSocket Ping write failed"),
            Err(_) => return Some("WebSocket Ping write timed out"),
        }
    }
}

/// 读走 `len` 字节的已 peek 请求数据，避免关闭时触发 RST。
async fn drain_request(stream: &mut TcpStream, len: usize) {
    let mut remaining = len;
    let mut scratch = [0u8; 1024];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        match timeout(WRITE_TIMEOUT, stream.read(&mut scratch[..want])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => remaining -= n,
        }
    }
}

/// 路径校验：`ws_path` 为空时任意路径放行；否则精确匹配，或以 `ws_path + "/"` 为前缀。
pub fn is_path_allowed(ws_path: &str, req_path: &str) -> bool {
    if ws_path.is_empty() {
        return true;
    }
    req_path == ws_path || req_path.starts_with(&format!("{}/", ws_path))
}

/// 循环 peek 直到出现 `\r\n\r\n`，返回包含结束标记在内的字节。
///
/// 超过 `HEADER_TIMEOUT`、超过 `MAX_HEADER_BYTES` 或对端关闭都返回 `None`。
async fn peek_request_head(stream: &TcpStream) -> Result<Vec<u8>, &'static str> {
    let mut buf = vec![0u8; MAX_HEADER_BYTES];
    let deadline = Instant::now() + HEADER_TIMEOUT;
    let mut last = 0usize;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("HTTP request head timed out");
        }
        // peek 会立即返回已缓冲的全部数据；没有新数据时稍等，避免忙等。
        let n = match timeout(remaining, stream.peek(&mut buf)).await {
            Ok(Ok(0)) => return Err("client closed before HTTP request head"),
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err("HTTP request head read failed"),
            Err(_) => return Err("HTTP request head timed out"),
        };

        if find_header_end(&buf[..n]).is_some() {
            return Ok(buf[..n].to_vec());
        }
        if n >= MAX_HEADER_BYTES {
            return Err("HTTP request head too large");
        }
        if n == last {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        last = n;
    }
}

/// 查找 `\r\n\r\n` 的起始下标。
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 解析出的请求行与关键头。
struct RequestHead {
    method: String,
    path: String,
    query: String,
    upgrade_websocket: bool,
}

/// 解析请求行与请求头，只处理到第一个空行为止。
fn parse_request_head(buf: &[u8]) -> Option<RequestHead> {
    let end = find_header_end(buf)? + 4;
    let text = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = text.split("\r\n");

    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut upgrade_websocket = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("upgrade")
                && value.trim().eq_ignore_ascii_case("websocket")
            {
                upgrade_websocket = true;
            }
        }
    }

    Some(RequestHead {
        method,
        path,
        query,
        upgrade_websocket,
    })
}

#[derive(Debug)]
pub(crate) enum HeaderError {
    Incomplete,
    Auth,
    Invalid,
}

pub(crate) fn parse_protocol_header(
    data: &[u8],
    vless_users: &HashSet<String>,
    trojan_users: &HashSet<String>,
) -> Result<(Option<u8>, TargetAddress, usize), HeaderError> {
    match data.first() {
        Some(0) => parse_vless(data, vless_users)
            .map(|(version, target, length)| (Some(version), target, length)),
        Some(_) => parse_trojan(data, trojan_users)
            .map(|(target, length)| (None, target, length)),
        None => Err(HeaderError::Incomplete),
    }
}

impl From<AddressError> for HeaderError {
    fn from(error: AddressError) -> Self {
        match error {
            AddressError::Truncated { .. } => Self::Incomplete,
            _ => Self::Invalid,
        }
    }
}

/// 解析 VLESS 头并鉴权，成功返回 `(version, 目标地址, 头长)`。
///
/// 头格式：`[version(1) uuid(16) addon_len(1) addon(n) cmd(1) port(2) atyp(1) addr...]`。
/// 头长 = 1 + 16 + 1 + addon_len + 1 + 2 + 1 + 地址字段长；地址字段长取自
/// `read_address` 返回的 consumed，不硬算。
fn parse_vless(
    data: &[u8],
    users: &HashSet<String>,
) -> Result<(u8, TargetAddress, usize), HeaderError> {
    let header_min = 1 + 16 + 1;
    if data.len() < header_min {
        return Err(HeaderError::Incomplete);
    }

    let version = data[0];
    let mut uuid_bytes = [0; 16];
    uuid_bytes.copy_from_slice(&data[1..17]);
    let uuid = Uuid::from_bytes(uuid_bytes).to_string();
    if !is_valid_uuid(&uuid) || !vless_auth_ok(&uuid, users) {
        return Err(HeaderError::Auth);
    }

    let addon_len = data[17] as usize;
    let idx = header_min + addon_len;

    let cmd = *data.get(idx).ok_or(HeaderError::Incomplete)?;
    if cmd != 1 {
        return Err(HeaderError::Invalid);
    }
    let addr_idx = idx + 4;
    if data.len() < addr_idx {
        return Err(HeaderError::Incomplete);
    }
    let port = u16::from_be_bytes([data[idx + 1], data[idx + 2]]);
    let atyp = data[idx + 3];
    let (host, consumed) = read_address(&data[addr_idx..], atyp, Protocol::Vless)?;
    Ok((version, TargetAddress::new(host, port), addr_idx + consumed))
}

/// 解析 Trojan 头并鉴权，成功返回 `(目标地址, 头长)`。
///
/// 头格式：`[hash(56) CRLF cmd(1) atyp(1) addr... port(2) CRLF]`。
fn parse_trojan(data: &[u8], users: &HashSet<String>) -> Result<(TargetAddress, usize), HeaderError> {
    let header_min = 56 + 2 + 1 + 1;
    if data.len() < header_min {
        return Err(HeaderError::Incomplete);
    }

    if !trojan_auth_ok(data, users) {
        return Err(HeaderError::Auth);
    }

    let cmd = data[58];
    if cmd != 1 {
        return Err(HeaderError::Invalid);
    }
    let atyp = data[59];
    let (host, consumed) = read_address(&data[header_min..], atyp, Protocol::Trojan)?;
    let port_idx = header_min + consumed;
    // 结尾 CRLF 计入头长；不强制校验其内容，保持与旧解析一致的宽松度。
    let header_len = port_idx + 2 + 2;
    if data.len() < header_len {
        return Err(HeaderError::Incomplete);
    }
    let port = u16::from_be_bytes([data[port_idx], data[port_idx + 1]]);
    Ok((TargetAddress::new(host, port), header_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;
    use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

    type ClientWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

    const VLESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    async fn spawn_server(
        ws_path: &str,
        decoy_page: Option<String>,
        vless: HashSet<String>,
        trojan: HashSet<String>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_path = ws_path.to_string();
        tokio::spawn(async move {
            let _ = serve_listener(listener, ws_path, decoy_page, vless, trojan).await;
        });
        addr
    }

    /// 启动一个只接受一个连接、随后回显数据的本地服务，并返回接受信号。
    async fn spawn_echo() -> (SocketAddr, oneshot::Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = tx.send(());
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
        (addr, rx)
    }

    /// 用可注入的转发超时参数启动服务（生产默认值见 `ForwardOptions::default`）。
    async fn spawn_server_opts(
        ws_path: &str,
        decoy_page: Option<String>,
        vless: HashSet<String>,
        trojan: HashSet<String>,
        opts: ForwardOptions,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_path = ws_path.to_string();
        tokio::spawn(async move {
            let _ = serve_listener_with(listener, ws_path, decoy_page, vless, trojan, opts).await;
        });
        addr
    }

    /// 只接受一个连接、回显数据，并在读到 EOF 时把收到过的全部字节回传。
    async fn spawn_recording_echo() -> (
        SocketAddr,
        oneshot::Receiver<()>,
        oneshot::Receiver<Vec<u8>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accept_tx, accept_rx) = oneshot::channel();
        let (eof_tx, eof_rx) = oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = accept_tx.send(());
                let mut received = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            received.extend_from_slice(&buf[..n]);
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = eof_tx.send(received);
            }
        });
        (addr, accept_rx, eof_rx)
    }

    /// 只接受一个连接，随后主动把 `payload` 写给对端（用于下行测试）。
    async fn spawn_push(payload: &'static [u8]) -> (SocketAddr, oneshot::Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = tx.send(());
                let _ = sock.write_all(payload).await;
                // 稍等片刻再关闭，让下行有机会把数据送出去。
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        (addr, rx)
    }

    /// 读到下一个 Binary 帧（跳过 Ping/Pong 等控制帧；遇关闭则失败）。
    async fn next_binary(ws: &mut ClientWs) -> Vec<u8> {
        loop {
            match timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("等待 Binary 帧超时")
                .expect("连接提前关闭")
                .expect("WebSocket 出错")
            {
                Message::Binary(data) => return data.to_vec(),
                Message::Close(_) | Message::Text(_) => panic!("未等到 Binary 帧"),
                _ => continue,
            }
        }
    }

    /// 等待连接关闭（收到 Close 帧、流结束或读取出错都算关闭）。
    async fn expect_closed(ws: &mut ClientWs) {
        loop {
            match timeout(Duration::from_secs(5), ws.next()).await {
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
                Ok(Some(Ok(Message::Ping(_)))) | Ok(Some(Ok(Message::Pong(_)))) => continue,
                Ok(Some(Ok(_))) => panic!("关闭前收到数据帧"),
                Err(_) => panic!("连接未在超时内关闭"),
            }
        }
    }

    fn vless_frame(uuid: Uuid, cmd: u8, atyp: u8, addr: &[u8], port: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.push(0x00);
        frame.extend_from_slice(uuid.as_bytes());
        frame.push(0x00);
        frame.push(cmd);
        frame.extend_from_slice(&port.to_be_bytes());
        frame.push(atyp);
        frame.extend_from_slice(addr);
        frame
    }

    fn trojan_frame(hash_hex: &str, cmd: u8, atyp: u8, addr: &[u8], port: u16) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(hash_hex.as_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.push(cmd);
        frame.push(atyp);
        frame.extend_from_slice(addr);
        frame.extend_from_slice(&port.to_be_bytes());
        // Trojan 请求以 CRLF 结尾，计入协议头，头后才是应用数据。
        frame.extend_from_slice(b"\r\n");
        frame
    }

    /// 断言连接被关闭且未收到任何数据帧。
    async fn assert_no_data(ws: &mut ClientWs) {
        match timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Binary(_)))) | Ok(Some(Ok(Message::Text(_)))) => {
                panic!("期望连接关闭且无数据帧，却收到了数据帧")
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {}
            Ok(Some(Ok(_))) => {}
            Err(_) => panic!("连接未在超时内关闭"),
        }
    }

    #[test]
    fn is_path_allowed_matches_exact_subpath_miss_and_empty() {
        assert!(is_path_allowed("/ws", "/ws"));
        assert!(is_path_allowed("/ws", "/ws/sub"));
        assert!(!is_path_allowed("/ws", "/wsx"));
        assert!(!is_path_allowed("/ws", "/other"));
        assert!(is_path_allowed("", "/"));
        assert!(is_path_allowed("", "/anything"));
    }

    #[tokio::test]
    async fn wrong_path_handshake_returns_404() {
        let addr = spawn_server("/ws", None, HashSet::new(), HashSet::new()).await;
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let req = concat!(
            "GET /nope HTTP/1.1\r\n",
            "Host: 127.0.0.1\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "\r\n",
        );
        sock.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        timeout(Duration::from_secs(5), sock.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 404"), "unexpected response: {text}");
    }

    #[tokio::test]
    async fn plain_get_returns_embedded_decoy_by_default() {
        let addr = spawn_server("/ws", None, HashSet::new(), HashSet::new()).await;
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();

        let mut buf = Vec::new();
        timeout(Duration::from_secs(5), sock.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200"), "unexpected response: {text}");
        assert_eq!(text.split_once("\r\n\r\n").unwrap().1, DEFAULT_DECOY);
    }

    #[tokio::test]
    async fn plain_get_returns_decoy_page() {
        let path = std::env::temp_dir().join(format!("mygw-decoy-{}", std::process::id()));
        let body = b"<html>decoy</html>";
        std::fs::write(&path, body).unwrap();
        let addr = spawn_server("/ws", Some(path.to_string_lossy().into_owned()), HashSet::new(), HashSet::new()).await;
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut buf = Vec::new(); timeout(Duration::from_secs(5), sock.read_to_end(&mut buf)).await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("Content-Type: text/html"));
        assert!(text.ends_with(std::str::from_utf8(body).unwrap()));
        std::fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn plain_get_decoy_missing_falls_back() {
        let addr = spawn_server(
            "/ws",
            Some("/definitely/missing/decoy.html".into()),
            HashSet::new(),
            HashSet::new(),
        ).await;
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        timeout(Duration::from_secs(5), sock.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let text = std::str::from_utf8(&buf).unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(headers.contains("Content-Type: text/html; charset=utf-8\r\n"));
        assert_eq!(body, include_str!("../decoy.example.html"));
        assert!(!text.contains("EdgeTunnel-Rust"));
    }

    #[tokio::test]
    async fn vless_valid_uuid_authenticates_and_dials() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (echo_addr, echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();

        let msg = timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match msg {
            Message::Binary(data) => assert_eq!(data, vec![0x00, 0x00]),
            other => panic!("unexpected message: {other:?}"),
        }

        timeout(Duration::from_secs(5), echo_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn vless_header_spans_binary_messages_and_preserves_payload() {
        let vless = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (echo_addr, _) = spawn_echo().await;
        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let mut frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        frame.extend_from_slice(b"split header");
        for chunk in [&frame[..8], &frame[8..24], &frame[24..]] {
            ws.send(Message::binary(chunk.to_vec())).await.unwrap();
        }
        assert_eq!(next_binary(&mut ws).await, [0, 0]);
        assert_eq!(next_binary(&mut ws).await, b"split header");
    }

    #[tokio::test]
    async fn vless_text_header_follows_control_and_empty_messages() {
        let user = Uuid::from_bytes(*b"abcdefghijklmnop");
        let server = spawn_server("/ws", None, HashSet::from([user.to_string()]), HashSet::new()).await;
        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let ping = Bytes::from_static(b"before header");
        ws.send(Message::Ping(ping.clone())).await.unwrap();
        let reply = timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(reply, Message::Pong(ping));
        ws.send(Message::Pong(Bytes::new())).await.unwrap();
        ws.send(Message::binary(vec![])).await.unwrap();
        ws.send(Message::text(String::new())).await.unwrap();
        let header = String::from_utf8(vless_frame(user, 1, 1, &[127, 0, 0, 1], 0)).unwrap();
        ws.send(Message::text(header)).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, [0, 0]);
    }

    #[tokio::test]
    async fn percent_encoded_ws_path_selects_proxyip() {
        let vless = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (echo_addr, _) = spawn_echo().await;
        let url = format!("ws://{server}/w%73%2Fproxyip%3D127%2E0%2E0%2E1");
        let (mut ws, _) = connect_async(url).await.unwrap();
        let mut frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 2],
            echo_addr.port(),
        );
        frame.extend_from_slice(b"path proxy");
        ws.send(Message::binary(frame)).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, [0, 0]);
        assert_eq!(next_binary(&mut ws).await, b"path proxy");
    }

    #[tokio::test]
    async fn vless_wrong_uuid_closes_without_reply() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let other = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let frame = vless_frame(other, 1, 1, &[127, 0, 0, 1], 9);
        ws.send(Message::binary(frame)).await.unwrap();

        assert_no_data(&mut ws).await;
    }

    #[tokio::test]
    async fn trojan_valid_hash_authenticates_and_dials() {
        let password = "secret-password";
        let trojan: HashSet<String> = HashSet::from([crate::auth::sha224_hex(password)]);
        let server = spawn_server("/ws", None, HashSet::new(), trojan).await;
        let (echo_addr, echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = trojan_frame(
            &crate::auth::sha224_hex(password),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();

        timeout(Duration::from_secs(5), echo_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn trojan_uppercase_digest_authenticates_and_echoes() {
        let digest = crate::auth::sha224_hex("uppercase-test-password");
        let uppercase = digest.to_ascii_uppercase();
        let server = spawn_server("/ws", None, HashSet::new(), HashSet::from([digest])).await;
        let (echo_addr, echo_rx) = spawn_echo().await;
        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let mut frame = trojan_frame(&uppercase, 1, 1, &[127, 0, 0, 1], echo_addr.port());
        frame.extend_from_slice(b"uppercase digest");
        ws.send(Message::binary(frame)).await.unwrap();

        assert_eq!(next_binary(&mut ws).await, b"uppercase digest");
        echo_rx.await.unwrap();
    }

    #[tokio::test]
    async fn trojan_extra_crlf_is_rejected() {
        let hash = crate::auth::sha224_hex("secret-password");
        let server = spawn_server("/ws", None, HashSet::new(), HashSet::from([hash.clone()])).await;
        let (echo_addr, _) = spawn_echo().await;
        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let mut frame = trojan_frame(&hash, 1, 1, &[127, 0, 0, 1], echo_addr.port());
        frame.splice(58..58, *b"\r\n");
        frame.extend_from_slice(b"legacy padding");
        ws.send(Message::binary(frame)).await.unwrap();
        expect_closed(&mut ws).await;
    }

    #[tokio::test]
    async fn trojan_wrong_hash_closes_without_reply() {
        let trojan: HashSet<String> = HashSet::from([crate::auth::sha224_hex("secret-password")]);
        let server = spawn_server("/ws", None, HashSet::new(), trojan).await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = trojan_frame(
            &crate::auth::sha224_hex("wrong-password"),
            1,
            1,
            &[127, 0, 0, 1],
            9,
        );
        ws.send(Message::binary(frame)).await.unwrap();

        assert_no_data(&mut ws).await;
    }

    #[tokio::test]
    async fn vless_non_connect_command_closes() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            2,
            1,
            &[127, 0, 0, 1],
            9,
        );
        ws.send(Message::binary(frame)).await.unwrap();

        assert_no_data(&mut ws).await;
    }

    #[tokio::test]
    async fn vless_first_frame_with_glued_data_echoes() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (echo_addr, echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        // 首帧 = VLESS 头 + 粘在后面的应用数据。
        let mut frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        frame.extend_from_slice(b"hello");
        ws.send(Message::binary(frame)).await.unwrap();

        // 先收到 [version, 0x00] 的版本回复，再收到头后数据被回显。
        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);
        assert_eq!(next_binary(&mut ws).await, b"hello");

        timeout(Duration::from_secs(5), echo_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn trojan_first_frame_with_glued_data_echoes() {
        let password = "secret-password";
        let trojan: HashSet<String> = HashSet::from([crate::auth::sha224_hex(password)]);
        let server = spawn_server("/ws", None, HashSet::new(), trojan).await;
        let (echo_addr, echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let mut frame = trojan_frame(
            &crate::auth::sha224_hex(password),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        frame.extend_from_slice(b"hello");
        ws.send(Message::binary(frame)).await.unwrap();

        // Trojan 无版本回复，直接收到头后数据的回显。
        assert_eq!(next_binary(&mut ws).await, b"hello");

        timeout(Duration::from_secs(5), echo_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn subsequent_binary_frames_echo() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (echo_addr, echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        // 首帧只有头，没有应用数据。
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);

        // 后续 Binary 帧的数据同样应被转发并回显。
        ws.send(Message::binary(b"world".to_vec())).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, b"world");

        timeout(Duration::from_secs(5), echo_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn downlink_forwards_upstream_data() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (push_addr, push_rx) = spawn_push(b"from-upstream").await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            push_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();

        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);
        // 上游主动推送的数据应作为 Binary 帧到达客户端。
        assert_eq!(next_binary(&mut ws).await, b"from-upstream");

        timeout(Duration::from_secs(5), push_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn downlink_preserves_data_across_buffer_boundaries() {
        static PAYLOAD: [u8; 130 * 1024] = [0xa5; 130 * 1024];
        let vless = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (push_addr, _) = spawn_push(&PAYLOAD).await;
        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            push_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, [0x00, 0x00]);

        let mut received = Vec::new();
        while received.len() < PAYLOAD.len() {
            let chunk = next_binary(&mut ws).await;
            assert!(!chunk.is_empty() && chunk.len() <= 64 * 1024);
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, PAYLOAD);
    }

    #[tokio::test]
    async fn client_close_half_closes_upstream_and_still_echoes() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;
        let (echo_addr, _accept_rx, eof_rx) = spawn_recording_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let mut frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        frame.extend_from_slice(b"hello");
        ws.send(Message::binary(frame)).await.unwrap();

        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);
        // 此前写入的数据先被回显。
        assert_eq!(next_binary(&mut ws).await, b"hello");

        // 客户端发完数据后发 Close：上行随之对上游写侧半关闭，echo 读到 EOF。
        ws.send(Message::Close(None)).await.unwrap();
        let received = timeout(Duration::from_secs(5), eof_rx)
            .await
            .expect("等待上游 EOF 超时")
            .expect("echo 服务提前结束");
        assert_eq!(received, b"hello");
    }

    #[tokio::test]
    async fn http_connect_buffered_tunnel_data_not_lost() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let server = spawn_server("/ws", None, vless, HashSet::new()).await;

        // 假 HTTP 代理：读完 CONNECT 请求头后，用一次 write 回 200 + 隧道数据。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while let Ok(n) = sock.read(&mut byte).await {
                    if n == 0 {
                        break;
                    }
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let mut resp = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
                resp.extend_from_slice(b"tunnel-data");
                let _ = sock.write_all(&resp).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });

        let (mut ws, _) =
            connect_async(format!("ws://{server}/ws/http={proxy_addr}"))
                .await
                .unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            443,
        );
        ws.send(Message::binary(frame)).await.unwrap();

        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);
        // 紧跟响应头的隧道数据必须完整送达，不能被 BufReader 丢掉。
        assert_eq!(next_binary(&mut ws).await, b"tunnel-data");
    }

    #[tokio::test]
    async fn keepalive_ping_is_sent() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let opts = ForwardOptions {
            ping_period: Duration::from_millis(150),
            idle_timeout: Duration::from_secs(5),
        };
        let server = spawn_server_opts("/ws", None, vless, HashSet::new(), opts).await;
        let (echo_addr, _echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);

        // 约一个 Ping 周期内应收到保活 Ping 帧。
        let got_ping = timeout(Duration::from_secs(5), async {
            loop {
                match ws.next().await {
                    Some(Ok(Message::Ping(_))) => return true,
                    Some(Ok(_)) => continue,
                    _ => return false,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(got_ping, "未在超时内收到保活 Ping");
    }

    #[tokio::test]
    async fn idle_timeout_closes_connection() {
        let vless: HashSet<String> = HashSet::from([VLESS_UUID.to_string()]);
        let opts = ForwardOptions {
            ping_period: Duration::from_millis(100),
            idle_timeout: Duration::from_millis(400),
        };
        let server = spawn_server_opts("/ws", None, vless, HashSet::new(), opts).await;
        let (echo_addr, _echo_rx) = spawn_echo().await;

        let (mut ws, _) = connect_async(format!("ws://{server}/ws")).await.unwrap();
        let frame = vless_frame(
            Uuid::parse_str(VLESS_UUID).unwrap(),
            1,
            1,
            &[127, 0, 0, 1],
            echo_addr.port(),
        );
        ws.send(Message::binary(frame)).await.unwrap();
        assert_eq!(next_binary(&mut ws).await, vec![0x00, 0x00]);

        // 之后双向都不再收发：短暂的空闲超时应关闭连接。
        expect_closed(&mut ws).await;
    }
}
