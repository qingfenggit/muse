use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::time::timeout;

use crate::config::{Config, XhttpConfig};
use crate::proxy::{decode_url_component, parse_proxy_params, ProxyParams};
use crate::server::{self, HeaderError};

type HttpBody = UnsyncBoxBody<Bytes, io::Error>;
type HttpResponse = Response<HttpBody>;
type DownloadSender = mpsc::Sender<Result<Frame<Bytes>, io::Error>>;

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const POST_TIMEOUT: Duration = Duration::from_secs(30);
const PRECONNECT_TIMEOUT: Duration = Duration::from_secs(30);

struct PacketQueue {
    next_sequence: u64,
    packets: BTreeMap<u64, Bytes>,
    download_open: bool,
    closed: bool,
}

struct Session {
    created: Instant,
    params: ProxyParams,
    queue: Mutex<PacketQueue>,
    changed: Notify,
    buffered_bytes: Arc<AtomicUsize>,
}

impl Session {
    fn new(params: ProxyParams, buffered_bytes: Arc<AtomicUsize>) -> Self {
        Self {
            created: Instant::now(),
            params,
            queue: Mutex::new(PacketQueue {
                next_sequence: 0,
                packets: BTreeMap::new(),
                download_open: false,
                closed: false,
            }),
            changed: Notify::new(),
            buffered_bytes,
        }
    }

    fn push(&self, sequence: u64, packet: Bytes, config: &XhttpConfig) -> Result<(), StatusCode> {
        let mut queue = self.queue.lock().unwrap();
        if queue.closed
            || sequence == u64::MAX
            || sequence < queue.next_sequence
            || queue.packets.contains_key(&sequence)
        {
            return Err(StatusCode::CONFLICT);
        }
        if queue.packets.len() >= config.max_buffered_posts {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let mut current = self.buffered_bytes.load(Ordering::Relaxed);
        loop {
            let Some(total) = current
                .checked_add(packet.len())
                .filter(|total| *total <= config.max_buffered_bytes)
            else {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            };
            match self.buffered_bytes.compare_exchange_weak(
                current,
                total,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        queue.packets.insert(sequence, packet);
        self.changed.notify_one();
        Ok(())
    }

    async fn next_packet(&self) -> io::Result<Bytes> {
        loop {
            let changed = self.changed.notified();
            {
                let mut queue = self.queue.lock().unwrap();
                if queue.closed {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "XHTTP session closed",
                    ));
                }
                let sequence = queue.next_sequence;
                if let Some(packet) = queue.packets.remove(&sequence) {
                    queue.next_sequence += 1;
                    self.buffered_bytes
                        .fetch_sub(packet.len(), Ordering::Relaxed);
                    return Ok(packet);
                }
            }
            changed.await;
        }
    }

    fn close(&self) {
        let mut queue = self.queue.lock().unwrap();
        queue.closed = true;
        let bytes: usize = queue.packets.values().map(Bytes::len).sum();
        queue.packets.clear();
        self.buffered_bytes.fetch_sub(bytes, Ordering::Relaxed);
        self.changed.notify_one();
    }
}

struct State {
    config: Config,
    xhttp: XhttpConfig,
    prefix: String,
    vless_users: HashSet<String>,
    trojan_users: HashSet<String>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    buffered_bytes: Arc<AtomicUsize>,
    uploads: Semaphore,
}

impl State {
    fn session(&self, id: &str, params: ProxyParams) -> Result<Arc<Session>, StatusCode> {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get(id) {
            if session.params != params {
                return Err(StatusCode::CONFLICT);
            }
            return Ok(Arc::clone(session));
        }
        if sessions.len() >= self.xhttp.max_sessions {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let session = Arc::new(Session::new(params, Arc::clone(&self.buffered_bytes)));
        sessions.insert(id.to_owned(), Arc::clone(&session));
        Ok(session)
    }

    fn remove(&self, id: &str, session: &Arc<Session>) {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions
            .get(id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(id);
        }
        session.close();
    }

    fn reap(&self) {
        self.sessions.lock().unwrap().retain(|_, session| {
            let queue = session.queue.lock().unwrap();
            let expired = !queue.download_open
                && session.created.elapsed()
                    >= PRECONNECT_TIMEOUT.min(Duration::from_secs(self.xhttp.session_timeout_secs));
            drop(queue);
            if expired {
                session.close();
            }
            !expired
        });
    }
}

struct DownloadBody {
    receiver: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
    state: Arc<State>,
    session: Arc<Session>,
    id: String,
}

impl Body for DownloadBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.receiver.poll_recv(cx)
    }
}

impl Drop for DownloadBody {
    fn drop(&mut self) {
        self.state.remove(&self.id, &self.session);
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    config: Config,
    vless_users: HashSet<String>,
    trojan_users: HashSet<String>,
) -> io::Result<()> {
    let xhttp = config.xhttp.clone().expect("XHTTP enabled");
    let prefix = format!("{}/", xhttp.path.trim_end_matches('/'));
    log::info!(
        "XHTTP enabled path={} mode=packet-up http=1.1,2",
        xhttp.path
    );
    let state = Arc::new(State {
        config,
        xhttp,
        prefix,
        vless_users,
        trojan_users,
        sessions: Mutex::new(HashMap::new()),
        buffered_bytes: Arc::new(AtomicUsize::new(0)),
        uploads: Semaphore::new(64),
    });
    let mut reap = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (stream, peer) = result?;
                if let Err(error) = stream.set_nodelay(true) {
                    log::debug!("peer={peer} TCP_NODELAY failed kind={:?}", error.kind());
                }
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Err(error) = serve_connection(stream, peer, state).await {
                        log::debug!("peer={peer} HTTP connection ended kind={:?}", error.kind());
                    }
                });
            }
            _ = reap.tick() => state.reap(),
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    state: Arc<State>,
) -> io::Result<()> {
    if server::is_websocket_request(&stream).await? {
        server::handle_websocket(
            stream,
            peer,
            &state.config,
            &state.vless_users,
            &state.trojan_users,
        )
        .await;
        return Ok(());
    }
    let service = service_fn(move |request| {
        let state = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_request(request, peer, state).await) }
    });
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(8192);
    builder
        .http2()
        .max_concurrent_streams(128)
        .max_header_list_size(8192);
    builder
        .serve_connection(TokioIo::new(stream), service)
        .await
        .map_err(io::Error::other)
}

fn response(status: StatusCode, data: impl Into<Bytes>) -> HttpResponse {
    let body = Full::new(data.into())
        .map_err(|error: Infallible| match error {})
        .boxed_unsync();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    response
}

async fn handle_request(
    request: Request<Incoming>,
    peer: SocketAddr,
    state: Arc<State>,
) -> HttpResponse {
    let Some(path) = decode_url_component(request.uri().path(), false) else {
        return response(StatusCode::BAD_REQUEST, "invalid path");
    };
    let Some(suffix) = path.strip_prefix(&state.prefix) else {
        if request.method() != Method::GET {
            return response(StatusCode::NOT_FOUND, "not found");
        }
        let page = match &state.config.decoy_page {
            Some(path) => tokio::fs::read(path)
                .await
                .unwrap_or_else(|_| server::DEFAULT_DECOY.as_bytes().to_vec()),
            None => server::DEFAULT_DECOY.as_bytes().to_vec(),
        };
        let mut response = response(StatusCode::OK, page);
        response
            .headers_mut()
            .insert("content-type", "text/html; charset=utf-8".parse().unwrap());
        return response;
    };
    if request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key("access-control-request-method")
    {
        let mut response = response(StatusCode::OK, Bytes::new());
        response
            .headers_mut()
            .insert("access-control-allow-origin", "*".parse().unwrap());
        response.headers_mut().insert(
            "access-control-allow-methods",
            "GET, POST, OPTIONS".parse().unwrap(),
        );
        response
            .headers_mut()
            .insert("access-control-allow-headers", "*".parse().unwrap());
        return response;
    }
    let parts: Vec<&str> = suffix.split('/').collect();
    let id = parts[0];
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return response(
            StatusCode::BAD_REQUEST,
            "invalid session id; use packet-up with path metadata",
        );
    }
    let sequence = match (request.method(), parts.as_slice()) {
        (&Method::GET, [_]) | (&Method::GET, [_, ""]) => None,
        (&Method::POST, [_, sequence])
            if !sequence.is_empty() && sequence.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            match sequence.parse::<u64>() {
                Ok(sequence) if sequence != u64::MAX => Some(sequence),
                _ => return response(StatusCode::BAD_REQUEST, "invalid sequence"),
            }
        }
        (&Method::POST, [_]) | (&Method::POST, [_, ""]) => {
            return response(
                StatusCode::BAD_REQUEST,
                "use packet-up; stream-up is unsupported",
            )
        }
        (&Method::GET | &Method::POST, _) => {
            return response(StatusCode::BAD_REQUEST, "invalid packet-up path")
        }
        _ => {
            return response(
                StatusCode::METHOD_NOT_ALLOWED,
                "use GET for download or POST for upload",
            )
        }
    };
    let params = parse_proxy_params(&path, request.uri().query().unwrap_or(""));
    if let Some(sequence) = sequence {
        let Ok(_permit) = state.uploads.try_acquire() else {
            return response(StatusCode::TOO_MANY_REQUESTS, "too many uploads");
        };
        if request
            .headers()
            .get("content-length")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > state.xhttp.max_post_bytes as u64)
        {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "packet exceeds max_post_bytes",
            );
        }
        let session = match state.session(id, params) {
            Ok(session) => session,
            Err(status) => return response(status, "session unavailable"),
        };
        let packet = match timeout(
            POST_TIMEOUT,
            Limited::new(request.into_body(), state.xhttp.max_post_bytes).collect(),
        )
        .await
        {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(error)) if error.is::<http_body_util::LengthLimitError>() => {
                return response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "packet exceeds max_post_bytes",
                )
            }
            Ok(Err(_)) => return response(StatusCode::BAD_REQUEST, "incomplete packet body"),
            Err(_) => return response(StatusCode::REQUEST_TIMEOUT, "packet body timed out"),
        };
        match session.push(sequence, packet, &state.xhttp) {
            Ok(()) => response(StatusCode::OK, Bytes::new()),
            Err(status) => response(status, "packet rejected"),
        }
    } else {
        let session = match state.session(id, params) {
            Ok(session) => session,
            Err(status) => return response(status, "session unavailable"),
        };
        {
            let mut queue = session.queue.lock().unwrap();
            if queue.closed || queue.download_open {
                return response(StatusCode::CONFLICT, "download already opened");
            }
            queue.download_open = true;
        }
        let (sender, receiver) = mpsc::channel(2);
        let task_state = Arc::clone(&state);
        let task_session = Arc::clone(&session);
        let task_id = id.to_owned();
        tokio::spawn(async move {
            let result = tokio::select! {
                result = run_session(&task_state, &task_session, &sender, peer) => result,
                _ = sender.closed() => Ok(()),
            };
            if let Err(error) = result {
                log::info!("peer={peer} XHTTP session ended kind={:?}", error.kind());
                let _ = sender.try_send(Err(error));
            }
            task_state.remove(&task_id, &task_session);
        });
        let no_sse_header = state.xhttp.no_sse_header;
        let mut response = Response::new(
            DownloadBody {
                receiver,
                state,
                session,
                id: id.to_owned(),
            }
            .boxed_unsync(),
        );
        if !no_sse_header {
            response
                .headers_mut()
                .insert("content-type", "text/event-stream".parse().unwrap());
        }
        response
            .headers_mut()
            .insert("cache-control", "no-store, no-transform".parse().unwrap());
        response
            .headers_mut()
            .insert("x-accel-buffering", "no".parse().unwrap());
        response
            .headers_mut()
            .insert("x-padding", "X".repeat(128).parse().unwrap());
        response
    }
}

async fn run_session(
    state: &State,
    session: &Session,
    sender: &DownloadSender,
    peer: SocketAddr,
) -> io::Result<()> {
    let idle_timeout = Duration::from_secs(state.xhttp.session_timeout_secs);
    let (version, target, initial, header_length) = timeout(idle_timeout, async {
        let mut data = BytesMut::new();
        loop {
            data.extend_from_slice(&session.next_packet().await?);
            match server::parse_protocol_header(&data, &state.vless_users, &state.trojan_users) {
                Ok((version, target, length)) => {
                    return Ok((version, target, data.freeze(), length))
                }
                Err(HeaderError::Incomplete) if data.len() <= 1024 => {}
                Err(HeaderError::Auth) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "authentication failed",
                    ))
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid protocol header",
                    ))
                }
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "protocol header timed out"))??;
    log::info!(
        "peer={peer} transport=xhttp mode=packet-up protocol={} auth=ok target={} route={:?}",
        if version.is_some() { "VLESS" } else { "Trojan" },
        server::target_for_log(&target),
        session.params.proxy_type
    );
    let mut upstream = server::dial_upstream_conn(&session.params, &target).await?;
    if let Some(version) = version {
        send_data(sender, Bytes::from(vec![version, 0])).await?;
    }
    timeout(WRITE_TIMEOUT, upstream.write_all(&initial[header_length..]))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "initial upstream write timed out")
        })??;
    let (mut reader, mut writer) = tokio::io::split(upstream);
    let started = Instant::now();
    let last_activity = AtomicU64::new(0);
    let upload = async {
        loop {
            let packet = match session.next_packet().await {
                Ok(packet) => packet,
                Err(error) => return Err::<(), io::Error>(error),
            };
            timeout(WRITE_TIMEOUT, writer.write_all(&packet))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "upstream write timed out")
                })??;
            if !packet.is_empty() {
                last_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
    };
    let download = async {
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let length = reader.read(&mut buffer).await?;
            if length == 0 {
                return Ok::<(), io::Error>(());
            }
            send_data(sender, Bytes::copy_from_slice(&buffer[..length])).await?;
            last_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    };
    let idle = async {
        loop {
            let inactive = started
                .elapsed()
                .saturating_sub(Duration::from_millis(last_activity.load(Ordering::Relaxed)));
            if inactive >= idle_timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "XHTTP session idle",
                ));
            }
            tokio::time::sleep(idle_timeout - inactive).await;
        }
    };
    tokio::select! {
        result = upload => result,
        result = download => result,
        result = idle => result,
    }
}

async fn send_data(sender: &DownloadSender, data: Bytes) -> io::Result<()> {
    timeout(WRITE_TIMEOUT, sender.send(Ok(Frame::data(data))))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "download write timed out"))?
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "download closed"))
}
