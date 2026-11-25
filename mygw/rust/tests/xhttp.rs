use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const USER: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PASSWORD: &str = "xhttp-integration-password";
static NEXT_CONFIG: AtomicUsize = AtomicUsize::new(0);

struct Gateway {
    process: Child,
    directory: PathBuf,
    port: u16,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.process.start_kill();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Gateway {
    async fn start(extra: serde_json::Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let directory = std::env::temp_dir().join(format!(
            "mygw-xhttp-test-{}-{}",
            std::process::id(),
            NEXT_CONFIG.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let decoy = directory.join("decoy.html");
        std::fs::write(&decoy, "xhttp-custom-decoy").unwrap();
        let config_path = directory.join("config.json");
        let config = json!({
            "listen": format!("127.0.0.1:{port}"),
            "users": { "vless": [USER], "trojan": [PASSWORD] },
            "ws_path": "/ws",
            "decoy_page": decoy,
            "xhttp": extra,
        });
        std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_mygw"))
            .arg(config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let gateway = Self {
            process,
            directory,
            port,
        };
        timeout(Duration::from_secs(5), async {
            loop {
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        gateway
    }
}

struct Echo {
    task: JoinHandle<()>,
    port: u16,
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Echo {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = vec![0; 65536];
                    while let Ok(length) = stream.read(&mut buffer).await {
                        if length == 0 || stream.write_all(&buffer[..length]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { task, port }
    }
}

enum Client {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl Client {
    async fn connect(port: u16, http2: bool) -> Self {
        let stream = TokioIo::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        if http2 {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), stream)
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Self::Http2(sender)
        } else {
            let (sender, connection) = hyper::client::conn::http1::handshake(stream).await.unwrap();
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Self::Http1(sender)
        }
    }

    async fn request(
        &mut self,
        method: &str,
        path: &str,
        data: impl Into<Bytes>,
    ) -> Response<Incoming> {
        let request = Request::builder()
            .method(method)
            .uri(format!("http://localhost{path}"))
            .header("host", "localhost")
            .body(Full::new(data.into()))
            .unwrap();
        timeout(Duration::from_secs(5), async {
            match self {
                Self::Http1(sender) => sender.send_request(request).await.unwrap(),
                Self::Http2(sender) => sender.send_request(request).await.unwrap(),
            }
        })
        .await
        .unwrap()
    }
}

fn protocol_header(trojan: bool, port: u16, valid: bool) -> Vec<u8> {
    if trojan {
        let hash = format!(
            "{:x}",
            Sha224::digest(if valid {
                PASSWORD.as_bytes()
            } else {
                b"wrong-password"
            })
        );
        let mut header = hash.into_bytes();
        header.extend_from_slice(b"\r\n\x01\x01\x7f\x00\x00\x01");
        header.extend_from_slice(&port.to_be_bytes());
        header.extend_from_slice(b"\r\n");
        header
    } else {
        let mut header = vec![0];
        header.extend_from_slice(
            if valid {
                uuid::Uuid::parse_str(USER).unwrap().into_bytes()
            } else {
                [0; 16]
            }
            .as_slice(),
        );
        header.extend_from_slice(&[0, 1]);
        header.extend_from_slice(&port.to_be_bytes());
        header.extend_from_slice(&[1, 127, 0, 0, 1]);
        header
    }
}

async fn read_exact_body(body: &mut Incoming, length: usize) -> Vec<u8> {
    timeout(Duration::from_secs(5), async {
        let mut data = Vec::new();
        while data.len() < length {
            let frame = body.frame().await.expect("download ended early").unwrap();
            if let Ok(chunk) = frame.into_data() {
                data.extend_from_slice(&chunk);
            }
        }
        data
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn xhttp_http1_http2_vless_trojan_and_reordered_split_headers() {
    let gateway = Gateway::start(json!({})).await;
    let echo = Echo::start().await;
    for http2 in [false, true] {
        for trojan in [false, true] {
            let id = format!("session-{http2}-{trojan}");
            let mut download_client = Client::connect(gateway.port, http2).await;
            let mut upload_client = Client::connect(gateway.port, !http2).await;
            let mut download = download_client
                .request("GET", &format!("/xhttp/{id}"), "")
                .await;
            assert_eq!(download.status(), StatusCode::OK);
            assert_eq!(download.headers()["content-type"], "text/event-stream");
            assert_eq!(download.headers()["x-accel-buffering"], "no");
            assert!(download.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-store"));
            assert!(download.headers().get("content-length").is_none());
            let header = protocol_header(trojan, echo.port, true);
            let mut rest = header[7..].to_vec();
            rest.extend_from_slice(b"first-payload");
            let posted = upload_client
                .request("POST", &format!("/xhttp/{id}/1"), rest)
                .await;
            assert_eq!(posted.status(), StatusCode::OK);
            posted.into_body().collect().await.unwrap();
            let posted = upload_client
                .request("POST", &format!("/xhttp/{id}/0"), header[..7].to_vec())
                .await;
            assert_eq!(posted.status(), StatusCode::OK);
            posted.into_body().collect().await.unwrap();
            let data = read_exact_body(download.body_mut(), 13 + if trojan { 0 } else { 2 }).await;
            assert_eq!(&data[if trojan { 0 } else { 2 }..], b"first-payload");
            if !trojan {
                assert_eq!(&data[..2], &[0, 0]);
            }
            let posted = upload_client
                .request("POST", &format!("/xhttp/{id}/2"), "second-payload")
                .await;
            assert_eq!(posted.status(), StatusCode::OK);
            assert_eq!(
                read_exact_body(download.body_mut(), 14).await,
                b"second-payload"
            );
        }
    }
}

#[tokio::test]
async fn xhttp_invalid_auth_cannot_dial_target() {
    let gateway = Gateway::start(json!({})).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for trojan in [false, true] {
        let id = format!("bad-auth-{trojan}");
        let mut client = Client::connect(gateway.port, true).await;
        let download = client.request("GET", &format!("/xhttp/{id}"), "").await;
        assert_eq!(
            client
                .request(
                    "POST",
                    &format!("/xhttp/{id}/0"),
                    protocol_header(trojan, target.local_addr().unwrap().port(), false)
                )
                .await
                .status(),
            StatusCode::OK
        );
        let result = timeout(Duration::from_secs(3), download.into_body().collect())
            .await
            .unwrap();
        assert!(result.is_err() || result.unwrap().to_bytes().is_empty());
    }
    assert!(timeout(Duration::from_millis(100), target.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn xhttp_limits_duplicate_get_route_conflict_and_orphan_expiry() {
    let gateway = Gateway::start(json!({
        "max_post_bytes": 32,
        "max_buffered_bytes": 64,
        "max_buffered_posts": 3,
        "max_sessions": 1,
        "session_timeout_secs": 1,
    }))
    .await;
    let mut client = Client::connect(gateway.port, true).await;
    for (method, path, payload, status) in [
        (
            "POST",
            "/xhttp/limit/0",
            vec![1; 33],
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        ("POST", "/xhttp/limit", vec![], StatusCode::BAD_REQUEST),
        ("POST", "/xhttp/limit/abc", vec![], StatusCode::BAD_REQUEST),
        (
            "POST",
            "/xhttp/limit/18446744073709551615",
            vec![],
            StatusCode::BAD_REQUEST,
        ),
        (
            "PUT",
            "/xhttp/limit",
            vec![],
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        ("POST", "/xhttp/limit/1", vec![1; 32], StatusCode::OK),
        ("POST", "/xhttp/limit/1", vec![1], StatusCode::CONFLICT),
        (
            "POST",
            "/xhttp/limit/0?http=proxy",
            vec![1],
            StatusCode::CONFLICT,
        ),
        (
            "POST",
            "/xhttp/other/0",
            vec![1],
            StatusCode::TOO_MANY_REQUESTS,
        ),
        ("POST", "/xhttp/limit/42", vec![1; 32], StatusCode::OK),
        (
            "POST",
            "/xhttp/limit/0",
            vec![1],
            StatusCode::TOO_MANY_REQUESTS,
        ),
    ] {
        let response = client.request(method, path, payload).await;
        assert_eq!(response.status(), status, "{method} {path}");
        response.into_body().collect().await.unwrap();
    }
    timeout(Duration::from_secs(4), async {
        loop {
            let response = client.request("GET", "/xhttp/new-session", "").await;
            if response.status() == StatusCode::OK {
                let duplicate = client.request("GET", "/xhttp/new-session", "").await;
                assert_eq!(duplicate.status(), StatusCode::CONFLICT);
                drop(response);
                break;
            }
            response.into_body().collect().await.unwrap();
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let response = client.request("GET", "/xhttp/after-cancel", "").await;
            if response.status() == StatusCode::OK {
                break;
            }
            response.into_body().collect().await.unwrap();
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_decoy_reload_fallback_and_ws_coexist() {
    let gateway = Gateway::start(json!({"no_sse_header": true})).await;
    let mut client = Client::connect(gateway.port, true).await;
    let download = client.request("GET", "/xhttp/no-sse-header", "").await;
    assert_eq!(download.status(), StatusCode::OK);
    assert!(!download.headers().contains_key("content-type"));
    drop(download);
    for expected in ["xhttp-custom-decoy", "updated-decoy"] {
        let page = client
            .request("GET", "/", "")
            .await
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(page.as_ref(), expected.as_bytes());
        std::fs::write(gateway.directory.join("decoy.html"), "updated-decoy").unwrap();
    }
    std::fs::remove_file(gateway.directory.join("decoy.html")).unwrap();
    let page = client
        .request("GET", "/", "")
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(std::str::from_utf8(&page)
        .unwrap()
        .contains("<!doctype html>"));
    let echo = Echo::start().await;
    let (mut ws, _) =
        tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{}/ws", gateway.port))
            .await
            .unwrap();
    use futures_util::{SinkExt, StreamExt};
    let mut header = protocol_header(false, echo.port, true);
    header.extend_from_slice(b"ws-still-works");
    ws.send(tokio_tungstenite::tungstenite::Message::binary(header))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap().into_data().as_ref(),
        &[0, 0]
    );
    assert_eq!(
        ws.next().await.unwrap().unwrap().into_data().as_ref(),
        b"ws-still-works"
    );
}
