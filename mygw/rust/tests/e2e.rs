//! 进程级端到端冒烟测试（第 7 块）。
//!
//! 用 `env!("CARGO_BIN_EXE_mygw")` 指向当前测试 profile 编译出的 `mygw` 二进制
//! （`cargo test --release` 即为 release 版本），以子进程方式启动，配合临时配置
//! 与一个本地回环 TCP echo 上游，走真实 WebSocket 连接验证：
//!   1. VLESS 握手成功 → 收 `[version, 0x00]`，应用数据原样回显；
//!   2. 错误 UUID → 无任何回复直接断开。
//! 全程只用本地回环，不连外网；测试结束杀掉子进程。

use std::process::Stdio;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const EXAMPLE_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const WRONG_UUID: &str = "00000000-0000-0000-0000-000000000000";
const EXAMPLE_TROJAN: &str = "your-trojan-password";

/// 子进程守卫：无论测试正常结束还是 panic，都确保 kill 掉 `mygw`。
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

/// 解析 UUID 文本为 16 字节数组。
fn uuid_bytes(uuid: &str) -> [u8; 16] {
    let bytes: Vec<u8> = uuid
        .split('-')
        .flat_map(|group| {
            (0..group.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&group[i..i + 2], 16).expect("UUID 分组应为十六进制"))
        })
        .collect();
    bytes.try_into().expect("UUID 应解析为 16 字节")
}

/// 构造 VLESS 首帧：version + uuid(16) + addon_len(0) + cmd + port(2) + atyp + addr。
fn vless_frame(uuid: &str, cmd: u8, atyp: u8, addr: &[u8], port: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.push(0x00); // version
    frame.extend_from_slice(&uuid_bytes(uuid));
    frame.push(0x00); // addon_len
    frame.push(cmd);
    frame.extend_from_slice(&port.to_be_bytes());
    frame.push(atyp);
    frame.extend_from_slice(addr);
    frame
}

/// 启动一个本地回环 echo 上游，返回其监听端口。
async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// 写入临时配置文件，返回其路径。
fn write_config(name: &str, listen: &str, user: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mygw-e2e-{}-{}.json", std::process::id(), name));
    let json = format!(
        r#"{{
  "listen": "{}",
  "users": {{
    "vless": ["{}"],
    "trojan": ["{}"]
  }},
  "ws_path": "/ws"
}}"#,
        listen, user, EXAMPLE_TROJAN
    );
    std::fs::write(&path, json).unwrap();
    path
}

/// 启动 mygw 子进程并等待其监听端口就绪。
async fn start_server(name: &str, listen: &str, user: &str) -> (ChildGuard, std::path::PathBuf) {
    let config_path = write_config(name, listen, user);
    let child = Command::new(env!("CARGO_BIN_EXE_mygw"))
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("启动 mygw 子进程失败");
    let guard = ChildGuard(child);

    let ready = timeout(Duration::from_secs(10), async {
        loop {
            if TcpStream::connect(listen).await.is_ok() {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(ready.is_ok(), "mygw 未在超时前开始监听 {}", listen);

    (guard, config_path)
}

fn write_decoy_config(
    name: &str,
    listen: &str,
    decoy_path: &std::path::Path,
) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mygw-e2e-{}-{}.json", std::process::id(), name));
    let json = format!(
        r#"{{
  "listen": "{}",
  "users": {{ "vless": ["{}"], "trojan": ["{}"] }},
  "ws_path": "/ws",
  "decoy_page": "{}"
}}"#,
        listen,
        EXAMPLE_UUID,
        EXAMPLE_TROJAN,
        decoy_path.display()
    );
    std::fs::write(&path, json).unwrap();
    path
}

async fn start_decoy_server(
    name: &str,
    listen: &str,
    decoy_path: &std::path::Path,
) -> (ChildGuard, std::path::PathBuf) {
    let config_path = write_decoy_config(name, listen, decoy_path);
    let child = Command::new(env!("CARGO_BIN_EXE_mygw"))
        .arg(&config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("启动 mygw 子进程失败");
    let guard = ChildGuard(child);
    let ready = timeout(Duration::from_secs(10), async {
        loop {
            if TcpStream::connect(listen).await.is_ok() {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(ready.is_ok(), "mygw 未在超时前开始监听 {}", listen);
    (guard, config_path)
}

#[tokio::test]
async fn decoy_page_served_and_ws_still_works() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap().to_string();
    drop(listener);
    let decoy_path =
        std::env::temp_dir().join(format!("mygw-e2e-{}-decoy.html", std::process::id()));
    let first = "<html><body>first decoy</body></html>";
    std::fs::write(&decoy_path, first).unwrap();
    let (_guard, config_path) = start_decoy_server("decoy", &listen, &decoy_path).await;

    let mut http = TcpStream::connect(&listen).await.unwrap();
    http.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    http.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(
        headers.starts_with("HTTP/1.1 200"),
        "unexpected response: {headers}"
    );
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("content-type: text/html"),
        "unexpected headers: {headers}"
    );
    assert_eq!(body, first);

    let second = "<html><body>updated decoy</body></html>";
    std::fs::write(&decoy_path, second).unwrap();
    let mut http = TcpStream::connect(&listen).await.unwrap();
    http.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    http.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert_eq!(response.split_once("\r\n\r\n").unwrap().1, second);

    let (_ws, response) = connect_async(format!("ws://{}/ws", listen)).await.unwrap();
    assert_eq!(response.status().as_u16(), 101);
    std::fs::remove_file(config_path).ok();
    std::fs::remove_file(decoy_path).ok();
}

/// VLESS 握手成功：收到 `[version, 0x00]`，随后应用数据原样回显。
#[tokio::test]
async fn vless_handshake_and_echo_roundtrip() {
    let listen = "127.0.0.1:18080";
    let echo_port = spawn_echo().await;
    let (_guard, config_path) = start_server("echo", listen, EXAMPLE_UUID).await;

    let (mut ws, _resp) = connect_async(format!("ws://{}/ws", listen)).await.unwrap();

    let frame = vless_frame(EXAMPLE_UUID, 0x01, 0x01, &[127, 0, 0, 1], echo_port);
    ws.send(Message::binary(frame)).await.unwrap();

    let reply = timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("等待 VLESS 响应超时")
        .expect("连接意外关闭")
        .expect("读取响应出错");
    match reply {
        Message::Binary(data) => assert_eq!(data, vec![0x00, 0x00], "响应应为 [version, 0x00]"),
        other => panic!("期望 Binary 响应，实际为 {:?}", other),
    }

    let payload = b"hello edge tunnel".to_vec();
    ws.send(Message::binary(payload.clone())).await.unwrap();

    let echoed = timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("等待回显超时")
        .expect("连接意外关闭")
        .expect("读取回显出错");
    match echoed {
        Message::Binary(data) => assert_eq!(data, payload, "回显数据应与发送一致"),
        other => panic!("期望 Binary 回显，实际为 {:?}", other),
    }

    std::fs::remove_file(&config_path).ok();
}

#[tokio::test]
async fn uppercase_configured_uuid_authenticates() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen = listener.local_addr().unwrap().to_string();
    let echo_port = spawn_echo().await;
    drop(listener);
    let (_guard, config_path) = start_server("uppercase", &listen, &EXAMPLE_UUID.to_uppercase()).await;
    std::fs::remove_file(config_path).unwrap();
    let (mut ws, _) = connect_async(format!("ws://{listen}/ws")).await.unwrap();
    let mut frame = vless_frame(EXAMPLE_UUID, 1, 1, &[127, 0, 0, 1], echo_port);
    frame.extend_from_slice(b"uppercase");
    ws.send(Message::binary(frame)).await.unwrap();
    for expected in [&b"\0\0"[..], &b"uppercase"[..]] {
        let reply = timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(reply, Message::binary(expected.to_vec()));
    }
}

/// 错误 UUID：鉴权失败，不写入任何字节，直接断开。
#[tokio::test]
async fn wrong_uuid_disconnects_without_reply() {
    let listen = "127.0.0.1:18081";
    let echo_port = spawn_echo().await;
    let (_guard, config_path) = start_server("wrong", listen, EXAMPLE_UUID).await;

    let (mut ws, _resp) = connect_async(format!("ws://{}/ws", listen)).await.unwrap();

    let frame = vless_frame(WRONG_UUID, 0x01, 0x01, &[127, 0, 0, 1], echo_port);
    ws.send(Message::binary(frame)).await.unwrap();

    let outcome = timeout(Duration::from_secs(5), ws.next()).await;
    match outcome {
        // 连接被关闭：既没有收到数据帧，也没有收到 Close 之外的任何回包。
        Ok(None) => {}
        Ok(Some(Ok(Message::Close(_)))) => {}
        Ok(Some(Ok(other))) => panic!("鉴权失败不应收到任何回复，实际为 {:?}", other),
        Ok(Some(Err(_))) => {}
        Err(_) => panic!("鉴权失败后连接应在超时前断开"),
    }

    std::fs::remove_file(&config_path).ok();
}
