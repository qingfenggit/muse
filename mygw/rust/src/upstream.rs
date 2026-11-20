//! 上游拨号：对应 Go 版 dialUpstream / dialHTTPConnect 与 SOCKS5 握手。
//!
//! HTTP CONNECT 握手期间可能已把隧道数据读进缓冲区，这部分数据由
//!    `dial_http_connect` 返回的 `BufReader<TcpStream>` 保留，第 5 块再使用。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use base64::Engine;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::address::TargetAddress;
use crate::proxy::{ProxyParams, ProxyType};

/// 拨号/握手总超时：10 秒。
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// 把目标地址格式化成 `host:port`，IPv6 主机加方括号。
fn target_string(target: &TargetAddress) -> String {
    match target {
        TargetAddress::IPv6 { .. } => format!("[{}]:{}", target.host_string(), target.port()),
        _ => format!("{}:{}", target.host_string(), target.port()),
    }
}

/// 带 10 秒超时的 TCP 连接。
async fn connect(addr: &str) -> io::Result<TcpStream> {
    let stream = timeout(DIAL_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "连接上游超时"))??;
    stream.set_nodelay(true)?;
    SockRef::from(&stream).set_tcp_keepalive(&TcpKeepalive::new().with_time(TCP_KEEPALIVE))?;
    Ok(stream)
}

/// 按代理类型拨号到目标地址，返回已连接（或已建立隧道）的 TcpStream。
pub async fn dial_upstream(
    params: &ProxyParams,
    target: &TargetAddress,
) -> io::Result<TcpStream> {
    let target_str = target_string(target);
    match params.proxy_type {
        ProxyType::Direct => connect(&target_str).await,
        ProxyType::Socks5 => {
            dial_socks5(&params.addr, &target_str, &params.user, &params.pass).await
        }
        ProxyType::Http => {
            // 注：HTTP CONNECT 握手可能把隧道数据一并读进 BufReader，
            // 这里只取出底层 TcpStream，已缓冲数据会丢失；
            // 第 5 块改用返回的 BufReader 读取以保留缓冲。
            let reader =
                dial_http_connect(&params.addr, &target_str, &params.user, &params.pass).await?;
            Ok(reader.into_inner())
        }
        ProxyType::ProxyIp => {
            let addr = proxyip_target(&params.addr, target);
            connect(&addr).await
        }
    }
}

/// ProxyIp：只替换 IP、保留目标端口；proxy_addr 为 IPv6（含 `:`）时加方括号。
pub fn proxyip_target(proxy_addr: &str, target: &TargetAddress) -> String {
    let host = if proxy_addr.contains(':') {
        format!("[{}]", proxy_addr)
    } else {
        proxy_addr.to_string()
    };
    format!("{}:{}", host, target.port())
}

/// 构造 HTTP CONNECT 请求；user 非空时附带 Basic 认证头。
pub fn build_connect_request(target: &str, user: &str, pass: &str) -> Vec<u8> {
    let mut req = Vec::new();
    req.extend_from_slice(format!("CONNECT {} HTTP/1.1\r\n", target).as_bytes());
    req.extend_from_slice(format!("Host: {}\r\n", target).as_bytes());
    if !user.is_empty() {
        let creds = format!("{}:{}", user, pass);
        let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        req.extend_from_slice(
            format!("Proxy-Authorization: Basic {}\r\n", encoded).as_bytes(),
        );
    }
    req.extend_from_slice(b"\r\n");
    req
}

/// 逐字节读取一行（含结尾 `\n`），有长度上限保护。
async fn read_line(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "读取响应时连接被关闭",
            ));
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(());
        }
        if buf.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "响应行过长",
            ));
        }
    }
}

/// HTTP CONNECT 拨号：要求状态行第二段以 `2` 开头，读完响应头后返回 BufReader。
pub async fn dial_http_connect(
    proxy_addr: &str,
    target: &str,
    user: &str,
    pass: &str,
) -> io::Result<BufReader<TcpStream>> {
    let mut stream = connect(proxy_addr).await?;
    let req = build_connect_request(target, user, pass);

    let handshake = async {
        stream.write_all(&req).await?;
        stream.flush().await?;

        // 状态行
        let mut status_line = Vec::new();
        read_line(&mut stream, &mut status_line).await?;
        let text = String::from_utf8_lossy(&status_line);
        let status = text.split_whitespace().nth(1).unwrap_or("");
        if !status.starts_with('2') {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("HTTP CONNECT 被拒绝: {}", text.trim()),
            ));
        }

        // 响应头直到空行
        loop {
            let mut header = Vec::new();
            read_line(&mut stream, &mut header).await?;
            if header == b"\r\n" || header == b"\n" {
                break;
            }
        }
        Ok(())
    };

    timeout(DIAL_TIMEOUT, handshake)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT 超时"))??;

    Ok(BufReader::new(stream))
}

/// SOCKS5 拨号：完成问候（含可选的用户名密码子协商）与 CONNECT。
pub async fn dial_socks5(
    proxy_addr: &str,
    target: &str,
    user: &str,
    pass: &str,
) -> io::Result<TcpStream> {
    let mut stream = connect(proxy_addr).await?;
    timeout(DIAL_TIMEOUT, socks5_handshake(&mut stream, target, user, pass))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 握手超时"))??;
    Ok(stream)
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    target: &str,
    user: &str,
    pass: &str,
) -> io::Result<()> {
    let use_auth = !user.is_empty();

    // 问候：无凭据提供 0x00；有凭据额外提供 0x02。
    let greeting: &[u8] = if use_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting).await?;
    stream.flush().await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SOCKS5 版本不匹配: {}", resp[0]),
        ));
    }
    let method = resp[1];
    let method_ok = if use_auth {
        method == 0x00 || method == 0x02
    } else {
        method == 0x00
    };
    if !method_ok {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("SOCKS5 服务端选择了不支持的方法: {:#04x}", method),
        ));
    }

    // 若服务端选择用户名密码认证，做 0x01 子协商。
    if method == 0x02 {
        let ub = user.as_bytes();
        let pb = pass.as_bytes();
        if ub.len() > 255 || pb.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 用户名或密码过长",
            ));
        }
        let mut auth = Vec::new();
        auth.push(0x01);
        auth.push(ub.len() as u8);
        auth.extend_from_slice(ub);
        auth.push(pb.len() as u8);
        auth.extend_from_slice(pb);
        stream.write_all(&auth).await?;
        stream.flush().await?;

        let mut ar = [0u8; 2];
        stream.read_exact(&mut ar).await?;
        if ar[0] != 0x01 || ar[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "SOCKS5 用户名密码认证失败",
            ));
        }
    }

    // CONNECT 请求
    let req = build_socks5_connect(target)?;
    stream.write_all(&req).await?;
    stream.flush().await?;

    // 回复头
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SOCKS5 回复版本不匹配: {}", head[0]),
        ));
    }
    if head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("SOCKS5 CONNECT 失败，rep={:#04x}", head[1]),
        ));
    }

    // 按 atyp 读完绑定地址与端口。
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 4 + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 16 + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 未知地址类型: {:#04x}", other),
            ));
        }
    }

    Ok(())
}

/// 构造 SOCKS5 CONNECT 请求：解析 `host:port` 并按主机类型编码。
fn build_socks5_connect(target: &str) -> io::Result<Vec<u8>> {
    let (host, port) = split_host_port(target)?;
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ipv4.octets());
    } else if let Ok(ipv6) = host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ipv6.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 域名长度非法",
            ));
        }
        req.push(0x03);
        req.push(bytes.len() as u8);
        req.extend_from_slice(bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

/// 拆分 `host:port`，支持 IPv6 的方括号形式 `[::1]:port`。
fn split_host_port(target: &str) -> io::Result<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let after = &rest[end + 1..];
            let port = after.strip_prefix(':').ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "目标缺少端口")
            })?;
            let port = port
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "目标端口非法"))?;
            return Ok((host.to_string(), port));
        }
    }
    let colon = target.rfind(':').ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "目标缺少端口")
    })?;
    let host = &target[..colon];
    let port = target[colon + 1..]
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "目标端口非法"))?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    fn direct_params() -> ProxyParams {
        ProxyParams {
            proxy_type: ProxyType::Direct,
            addr: String::new(),
            user: String::new(),
            pass: String::new(),
        }
    }

    #[test]
    fn connect_request_without_creds() {
        let req = build_connect_request("example.com:443", "", "");
        assert_eq!(
            req,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn connect_request_with_creds() {
        let req = build_connect_request("example.com:443", "user", "pass");
        assert_eq!(
            req,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn proxyip_rewrites_targets() {
        let ipv4 = TargetAddress::IPv4 {
            addr: Ipv4Addr::new(10, 0, 0, 1),
            port: 8080,
        };
        assert_eq!(proxyip_target("1.2.3.4", &ipv4), "1.2.3.4:8080");

        let domain = TargetAddress::Domain {
            domain: "example.com".to_string(),
            port: 443,
        };
        assert_eq!(proxyip_target("1.2.3.4", &domain), "1.2.3.4:443");

        let ipv6 = TargetAddress::IPv6 {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            port: 53,
        };
        assert_eq!(proxyip_target("1.2.3.4", &ipv6), "1.2.3.4:53");
        assert_eq!(proxyip_target("2001:db8::1", &ipv6), "[2001:db8::1]:53");
    }

    #[tokio::test]
    async fn dial_direct_connects_and_echoes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
        });

        let target = TargetAddress::IPv4 {
            addr: Ipv4Addr::new(127, 0, 0, 1),
            port: addr.port(),
        };
        let mut stream = dial_upstream(&direct_params(), &target).await.unwrap();
        assert!(stream.nodelay().unwrap());
        assert!(SockRef::from(&stream).keepalive().unwrap());
        stream.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        server.await.unwrap();
    }

    async fn read_until_headers(sock: &mut TcpStream) {
        let mut data = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = sock.read(&mut byte).await.unwrap();
            if n == 0 {
                break;
            }
            data.push(byte[0]);
            if data.ends_with(b"\r\n\r\n") {
                break;
            }
        }
    }

    async fn spawn_fake_http_proxy(status: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            read_until_headers(&mut sock).await;
            sock.write_all(status.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        addr
    }

    #[tokio::test]
    async fn http_connect_success() {
        let addr = spawn_fake_http_proxy("HTTP/1.1 200 OK\r\n\r\n").await;
        let proxy = addr.to_string();
        let reader = dial_http_connect(&proxy, "example.com:443", "", "")
            .await
            .unwrap();
        drop(reader);
    }

    #[tokio::test]
    async fn http_connect_forbidden_errors() {
        let addr = spawn_fake_http_proxy("HTTP/1.1 403 Forbidden\r\n\r\n").await;
        let proxy = addr.to_string();
        let err = dial_http_connect(&proxy, "example.com:443", "", "")
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn socks5_connect_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // 问候：ver + nmethods + methods
            let mut head = [0u8; 2];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0x05);
            let mut methods = vec![0u8; head[1] as usize];
            sock.read_exact(&mut methods).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            // CONNECT：ver, cmd, rsv, atyp
            let mut req = [0u8; 4];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0x05, 0x01, 0x00, 0x03]);
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).await.unwrap();
            assert_eq!(&host, b"example.com");
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 443);

            // 成功回复：ATYP=IPv4，绑定 0.0.0.0:0
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let proxy = addr.to_string();
        let stream = dial_socks5(&proxy, "example.com:443", "", "").await.unwrap();
        drop(stream);
        server.await.unwrap();
    }
}
