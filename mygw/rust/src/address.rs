use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// 代理协议
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Vless,
    Trojan,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Trojan => "trojan",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 解析出的主机部分（不含端口）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    IPv4(Ipv4Addr),
    Domain(String),
    IPv6(Ipv6Addr),
}

/// 目标地址（含端口）
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddress {
    IPv4 { addr: Ipv4Addr, port: u16 },
    Domain { domain: String, port: u16 },
    IPv6 { addr: Ipv6Addr, port: u16 },
}

impl TargetAddress {
    pub fn new(host: Host, port: u16) -> TargetAddress {
        match host {
            Host::IPv4(addr) => TargetAddress::IPv4 { addr, port },
            Host::Domain(domain) => TargetAddress::Domain { domain, port },
            Host::IPv6(addr) => TargetAddress::IPv6 { addr, port },
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            TargetAddress::IPv4 { port, .. }
            | TargetAddress::Domain { port, .. }
            | TargetAddress::IPv6 { port, .. } => *port,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            TargetAddress::IPv4 { addr, .. } => addr.to_string(),
            TargetAddress::Domain { domain, .. } => domain.clone(),
            TargetAddress::IPv6 { addr, .. } => addr.to_string(),
        }
    }
}

impl fmt::Display for TargetAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetAddress::IPv4 { addr, port } => write!(f, "{}:{}", addr, port),
            TargetAddress::Domain { domain, port } => write!(f, "{}:{}", domain, port),
            TargetAddress::IPv6 { addr, port } => write!(f, "[{}]:{}", addr, port),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressError {
    UnknownAddressType { addr_type: u8, protocol: Protocol },
    EmptyDomain,
    InvalidDomainChar { byte: u8 },
    Truncated { needed: usize, remaining: usize },
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressError::UnknownAddressType { addr_type, protocol } => {
                write!(f, "未知地址类型: {} (协议: {})", addr_type, protocol)
            }
            AddressError::EmptyDomain => write!(f, "域名为空"),
            AddressError::InvalidDomainChar { byte } => {
                write!(f, "域名包含非法字符: 0x{:02x}", byte)
            }
            AddressError::Truncated { needed, remaining } => {
                write!(f, "输入截断: 需要 {} 字节，仅剩 {} 字节", needed, remaining)
            }
        }
    }
}

impl std::error::Error for AddressError {}

fn take<'a>(buf: &'a [u8], n: usize) -> Result<&'a [u8], AddressError> {
    if buf.len() < n {
        return Err(AddressError::Truncated {
            needed: n,
            remaining: buf.len(),
        });
    }
    Ok(&buf[..n])
}

/// 读取 2 字节 BigEndian 端口，返回 (port, 消耗字节数)。
/// 生产解析路径直接按字段读取端口，此辅助函数仅供单元测试使用。
#[cfg(test)]
pub fn read_port(buf: &[u8]) -> Result<(u16, usize), AddressError> {
    let bytes = take(buf, 2)?;
    Ok((u16::from_be_bytes([bytes[0], bytes[1]]), 2))
}

/// 读取 4 字节 IPv4 地址
pub fn read_ipv4(buf: &[u8]) -> Result<(Ipv4Addr, usize), AddressError> {
    let bytes = take(buf, 4)?;
    Ok((
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]),
        4,
    ))
}

/// 读取 16 字节 IPv6 地址
pub fn read_ipv6(buf: &[u8]) -> Result<(Ipv6Addr, usize), AddressError> {
    let bytes = take(buf, 16)?;
    let mut octets = [0u8; 16];
    octets.copy_from_slice(bytes);
    Ok((Ipv6Addr::from(octets), 16))
}

/// 读取域名：1 字节长度 + 内容；每字节必须在 0x21..=0x7E，长度 0 报错
pub fn read_domain(buf: &[u8]) -> Result<(String, usize), AddressError> {
    let len_byte = take(buf, 1)?;
    let len = len_byte[0] as usize;
    if len == 0 {
        return Err(AddressError::EmptyDomain);
    }
    let domain_bytes = take(&buf[1..], len)?;
    for &b in domain_bytes {
        if b < 0x21 || b > 0x7E {
            return Err(AddressError::InvalidDomainChar { byte: b });
        }
    }
    // 上述范围均为 ASCII，from_utf8_lossy 不会改动内容
    Ok((
        String::from_utf8_lossy(domain_bytes).into_owned(),
        1 + len,
    ))
}

/// 按协议与地址类型读主机地址。
/// VLESS: 1=IPv4, 2=域名, 3=IPv6；Trojan: 1=IPv4, 3=域名, 4=IPv6。
/// 协议与类型错配（如 VLESS atyp=4、Trojan atyp=2）返回“未知地址类型”错误。
pub fn read_address(
    buf: &[u8],
    addr_type: u8,
    protocol: Protocol,
) -> Result<(Host, usize), AddressError> {
    let (host, consumed) = match (protocol, addr_type) {
        (Protocol::Vless, 1) | (Protocol::Trojan, 1) => {
            let (addr, n) = read_ipv4(buf)?;
            (Host::IPv4(addr), n)
        }
        (Protocol::Vless, 2) | (Protocol::Trojan, 3) => {
            let (domain, n) = read_domain(buf)?;
            (Host::Domain(domain), n)
        }
        (Protocol::Vless, 3) | (Protocol::Trojan, 4) => {
            let (addr, n) = read_ipv6(buf)?;
            (Host::IPv6(addr), n)
        }
        _ => {
            return Err(AddressError::UnknownAddressType {
                addr_type,
                protocol,
            })
        }
    };
    Ok((host, consumed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_port_big_endian() {
        let (port, n) = read_port(&[0x01, 0xBB]).unwrap();
        assert_eq!(port, 443);
        assert_eq!(n, 2);
        assert_eq!(read_port(&[0x00, 0x50]).unwrap().0, 80);
    }

    #[test]
    fn read_port_truncated() {
        assert_eq!(
            read_port(&[0x01]),
            Err(AddressError::Truncated {
                needed: 2,
                remaining: 1
            })
        );
        assert!(matches!(
            read_port(&[]),
            Err(AddressError::Truncated { .. })
        ));
    }

    #[test]
    fn read_ipv4_addr() {
        let (addr, n) = read_ipv4(&[1, 2, 3, 4, 9]).unwrap();
        assert_eq!(addr, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(n, 4);
        assert!(matches!(
            read_ipv4(&[1, 2, 3]),
            Err(AddressError::Truncated { .. })
        ));
    }

    #[test]
    fn read_ipv6_addr() {
        let bytes: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ];
        let (addr, n) = read_ipv6(&bytes).unwrap();
        assert_eq!(addr, Ipv6Addr::from(bytes));
        assert_eq!(n, 16);
        assert!(matches!(
            read_ipv6(&bytes[..15]),
            Err(AddressError::Truncated { .. })
        ));
    }

    #[test]
    fn read_domain_ok() {
        let buf = [11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'];
        let (domain, n) = read_domain(&buf).unwrap();
        assert_eq!(domain, "example.com");
        assert_eq!(n, 12);
    }

    #[test]
    fn read_domain_boundary_chars_ok() {
        // 0x21 '!' 与 0x7E '~' 均合法
        let buf = [2, 0x21, 0x7E];
        let (domain, n) = read_domain(&buf).unwrap();
        assert_eq!(domain, "!~");
        assert_eq!(n, 3);
    }

    #[test]
    fn read_domain_empty_len_errors() {
        assert_eq!(read_domain(&[0]), Err(AddressError::EmptyDomain));
        assert_eq!(
            read_domain(&[0, b'a']),
            Err(AddressError::EmptyDomain)
        );
    }

    #[test]
    fn read_domain_invalid_chars() {
        // 空格 0x20
        assert!(matches!(
            read_domain(&[3, b'a', 0x20, b'b']),
            Err(AddressError::InvalidDomainChar { byte: 0x20 })
        ));
        // 控制字符 0x00
        assert!(matches!(
            read_domain(&[2, b'a', 0x00]),
            Err(AddressError::InvalidDomainChar { byte: 0x00 })
        ));
        // 0x7F
        assert!(matches!(
            read_domain(&[2, b'a', 0x7F]),
            Err(AddressError::InvalidDomainChar { byte: 0x7F })
        ));
        // 高位字节 0x80
        assert!(matches!(
            read_domain(&[2, b'a', 0x80]),
            Err(AddressError::InvalidDomainChar { byte: 0x80 })
        ));
    }

    #[test]
    fn read_domain_truncated() {
        assert!(matches!(
            read_domain(&[5, b'a', b'b']),
            Err(AddressError::Truncated {
                needed: 5,
                remaining: 2
            })
        ));
        assert!(matches!(
            read_domain(&[]),
            Err(AddressError::Truncated { .. })
        ));
    }

    #[test]
    fn read_address_vless_types() {
        let (host, n) = read_address(&[1, 2, 3, 4], 1, Protocol::Vless).unwrap();
        assert_eq!(host, Host::IPv4(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(n, 4);

        let mut buf = vec![5];
        buf.extend_from_slice(b"a.com");
        let (host, n) = read_address(&buf, 2, Protocol::Vless).unwrap();
        assert_eq!(host, Host::Domain("a.com".to_string()));
        assert_eq!(n, 6);

        let (host, n) = read_address(&[0u8; 16], 3, Protocol::Vless).unwrap();
        assert_eq!(host, Host::IPv6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(n, 16);
    }

    #[test]
    fn read_address_trojan_types() {
        let (host, _) = read_address(&[1, 2, 3, 4], 1, Protocol::Trojan).unwrap();
        assert_eq!(host, Host::IPv4(Ipv4Addr::new(1, 2, 3, 4)));

        let mut buf = vec![4];
        buf.extend_from_slice(b"a.io");
        let (host, n) = read_address(&buf, 3, Protocol::Trojan).unwrap();
        assert_eq!(host, Host::Domain("a.io".to_string()));
        assert_eq!(n, 5);

        let (host, _) = read_address(&[0u8; 16], 4, Protocol::Trojan).unwrap();
        assert_eq!(host, Host::IPv6(Ipv6Addr::UNSPECIFIED));
    }

    #[test]
    fn read_address_protocol_mismatch() {
        // VLESS atyp=4 -> 未知地址类型
        assert_eq!(
            read_address(&[0u8; 16], 4, Protocol::Vless),
            Err(AddressError::UnknownAddressType {
                addr_type: 4,
                protocol: Protocol::Vless
            })
        );
        // Trojan atyp=2 -> 未知地址类型
        assert_eq!(
            read_address(&[3, b'a', b'.', b'c'], 2, Protocol::Trojan),
            Err(AddressError::UnknownAddressType {
                addr_type: 2,
                protocol: Protocol::Trojan
            })
        );
        // 未知类型 5
        assert!(matches!(
            read_address(&[0u8; 4], 5, Protocol::Vless),
            Err(AddressError::UnknownAddressType { addr_type: 5, .. })
        ));
        // 错误信息与 Go 版一致
        let err = read_address(&[0u8; 16], 4, Protocol::Vless).unwrap_err();
        assert_eq!(err.to_string(), "未知地址类型: 4 (协议: vless)");
    }

    #[test]
    fn target_address_display_and_accessors() {
        let t = TargetAddress::new(Host::IPv4(Ipv4Addr::new(10, 0, 0, 1)), 8080);
        assert_eq!(t.port(), 8080);
        assert_eq!(t.host_string(), "10.0.0.1");
        assert_eq!(t.to_string(), "10.0.0.1:8080");

        let t = TargetAddress::new(Host::Domain("example.com".to_string()), 443);
        assert_eq!(t.to_string(), "example.com:443");

        let t = TargetAddress::new(
            Host::IPv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        assert_eq!(t.to_string(), "[2001:db8::1]:443");
    }
}
