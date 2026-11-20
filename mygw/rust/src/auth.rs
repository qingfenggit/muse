//! 协议鉴权辅助函数。
//!
//! 网络层尚未接入；鉴权失败时应直接丢弃请求，不得向客户端写入任何字节。

use sha2::{Digest, Sha224};
use std::collections::HashSet;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// 计算密码的 SHA-224 摘要，并返回 56 个字符的小写十六进制字符串。
pub fn sha224_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    let mut hex = String::with_capacity(56);
    for byte in digest.iter() {
        hex.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        hex.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    hex
}

/// 校验 8-4-4-4-12 格式的 UUID，接受大小写十六进制字符。
pub fn is_valid_uuid(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    if bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return false;
    }

    let groups = [(0, 8), (9, 13), (14, 18), (19, 23), (24, 36)];
    groups
        .into_iter()
        .all(|(start, end)| bytes[start..end].iter().all(u8::is_ascii_hexdigit))
}

/// 校验 Trojan 鉴权头：56 字节小写/大写十六进制摘要加 CRLF。
///
/// 白名单保存小写摘要；认证时将输入转小写后直接查找。
pub fn trojan_auth_ok(buf: &[u8], allowed: &HashSet<String>) -> bool {
    if buf.get(56..58) != Some(b"\r\n") {
        return false;
    }

    let mut digest = [0; 56];
    digest.copy_from_slice(&buf[..56]);
    digest.make_ascii_lowercase();
    digest.iter().all(u8::is_ascii_hexdigit)
        && std::str::from_utf8(&digest).is_ok_and(|hash| allowed.contains(hash))
}

/// 校验 VLESS UUID：格式合法且存在于允许集合中。
pub fn vless_auth_ok(uuid: &str, allowed: &HashSet<String>) -> bool {
    is_valid_uuid(uuid) && allowed.contains(uuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn trojan_request() -> Vec<u8> {
        let mut buf = sha224_hex("secret-password").into_bytes();
        buf.extend_from_slice(b"\r\n");
        buf
    }

    #[test]
    fn trojan_auth_accepts_valid_request() {
        let buf = trojan_request();
        let expected = HashSet::from([sha224_hex("secret-password")]);
        assert!(trojan_auth_ok(&buf, &expected));
    }

    #[test]
    fn trojan_auth_rejects_invalid_hex() {
        let mut buf = trojan_request();
        buf[0] = b'g';
        assert!(!trojan_auth_ok(&buf, &HashSet::from([sha224_hex("secret-password")])));
    }

    #[test]
    fn trojan_auth_rejects_invalid_crlf() {
        let mut buf = trojan_request();
        buf[56] = b'\n';
        assert!(!trojan_auth_ok(&buf, &HashSet::from([sha224_hex("secret-password")])));
    }

    #[test]
    fn trojan_auth_rejects_short_input() {
        let buf = trojan_request();
        assert!(!trojan_auth_ok(&buf[..57], &HashSet::from([sha224_hex("secret-password")])));
    }

    #[test]
    fn uuid_accepts_valid_formats() {
        assert!(is_valid_uuid(VALID_UUID));
        assert!(is_valid_uuid(&VALID_UUID.to_uppercase()));
        assert!(is_valid_uuid("00000000-0000-0000-0000-000000000000"));
    }

    #[test]
    fn uuid_rejects_invalid_format() {
        assert!(!is_valid_uuid("g831381d-6324-4d53-ad4f-8cda48b30811"));
        assert!(!is_valid_uuid(
            "b831381d-6324-4d53-ad4f-8cda48b3081g"
        ));
        assert!(!is_valid_uuid(
            "b831381d_6324-4d53-ad4f-8cda48b30811"
        ));
    }

    #[test]
    fn uuid_rejects_invalid_length() {
        assert!(!is_valid_uuid("b831381d-6324-4d53-ad4f-8cda48b3081"));
        assert!(!is_valid_uuid(&format!("{}-", VALID_UUID)));
    }

    #[test]
    fn vless_auth_checks_membership() {
        let allowed = HashSet::from([VALID_UUID.to_string()]);
        assert!(vless_auth_ok(VALID_UUID, &allowed));
        assert!(!vless_auth_ok("00000000-0000-0000-0000-000000000000", &allowed));
    }

    #[test]
    fn vless_auth_rejects_malformed_uuid_before_membership_check() {
        let allowed = HashSet::from(["not-a-uuid".to_string()]);
        assert!(!vless_auth_ok("not-a-uuid", &allowed));
    }
}
