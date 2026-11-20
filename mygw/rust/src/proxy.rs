//! 代理参数解析：对应 Go 版 parseProxyParams / getParam / parseCreds。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyType {
    Direct,
    Socks5,
    Http,
    ProxyIp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyParams {
    pub proxy_type: ProxyType,
    pub addr: String,
    pub user: String,
    pub pass: String,
}

/// 解析路径/query 中的代理参数，优先级 socks5 > proxyip > http；
/// 三个 key 都没有非空值时返回 Direct（addr/user/pass 均为空串）。
pub fn parse_proxy_params(path: &str, query: &str) -> ProxyParams {
    let nonempty = |key| get_param(path, query, key).filter(|value| !value.is_empty());
    let (proxy_type, raw) = if let Some(value) = nonempty("socks5") {
        (ProxyType::Socks5, value)
    } else if let Some(value) = nonempty("proxyip") {
        (ProxyType::ProxyIp, value)
    } else if let Some(value) = nonempty("http") {
        (ProxyType::Http, value)
    } else {
        return ProxyParams {
            proxy_type: ProxyType::Direct,
            addr: String::new(),
            user: String::new(),
            pass: String::new(),
        };
    };
    let (addr, user, pass) = parse_creds(&raw);
    ProxyParams {
        proxy_type,
        addr,
        user,
        pass,
    }
}

/// 取参数值：先看路径是否含 "/key="，有则取其后的值；否则回退到 query。
pub fn get_param(path: &str, query: &str, key: &str) -> Option<String> {
    let marker = format!("/{}=", key);
    if let Some(pos) = path.find(&marker) {
        let raw = &path[pos + marker.len()..];
        // 路径取值规则（有意修复 Go 版的 bug，并在此注明）：
        // 若 key= 之后的值含 "://"，取到 host 结束（"://" 之后第一个 "/" 之前），
        // 不要像 Go 那样按 "/" 截断（会把 "http://host:port/..." 截成 "http:"）；
        // 若不含 "://"，则取到下一个 "/" 之前。
        return Some(match raw.find("://") {
            Some(scheme_end) => {
                let after_scheme = &raw[scheme_end + 3..];
                match after_scheme.find('/') {
                    Some(slash) => raw[..scheme_end + 3 + slash].to_string(),
                    None => raw.to_string(),
                }
            }
            None => match raw.find('/') {
                Some(slash) => raw[..slash].to_string(),
                None => raw.to_string(),
            },
        });
    }
    // 与 Go URL.Query().Get 一样，跳过无效字段并取第一个匹配值。
    for part in query.split('&') {
        if part.is_empty() || part.contains(';') {
            continue;
        }
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        if decode_url_component(name, true).as_deref() == Some(key) {
            if let Some(value) = decode_url_component(value, true) {
                return Some(value);
            }
        }
    }
    None
}

pub fn decode_url_component(raw: &str, query: bool) -> Option<String> {
    let mut bytes = raw.bytes();
    let mut decoded = Vec::with_capacity(raw.len());
    while let Some(byte) = bytes.next() {
        let byte = match byte {
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                ((high << 4) | low) as u8
            }
            b'+' if query => b' ',
            _ => byte,
        };
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok()
}

/// 拆凭据：把参数值拆成 (host, user, pass)。
pub fn parse_creds(s: &str) -> (String, String, String) {
    if let Some(scheme_end) = s.find("://") {
        // 形如 scheme://[user[:pass]@]host[:port][/...]
        let rest = &s[scheme_end + 3..];
        let authority = match rest.find('/') {
            Some(slash) => &rest[..slash],
            None => rest,
        };
        if authority.is_empty() {
            // 解析失败：整体当 host
            return (s.to_string(), String::new(), String::new());
        }
        if let Some(at) = authority.rfind('@') {
            let userinfo = &authority[..at];
            let host = &authority[at + 1..];
            if host.is_empty() {
                // 解析失败：整体当 host
                return (s.to_string(), String::new(), String::new());
            }
            // userinfo 里第一个 ':' 分出 pass；没有 ':' 则 pass 为空
            let (user, pass) = match userinfo.find(':') {
                Some(colon) => (
                    userinfo[..colon].to_string(),
                    userinfo[colon + 1..].to_string(),
                ),
                None => (userinfo.to_string(), String::new()),
            };
            (host.to_string(), user, pass)
        } else {
            (authority.to_string(), String::new(), String::new())
        }
    } else if let Some(at) = s.rfind('@') {
        // 不含 "://"：按最后一个 '@' 切一次（user:pass@host）
        let cred = &s[..at];
        let host = &s[at + 1..];
        // '@' 前的部分只有恰好含一个 ':' 才拆成 user/pass，否则整体当 host、无凭据
        if cred.matches(':').count() == 1 {
            if let Some(colon) = cred.find(':') {
                return (
                    host.to_string(),
                    cred[..colon].to_string(),
                    cred[colon + 1..].to_string(),
                );
            }
        }
        (s.to_string(), String::new(), String::new())
    } else {
        // 其它：整体当 host，无凭据
        (s.to_string(), String::new(), String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_socks5_over_proxyip_and_http() {
        let p = parse_proxy_params("/ws/socks5=s5/proxyip=p/http=h", "");
        assert_eq!(p.proxy_type, ProxyType::Socks5);
        assert_eq!(p.addr, "s5");
    }

    #[test]
    fn priority_proxyip_over_http() {
        let p = parse_proxy_params("/ws/proxyip=pp/http=hh", "");
        assert_eq!(p.proxy_type, ProxyType::ProxyIp);
        assert_eq!(p.addr, "pp");
    }

    #[test]
    fn http_only_from_path() {
        let p = parse_proxy_params("/ws/http=hh:8080", "");
        assert_eq!(p.proxy_type, ProxyType::Http);
        assert_eq!(p.addr, "hh:8080");
    }

    #[test]
    fn query_fallback_when_not_in_path() {
        let p = parse_proxy_params("/ws", "a=1&http=hh:8080&b=2");
        assert_eq!(p.proxy_type, ProxyType::Http);
        assert_eq!(p.addr, "hh:8080");
    }

    #[test]
    fn query_decodes_keys_values_and_plus() {
        let params = parse_proxy_params("/ws", "s%6Fcks5=user%3Ahello+world%2B%40host%3A1080");
        assert_eq!(params.proxy_type, ProxyType::Socks5);
        assert_eq!(params.addr, "host:1080");
        assert_eq!(params.user, "user");
        assert_eq!(params.pass, "hello world+");
        assert_eq!(
            get_param("/ws", "http=bad%ZZ&http=bad;value&http=good%3A80&http=other", "http"),
            Some("good:80".to_string())
        );
    }

    #[test]
    fn empty_values_fall_through_in_priority_order() {
        assert_eq!(parse_proxy_params("/ws", "socks5=").proxy_type, ProxyType::Direct);
        assert_eq!(
            parse_proxy_params("/ws", "socks5=&proxyip=host&http=other").proxy_type,
            ProxyType::ProxyIp
        );
        let params = parse_proxy_params("/ws/socks5=", "socks5=ignored&proxyip=&http=host");
        assert_eq!(params.proxy_type, ProxyType::Http);
        assert_eq!(params.addr, "host");
        assert_eq!(
            parse_proxy_params("/ws", "socks5=&socks5=ignored").proxy_type,
            ProxyType::Direct
        );
    }

    #[test]
    fn path_socks5_with_creds() {
        let p = parse_proxy_params("/socks5=user:pass@host", "");
        assert_eq!(p.proxy_type, ProxyType::Socks5);
        assert_eq!(p.addr, "host");
        assert_eq!(p.user, "user");
        assert_eq!(p.pass, "pass");
    }

    #[test]
    fn path_http_scheme_keeps_full_host_port() {
        // 修复用例：Go 版会按 '/' 截成 "http:"，Rust 版取到完整 host:port
        let v = get_param("/ws/http=http://host:port/some/path", "", "http");
        assert_eq!(v, Some("http://host:port".to_string()));
        let p = parse_proxy_params("/ws/http=http://host:port/some/path", "");
        assert_eq!(p.proxy_type, ProxyType::Http);
        assert_eq!(p.addr, "host:port");
    }

    #[test]
    fn query_socks5_scheme_with_creds() {
        let p = parse_proxy_params("/ws", "socks5=socks5://user:pass@host:1080");
        assert_eq!(p.proxy_type, ProxyType::Socks5);
        assert_eq!(p.addr, "host:1080");
        assert_eq!(p.user, "user");
        assert_eq!(p.pass, "pass");
    }

    #[test]
    fn parse_creds_scheme_form() {
        assert_eq!(
            parse_creds("socks5://user:pass@host:1080"),
            ("host:1080".to_string(), "user".to_string(), "pass".to_string())
        );
        assert_eq!(
            parse_creds("http://user@host:8080/path"),
            ("host:8080".to_string(), "user".to_string(), "".to_string())
        );
        assert_eq!(
            parse_creds("http://host:8080/path"),
            ("host:8080".to_string(), "".to_string(), "".to_string())
        );
    }

    #[test]
    fn parse_creds_user_pass_at_form() {
        assert_eq!(
            parse_creds("user:pass@host"),
            ("host".to_string(), "user".to_string(), "pass".to_string())
        );
        // '@' 前不止一个 ':'，整体当 host
        assert_eq!(
            parse_creds("a:b:c@host"),
            ("a:b:c@host".to_string(), "".to_string(), "".to_string())
        );
    }

    #[test]
    fn parse_creds_plain_host_form() {
        assert_eq!(
            parse_creds("host:8080"),
            ("host:8080".to_string(), "".to_string(), "".to_string())
        );
        assert_eq!(
            parse_creds("host"),
            ("host".to_string(), "".to_string(), "".to_string())
        );
    }

    #[test]
    fn empty_input_returns_direct() {
        let p = parse_proxy_params("", "");
        assert_eq!(p.proxy_type, ProxyType::Direct);
        assert_eq!(p.addr, "");
        assert_eq!(p.user, "");
        assert_eq!(p.pass, "");
        assert_eq!(get_param("", "", "socks5"), None);
    }
}
