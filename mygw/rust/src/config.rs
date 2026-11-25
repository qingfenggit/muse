use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
pub struct Config {
    pub listen: String,
    pub users: Users,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub decoy_page: Option<String>,
    #[serde(default)]
    pub xhttp: Option<XhttpConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpConfig {
    pub path: String,
    pub mode: String,
    pub no_sse_header: bool,
    pub max_post_bytes: usize,
    pub max_buffered_posts: usize,
    pub max_buffered_bytes: usize,
    pub max_sessions: usize,
    pub session_timeout_secs: u64,
}

impl Default for XhttpConfig {
    fn default() -> Self {
        Self {
            path: "/xhttp".into(),
            mode: "packet-up".into(),
            no_sse_header: false,
            max_post_bytes: 1_000_000,
            max_buffered_posts: 30,
            max_buffered_bytes: 64 * 1024 * 1024,
            max_sessions: 256,
            session_timeout_secs: 120,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct Users {
    #[serde(default)]
    pub vless: Vec<String>,
    #[serde(default)]
    pub trojan: Vec<String>,
}

#[derive(Debug)]
pub enum ConfigError {
    Read { path: PathBuf, source: std::io::Error },
    Parse(serde_json::Error),
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Read { path, source } => {
                write!(f, "无法读取配置文件 {}: {}", path.display(), source)
            }
            ConfigError::Parse(source) => write!(f, "配置文件解析失败: {}", source),
            ConfigError::Invalid(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let content =
            std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
                path: path.to_path_buf(),
                source,
            })?;
        Config::from_str(&content)
    }

    pub fn from_str(content: &str) -> Result<Config, ConfigError> {
        let config: Config = serde_json::from_str(content).map_err(ConfigError::Parse)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        for uuid in &self.users.vless {
            if !is_valid_uuid(uuid) {
                return Err(ConfigError::Invalid("配置错误: 无效的 VLESS UUID".into()));
            }
        }
        for password in &self.users.trojan {
            if password.is_empty() {
                return Err(ConfigError::Invalid(
                    "配置错误: 存在空的 Trojan 密码".to_string(),
                ));
            }
        }
        if self.listen.is_empty() {
            return Err(ConfigError::Invalid(
                "配置错误: listen 不能为空".to_string(),
            ));
        }
        if let Some(xhttp) = &self.xhttp {
            if !xhttp.path.starts_with('/')
                || xhttp.path.contains(['?', '#', '%'])
                || xhttp.path.bytes().any(|byte| byte.is_ascii_control() || byte == b' ')
                || xhttp.path.trim_end_matches('/').is_empty()
            {
                return Err(ConfigError::Invalid("配置错误: xhttp.path 必须是绝对路径，不能包含 query、fragment、转义或空白".into()));
            }
            if xhttp.mode != "packet-up" {
                return Err(ConfigError::Invalid("配置错误: xhttp.mode 只支持 packet-up".into()));
            }
            if xhttp.max_post_bytes == 0
                || xhttp.max_post_bytes > 16 * 1024 * 1024
                || xhttp.max_buffered_posts == 0
                || xhttp.max_buffered_bytes < xhttp.max_post_bytes
                || xhttp.max_sessions == 0
                || xhttp.session_timeout_secs == 0
            {
                return Err(ConfigError::Invalid("配置错误: XHTTP 限额必须为正，max_post_bytes <= 16 MiB，max_buffered_bytes >= max_post_bytes".into()));
            }
        }
        Ok(())
    }
}

pub fn is_valid_uuid(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::parse_str(s).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_JSON: &str = r#"{
        "listen": "0.0.0.0:8080",
        "users": {
            "vless": ["b831381d-6324-4d53-ad4f-8cda48b30811"],
            "trojan": ["secret-password"]
        },
        "ws_path": "/ws"
    }"#;

    #[test]
    fn valid_uuids_accepted() {
        assert!(is_valid_uuid("b831381d-6324-4d53-ad4f-8cda48b30811"));
        assert!(is_valid_uuid("B831381D-6324-4D53-AD4F-8CDA48B30811"));
        assert!(is_valid_uuid("00000000-0000-0000-0000-000000000000"));
        assert!(is_valid_uuid("ffffffff-ffff-ffff-ffff-ffffffffffff"));
        let uppercase = "B831381D-6324-4D53-AD4F-8CDA48B30811";
        let json = VALID_JSON.replace("b831381d-6324-4d53-ad4f-8cda48b30811", uppercase);
        assert_eq!(Config::from_str(&json).unwrap().users.vless, [uppercase]);
    }

    #[test]
    fn invalid_uuids_rejected() {
        assert!(!is_valid_uuid(""));
        assert!(!is_valid_uuid("b831381d63244d53ad4f8cda48b30811"));
        assert!(!is_valid_uuid(&"a".repeat(36)));
        assert!(!is_valid_uuid(&format!(
            "{}-{}-{}-{}-{}",
            "a".repeat(8),
            "a".repeat(4),
            "a".repeat(4),
            "a".repeat(4),
            "a".repeat(11)
        )));
        assert!(!is_valid_uuid(&format!(
            "{}-{}-{}-{}-{}",
            "a".repeat(8),
            "a".repeat(4),
            "a".repeat(4),
            "a".repeat(4),
            "a".repeat(13)
        )));
        assert!(!is_valid_uuid("g831381d-6324-4d53-ad4f-8cda48b30811"));
        assert!(!is_valid_uuid("b831381d_6324-4d53-ad4f-8cda48b30811"));
        assert!(!is_valid_uuid("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz"));
    }

    #[test]
    fn parse_valid_config() {
        let cfg = Config::from_str(VALID_JSON).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:8080");
        assert_eq!(cfg.ws_path, "/ws");
        assert_eq!(cfg.users.vless, vec!["b831381d-6324-4d53-ad4f-8cda48b30811"]);
        assert_eq!(cfg.users.trojan, vec!["secret-password".to_string()]);
    }

    #[test]
    fn ws_path_optional() {
        let json = r#"{"listen": "0.0.0.0:8080", "users": {"vless": [], "trojan": []}}"#;
        let cfg = Config::from_str(json).unwrap();
        assert_eq!(cfg.ws_path, "");
    }

    #[test]
    fn decoy_page_optional() {
        let cfg = Config::from_str(r#"{"listen":"127.0.0.1:1","users":{},"decoy_page":"page.html"}"#).unwrap();
        assert_eq!(cfg.decoy_page.as_deref(), Some("page.html"));
        let cfg = Config::from_str(r#"{"listen":"127.0.0.1:1","users":{}}"#).unwrap();
        assert_eq!(cfg.decoy_page, None);
    }

    #[test]
    fn xhttp_opt_in_and_limits() {
        assert!(Config::from_str(VALID_JSON).unwrap().xhttp.is_none());
        let cfg = Config::from_str(r#"{"listen":"127.0.0.1:1","users":{},"xhttp":{}}"#).unwrap();
        let xhttp = cfg.xhttp.unwrap();
        assert_eq!(xhttp.path, "/xhttp");
        assert_eq!(xhttp.mode, "packet-up");
        assert!(!xhttp.no_sse_header);
        assert_eq!(xhttp.max_post_bytes, 1_000_000);
        for invalid in [
            r#"{"path":"relative"}"#,
            r#"{"path":"/"}"#,
            r#"{"path":"/xhttp?http=proxy"}"#,
            r#"{"path":"/xhttp%2f"}"#,
            r#"{"mode":"stream-up"}"#,
            r#"{"max_sessions":0}"#,
            r#"{"max_post_bytes":0}"#,
            r#"{"max_post_bytes":16777217}"#,
            r#"{"max_buffered_posts":0}"#,
            r#"{"max_buffered_bytes":1}"#,
            r#"{"session_timeout_secs":0}"#,
            r#"{"typo":true}"#,
        ] {
            let json = format!(r#"{{"listen":"127.0.0.1:1","users":{{}},"xhttp":{invalid}}}"#);
            assert!(Config::from_str(&json).is_err(), "{invalid}");
        }
    }

    #[test]
    fn missing_listen_errors() {
        let json = r#"{"users": {"vless": [], "trojan": []}, "ws_path": "/ws"}"#;
        assert!(Config::from_str(json).is_err());
    }

    #[test]
    fn missing_users_errors() {
        let json = r#"{"listen": "0.0.0.0:8080", "ws_path": "/ws"}"#;
        assert!(Config::from_str(json).is_err());
    }

    #[test]
    fn malformed_json_errors() {
        assert!(Config::from_str("{ not json").is_err());
    }

    #[test]
    fn invalid_uuid_in_config_errors() {
        let json = r#"{
            "listen": "0.0.0.0:8080",
            "users": {"vless": ["not-a-uuid"], "trojan": []},
            "ws_path": "/ws"
        }"#;
        let err = Config::from_str(json).unwrap_err();
        assert!(err.to_string().contains("VLESS UUID"));
    }

    #[test]
    fn empty_trojan_password_errors() {
        let json = r#"{
            "listen": "0.0.0.0:8080",
            "users": {"vless": [], "trojan": [""]},
            "ws_path": "/ws"
        }"#;
        let err = Config::from_str(json).unwrap_err();
        assert!(err.to_string().contains("Trojan"));
    }

    #[test]
    fn empty_listen_errors() {
        let json = r#"{
            "listen": "",
            "users": {"vless": [], "trojan": []},
            "ws_path": "/ws"
        }"#;
        let err = Config::from_str(json).unwrap_err();
        assert!(err.to_string().contains("listen"));
    }

    #[test]
    fn load_missing_file_errors() {
        assert!(Config::load(Path::new("/nonexistent/mygw-config.json")).is_err());
    }

    #[test]
    fn load_from_file_success() {
        let path =
            std::env::temp_dir().join(format!("mygw-test-config-{}.json", std::process::id()));
        std::fs::write(&path, VALID_JSON).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:8080");
        assert_eq!(cfg.ws_path, "/ws");
        std::fs::remove_file(&path).ok();
    }
}
