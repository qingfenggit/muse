mod address;
mod auth;
mod config;
mod proxy;
mod server;
mod upstream;
mod xhttp;

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format(|buf, record| {
            if record.target() == "mygw" || record.target().starts_with("mygw::") {
                writeln!(buf, "{} {} {}", record.level(), record.target(), record.args())?;
            }
            Ok(())
        })
        .init();

    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config.json".to_string());

    let config = match config::Config::load(Path::new(&config_path)) {
        Ok(config) => config,
        Err(err) => {
            match err {
                config::ConfigError::Read { source, .. } => {
                    log::error!("无法读取配置文件: {:?}", source.kind());
                }
                config::ConfigError::Parse(source) => {
                    log::error!("配置文件解析失败: 第 {} 行第 {} 列", source.line(), source.column());
                }
                config::ConfigError::Invalid(reason) => log::error!("{reason}"),
            }
            return ExitCode::FAILURE;
        }
    };

    if config.ws_path.is_empty() {
        log::warn!("未配置 ws_path，任意路径均可发起 WebSocket 连接");
    }

    let vless_users: HashSet<String> = config
        .users
        .vless
        .iter()
        .map(|uuid| uuid.to_ascii_lowercase())
        .collect();
    let trojan_users: HashSet<String> = config
        .users
        .trojan
        .iter()
        .map(|password| auth::sha224_hex(password))
        .collect();

    if let Err(err) = server::serve(config, vless_users, trojan_users).await {
        log::error!("服务运行失败: {:?}", err.kind());
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
