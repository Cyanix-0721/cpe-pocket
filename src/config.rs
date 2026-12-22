use serde::Deserialize;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_cpe_url")]
    pub cpe_url: String,
    #[serde(default = "default_username")]
    pub username: String,
    #[serde(default = "default_listen_addr", alias = "listen")]
    pub listen_addr: String,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
}

fn default_cpe_url() -> String {
    "http://192.168.8.1".to_string()
}

fn default_username() -> String {
    "admin".to_string()
}

fn default_listen_addr() -> String {
    "127.0.0.1:8088".to_string()
}

fn default_idle_timeout() -> u64 {
    600
}

impl AppConfig {
    pub fn load(explicit_path: Option<&str>) -> Result<Self, String> {
        let path = if let Some(p) = explicit_path {
            PathBuf::from(p)
        } else {
            let cwd_cfg = PathBuf::from("config.toml");
            if cwd_cfg.exists() {
                cwd_cfg
            } else if let Ok(exe) = std::env::current_exe() {
                let exe_dir = exe.parent().unwrap_or_else(|| Path::new("."));
                let beside_exe = exe_dir.join("config.toml");
                if beside_exe.exists() {
                    beside_exe
                } else {
                    exe_dir.parent().unwrap_or(exe_dir).join("config.toml")
                }
            } else {
                cwd_cfg
            }
        };

        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("无法读取配置文件 {}: {}", path.display(), e))?;
        if raw
            .lines()
            .any(|line| line.trim_start().starts_with("password"))
        {
            eprintln!("[cpe-pocket] 注意：config.toml 里的 password 字段已废弃并被忽略；请在网页登录页输入 CPE 管理密码。");
        }
        let mut cfg: AppConfig =
            toml::from_str(&raw).map_err(|e| format!("配置文件格式错误: {}", e))?;
        cfg.cpe_url = cfg.cpe_url.trim_end_matches('/').to_string();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.cpe_url.is_empty() {
            return Err("cpe_url 不能为空".to_string());
        }
        if !self.cpe_url.starts_with("http://") {
            return Err(format!(
                "cpe_url 需以 http:// 开头（CPE 只提供局域网明文 HTTP）: {}",
                self.cpe_url
            ));
        }
        if self.username.trim().is_empty() {
            return Err("username 不能为空".to_string());
        }
        self.listen_addr
            .parse::<SocketAddr>()
            .map_err(|e| format!("listen_addr 不是合法的 IP:端口 地址: {}", e))?;
        Ok(())
    }
}
