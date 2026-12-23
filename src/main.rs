mod config;
mod huawei;

use config::AppConfig;
use huawei::HuaweiClient;
use serde::Deserialize;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Response, Server, StatusCode};

const INDEX_HTML: &str = include_str!("../web/index.html");

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

#[derive(Deserialize)]
struct NetModeReq {
    network_mode: String,
    #[serde(default = "default_band")]
    network_band: String,
    #[serde(default = "default_lte_band")]
    lte_band: String,
}

fn default_band() -> String {
    "3FFFFFFF".to_string()
}

fn default_lte_band() -> String {
    "7FFFFFFFFFFFFFFF".to_string()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn with_no_store(response: Response<Cursor<Vec<u8>>>) -> Response<Cursor<Vec<u8>>> {
    match Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]) {
        Ok(header) => response.with_header(header),
        Err(_) => response,
    }
}

fn json_resp(status: u16, body: String) -> Response<Cursor<Vec<u8>>> {
    let response = Response::from_string(body).with_status_code(StatusCode(status));
    let response = match Header::from_bytes(
        &b"Content-Type"[..],
        &b"application/json; charset=utf-8"[..],
    ) {
        Ok(header) => response.with_header(header),
        Err(_) => response,
    };
    with_no_store(response)
}

fn html_resp(body: &str) -> Response<Cursor<Vec<u8>>> {
    let response = Response::from_string(body);
    let response = match Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
    {
        Ok(header) => response.with_header(header),
        Err(_) => response,
    };
    with_no_store(response)
}

fn error_resp(status: u16, message: &str) -> Response<Cursor<Vec<u8>>> {
    json_resp(status, serde_json::json!({ "error": message }).to_string())
}

fn api_error_status(message: &str) -> u16 {
    if message.contains("未登录") {
        401
    } else {
        502
    }
}

fn lock_client(client: &Arc<Mutex<HuaweiClient>>) -> MutexGuard<'_, HuaweiClient> {
    match client.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn config_path_from_args(args: &[String]) -> Option<&str> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--config" || args[i] == "-c" {
            return args.get(i + 1).map(String::as_str);
        }
        if let Some(value) = args[i].strip_prefix("--config=") {
            return Some(value);
        }
        i += 1;
    }
    None
}

fn spawn_idle_watchdog(timeout_secs: u64, last_active: Arc<AtomicU64>) {
    if timeout_secs == 0 {
        return;
    }
    let tick = timeout_secs.clamp(1, 15);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(tick));
        let idle = now_secs().saturating_sub(last_active.load(Ordering::Relaxed));
        if idle >= timeout_secs {
            eprintln!("[cpe-pocket] 空闲超过 {} 秒，自动退出。", timeout_secs);
            std::process::exit(0);
        }
    });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg_path = config_path_from_args(&args);

    let cfg = match AppConfig::load(cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[cpe-pocket] {}", e);
            std::process::exit(1);
        }
    };

    let last_active = Arc::new(AtomicU64::new(now_secs()));
    spawn_idle_watchdog(cfg.idle_timeout_secs, Arc::clone(&last_active));

    let client = Arc::new(Mutex::new(HuaweiClient::new(
        cfg.cpe_url.clone(),
        cfg.username.clone(),
    )));

    let server = match Server::http(&cfg.listen_addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[cpe-pocket] 监听 {} 失败: {}", cfg.listen_addr, e);
            std::process::exit(1);
        }
    };

    eprintln!(
        "[cpe-pocket] 已启动 -> http://{} (目标 CPE: {}, 空闲退出: {}s)",
        cfg.listen_addr, cfg.cpe_url, cfg.idle_timeout_secs
    );

    for mut request in server.incoming_requests() {
        last_active.store(now_secs(), Ordering::Relaxed);
        let method = request.method().clone();
        let raw_url = request.url().to_string();
        let path = raw_url
            .split('?')
            .next()
            .unwrap_or(raw_url.as_str())
            .to_string();

        match (method, path.as_str()) {
            (Method::Get, "/") | (Method::Get, "/index.html") => {
                let _ = request.respond(html_resp(INDEX_HTML));
            }
            (Method::Get, "/api/session") => {
                let authenticated = lock_client(&client).is_logged_in();
                let body = serde_json::json!({ "authenticated": authenticated }).to_string();
                let _ = request.respond(json_resp(200, body));
            }
            (Method::Post, "/api/login") => {
                let mut content = String::new();
                if let Err(e) = request.as_reader().read_to_string(&mut content) {
                    let _ = request.respond(error_resp(400, &format!("读取请求体失败: {}", e)));
                    continue;
                }
                match serde_json::from_str::<LoginReq>(&content) {
                    Ok(payload) => {
                        if payload.password.is_empty() {
                            let _ = request.respond(error_resp(400, "密码不能为空"));
                            continue;
                        }
                        let result = {
                            let mut c = lock_client(&client);
                            c.set_password(&payload.password);
                            c.login()
                        };
                        match result {
                            Ok(()) => {
                                let _ = request.respond(json_resp(200, r#"{"ok":true}"#.into()));
                            }
                            Err(e) => {
                                lock_client(&client).clear_credentials();
                                let _ =
                                    request.respond(error_resp(401, &format!("登录失败：{}", e)));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = request.respond(error_resp(400, &format!("参数错误: {}", e)));
                    }
                }
            }
            (Method::Post, "/api/logout") => {
                lock_client(&client).clear_credentials();
                let _ = request.respond(json_resp(200, r#"{"ok":true}"#.into()));
            }
            (Method::Get, "/api/dashboard") => {
                let result = {
                    let mut c = lock_client(&client);
                    c.get_dashboard()
                };
                match result {
                    Ok(value) => {
                        let _ = request.respond(json_resp(200, value.to_string()));
                    }
                    Err(e) => {
                        let _ = request.respond(error_resp(api_error_status(&e), &e));
                    }
                }
            }
            (Method::Get, "/api/sms") => {
                let result = {
                    let mut c = lock_client(&client);
                    c.get_sms_list(20)
                };
                match result {
                    Ok(list) => {
                        let body = serde_json::json!({ "messages": list }).to_string();
                        let _ = request.respond(json_resp(200, body));
                    }
                    Err(e) => {
                        let _ = request.respond(error_resp(api_error_status(&e), &e));
                    }
                }
            }
            (Method::Post, "/api/net-mode") => {
                let mut content = String::new();
                if let Err(e) = request.as_reader().read_to_string(&mut content) {
                    let _ = request.respond(error_resp(400, &format!("读取请求体失败: {}", e)));
                    continue;
                }
                match serde_json::from_str::<NetModeReq>(&content) {
                    Ok(payload) => {
                        let result = {
                            let mut c = lock_client(&client);
                            c.set_network_mode(
                                &payload.network_mode,
                                &payload.network_band,
                                &payload.lte_band,
                            )
                        };
                        match result {
                            Ok(()) => {
                                let _ = request.respond(json_resp(200, r#"{"ok":true}"#.into()));
                            }
                            Err(e) => {
                                let _ = request.respond(error_resp(api_error_status(&e), &e));
                            }
                        }
                    }
                    Err(e) => {
                        let _ = request.respond(error_resp(400, &format!("参数错误: {}", e)));
                    }
                }
            }
            (Method::Post, "/api/reboot") => {
                let result = {
                    let mut c = lock_client(&client);
                    c.reboot()
                };
                match result {
                    Ok(()) => {
                        let _ = request.respond(json_resp(200, r#"{"ok":true}"#.into()));
                    }
                    Err(e) => {
                        let _ = request.respond(error_resp(api_error_status(&e), &e));
                    }
                }
            }
            (Method::Post, "/api/shutdown") => {
                let _ = request.respond(json_resp(200, r#"{"ok":true}"#.into()));
                thread::spawn(|| {
                    thread::sleep(Duration::from_millis(200));
                    std::process::exit(0);
                });
            }
            _ => {
                let _ = request.respond(json_resp(404, r#"{"error":"Not Found"}"#.into()));
            }
        }
    }
}
