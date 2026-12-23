use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use quick_xml::events::Event;
use quick_xml::Reader;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

const STATE_LOGIN_MAX_ATTEMPTS: usize = 5;
const STATE_LOGIN_RETRY_DELAYS_MS: [u64; 4] = [100, 200, 300, 400];

#[derive(Debug)]
enum ScramError {
    Unavailable(String),
    Auth(String),
}

impl ScramError {
    fn into_message(self) -> String {
        match self {
            Self::Unavailable(message) | Self::Auth(message) => message,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ScramProof {
    client_proof: String,
    expected_server_signature: String,
}

pub struct HuaweiClient {
    base_url: String,
    username: String,
    password: String,
    agent: ureq::Agent,
    session_cookie: String,
    token: String,
    logged_in: bool,
}

impl HuaweiClient {
    pub fn new(base_url: String, username: String) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(10))
            .timeout_write(Duration::from_secs(5))
            .build();
        Self {
            base_url,
            username,
            password: String::new(),
            agent,
            session_cookie: String::new(),
            token: String::new(),
            logged_in: false,
        }
    }

    /// 在面板登录页提交密码后调用：把密码放进内存并清掉旧会话，让下一次 login 用新密码。
    pub fn set_password(&mut self, password: &str) {
        self.password = password.to_string();
        self.logged_in = false;
        self.session_cookie.clear();
        self.token.clear();
    }

    /// 退出登录：清掉内存里的密码与 CPE 会话。
    pub fn clear_credentials(&mut self) {
        self.password.clear();
        self.logged_in = false;
        self.session_cookie.clear();
        self.token.clear();
    }

    pub fn is_logged_in(&self) -> bool {
        self.logged_in
    }

    fn refresh_ses_tok(&mut self) -> Result<(), String> {
        let url = format!("{}/api/webserver/SesTokInfo", self.base_url);
        let resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| format!("请求 SesTokInfo 失败: {}", e))?;
        self.capture_headers(&resp);
        let body = resp
            .into_string()
            .map_err(|e| format!("读取 SesTokInfo 响应失败: {}", e))?;
        let map = parse_flat_xml(&body)?;

        if let Some(ses) = map.get("SesInfo") {
            if let Some(cookie) = normalize_session_cookie(ses) {
                self.session_cookie = cookie;
            }
        }
        if let Some(tok) = map.get("TokInfo") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                self.token = trimmed.to_string();
            }
        }
        if self.session_cookie.is_empty() || self.token.is_empty() {
            return Err("未能从 SesTokInfo 获取有效 SessionID 或 TokInfo".to_string());
        }
        Ok(())
    }

    fn capture_headers(&mut self, resp: &ureq::Response) {
        for cookie in resp.all("Set-Cookie") {
            if let Some(part) = cookie.split(';').next() {
                let p = part.trim();
                if p.starts_with("SessionID=") && p.len() > "SessionID=".len() {
                    self.session_cookie = p.to_string();
                }
            }
        }
        for header_name in [
            "__RequestVerificationToken",
            "__RequestVerificationTokenone",
            "__RequestVerificationTokentwo",
        ] {
            for val in resp.all(header_name) {
                if let Some(first) = first_token(val) {
                    self.token = first.to_string();
                    return;
                }
            }
        }
    }

    fn get_xml_raw(&mut self, path: &str) -> Result<String, String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.agent.get(&url);
        if !self.session_cookie.is_empty() {
            req = req.set("Cookie", &self.session_cookie);
        }
        if !self.token.is_empty() {
            req = req.set("__RequestVerificationToken", &self.token);
        }
        let resp = req
            .call()
            .map_err(|e| format!("GET {} 失败: {}", path, e))?;
        self.capture_headers(&resp);
        resp.into_string()
            .map_err(|e| format!("读取 {} 响应失败: {}", path, e))
    }

    fn post_xml_raw(&mut self, path: &str, xml_body: &str) -> Result<String, String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .agent
            .post(&url)
            .set("Content-Type", "application/xml; charset=UTF-8")
            .set("X-Requested-With", "XMLHttpRequest");
        if !self.session_cookie.is_empty() {
            req = req.set("Cookie", &self.session_cookie);
        }
        if !self.token.is_empty() {
            req = req.set("__RequestVerificationToken", &self.token);
        }
        let resp = req
            .send_string(xml_body)
            .map_err(|e| format!("POST {} 失败: {}", path, e))?;
        self.capture_headers(&resp);
        resp.into_string()
            .map_err(|e| format!("读取 {} 响应失败: {}", path, e))
    }

    fn get_state_login_with_retry(&mut self) -> Result<String, String> {
        let mut last_err = String::new();
        for attempt in 0..STATE_LOGIN_MAX_ATTEMPTS {
            match self.get_xml_raw("/api/user/state-login") {
                Ok(body) => return Ok(body),
                Err(err) => {
                    last_err = err;
                    if let Some(delay) = STATE_LOGIN_RETRY_DELAYS_MS.get(attempt) {
                        std::thread::sleep(Duration::from_millis(*delay));
                    }
                }
            }
        }
        Err(last_err)
    }

    pub fn login(&mut self) -> Result<(), String> {
        if self.password.is_empty() {
            return Err("未登录：请先在面板登录页输入 CPE 管理密码".to_string());
        }
        self.logged_in = false;
        self.refresh_ses_tok()?;

        let state_xml = self.get_state_login_with_retry()?;
        let state = parse_flat_xml(&state_xml)?;
        if state.get("State").map(String::as_str) == Some("0") {
            self.logged_in = true;
            return Ok(());
        }

        let extern_password_type = state
            .get("extern_password_type")
            .map(String::as_str)
            .unwrap_or("0");
        let password_type = state
            .get("password_type")
            .map(String::as_str)
            .unwrap_or("4");

        if extern_password_type == "1" {
            self.login_scram().map_err(ScramError::into_message)
        } else if password_type == "4" {
            self.login_type4()
        } else {
            match self.login_scram() {
                Ok(()) => Ok(()),
                Err(ScramError::Unavailable(reason)) => self
                    .login_type4()
                    .map_err(|err| format!("SCRAM 不可用（{}），旧登录失败: {}", reason, err)),
                Err(ScramError::Auth(reason)) => Err(reason),
            }
        }
    }

    /// 华为 SCRAM-SHA256 登录（适配 H153-381 extern_password_type=1）
    /// 注意：华为实现中两次 HMAC 的 key 与 msg 顺序与标准 RFC 5802 相反。
    fn login_scram(&mut self) -> Result<(), ScramError> {
        self.logged_in = false;
        let mut nonce_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let first_nonce = hex::encode(nonce_bytes);

        let challenge_req = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><username>{}</username><firstnonce>{}</firstnonce><mode>1</mode></request>",
            xml_escape(&self.username),
            first_nonce
        );
        let challenge_resp = self
            .post_xml_raw("/api/user/challenge_login", &challenge_req)
            .map_err(ScramError::Auth)?;
        if challenge_resp.contains("<error>") {
            let code = huawei_error_code(&challenge_resp).unwrap_or_default();
            let message = huawei_error_message(&challenge_resp, "challenge_login")
                .unwrap_or_else(|| "华为接口 challenge_login 返回错误".to_string());
            if code == "100002" || code == "100003" {
                return Err(ScramError::Unavailable(message));
            }
            return Err(ScramError::Auth(message));
        }
        let ch = parse_flat_xml(&challenge_resp).map_err(ScramError::Auth)?;

        let salt_hex = ch
            .get("salt")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ScramError::Unavailable("challenge_login 缺少 salt 字段".to_string()))?;
        let server_nonce = ch
            .get("servernonce")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ScramError::Unavailable("challenge_login 缺少 servernonce 字段".to_string())
            })?;
        let iterations: u32 = ch
            .get("iterations")
            .map(|value| value.trim())
            .and_then(|value| value.parse().ok())
            .filter(|value| *value > 0)
            .ok_or_else(|| {
                ScramError::Unavailable("challenge_login 缺少有效的 iterations 字段".to_string())
            })?;

        let proof = compute_scram_proof(
            &self.password,
            salt_hex,
            iterations,
            &first_nonce,
            server_nonce,
        )
        .map_err(ScramError::Auth)?;

        let auth_req = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><clientproof>{}</clientproof><finalnonce>{}</finalnonce></request>",
            proof.client_proof,
            xml_escape(server_nonce)
        );
        let auth_resp = self
            .post_xml_raw("/api/user/authentication_login", &auth_req)
            .map_err(ScramError::Auth)?;
        check_huawei_error(&auth_resp, "authentication_login").map_err(ScramError::Auth)?;
        verify_server_signature(&auth_resp, &proof.expected_server_signature)
            .map_err(ScramError::Auth)?;

        self.logged_in = true;
        Ok(())
    }

    fn login_type4(&mut self) -> Result<(), String> {
        let pass_sha_hex = hex::encode(Sha256::digest(self.password.as_bytes()));
        let pass_b64 = BASE64.encode(pass_sha_hex.as_bytes());
        let combined = format!("{}{}{}", self.username, pass_b64, self.token);
        let combined_sha_hex = hex::encode(Sha256::digest(combined.as_bytes()));
        let final_pwd = BASE64.encode(combined_sha_hex.as_bytes());

        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><Username>{}</Username><Password>{}</Password><password_type>4</password_type></request>",
            xml_escape(&self.username),
            final_pwd
        );
        let resp = self.post_xml_raw("/api/user/login", &body)?;
        check_huawei_error(&resp, "login_type4")?;
        self.logged_in = true;
        Ok(())
    }

    fn ensure_login(&mut self) -> Result<(), String> {
        if !self.logged_in {
            self.login()?;
        }
        Ok(())
    }

    fn auth_get_flat(&mut self, path: &str) -> Result<HashMap<String, String>, String> {
        self.ensure_login()?;
        let body = self.get_xml_raw(path)?;
        if is_session_error(&body) {
            self.login()?;
            let retry = self.get_xml_raw(path)?;
            check_huawei_error(&retry, path)?;
            return parse_flat_xml(&retry);
        }
        check_huawei_error(&body, path)?;
        parse_flat_xml(&body)
    }

    fn auth_post_raw(&mut self, path: &str, xml_body: &str) -> Result<String, String> {
        self.ensure_login()?;
        let body = self.post_xml_raw(path, xml_body)?;
        if is_session_error(&body) {
            self.login()?;
            let retry = self.post_xml_raw(path, xml_body)?;
            check_huawei_error(&retry, path)?;
            return Ok(retry);
        }
        check_huawei_error(&body, path)?;
        Ok(body)
    }

    pub fn get_dashboard(&mut self) -> Result<serde_json::Value, String> {
        let signal = self.auth_get_flat("/api/device/signal")?;
        let traffic = self.auth_get_flat("/api/monitoring/traffic-statistics")?;
        let status = self.auth_get_flat("/api/monitoring/status")?;
        let plmn = self.auth_get_flat("/api/net/current-plmn")?;
        let net_mode = self.auth_get_flat("/api/net/net-mode")?;
        let device = self.auth_get_flat("/api/device/information")?;

        // 实机 H153-381 的 5G 射频字段（NR 优先，LTE 回退）。
        let nr_rank = normalized_field(&signal, &["nrrank"]);
        let cqi = normalize_cqi(&signal);
        let ul_mcs = normalize_mcs_from_signal(&signal, "nrulmcs", "ul_mcs");
        let dl_mcs = normalize_mcs_from_signal(&signal, "nrdlmcs", "dl_mcs");
        let plmn_code = normalized_field(&signal, &["plmn"]);
        let nr_bler = normalized_field(&signal, &["nrbler"]);
        // 实机 WanIPAddress/WanIPv6Address 为空，蜂窝地址在 SecondWan*Address。
        let wan_ip = normalized_field(&device, &["SecondWanIPAddress", "WanIPAddress"]);
        let wan_ipv6 = normalized_field(&device, &["SecondWanIPv6Address", "WanIPv6Address"]);
        let msisdn = normalize_msisdn(&normalized_field(&device, &["Msisdn", "MSISDN"]));
        let uptime_secs = parse_uptime_secs(&normalized_field(&device, &["uptime", "Uptime"]));

        Ok(serde_json::json!({
            "signal": signal,
            "traffic": traffic,
            "status": status,
            "plmn": plmn,
            "net_mode": net_mode,
            "device": device,
            "nr_rank": nr_rank,
            "cqi": cqi,
            "ul_mcs": ul_mcs,
            "dl_mcs": dl_mcs,
            "plmn_code": plmn_code,
            "nr_bler": nr_bler,
            "wan_ip": wan_ip,
            "wan_ipv6": wan_ipv6,
            "msisdn": msisdn,
            "uptime_secs": uptime_secs
        }))
    }

    pub fn set_network_mode(
        &mut self,
        network_mode: &str,
        network_band: &str,
        lte_band: &str,
    ) -> Result<(), String> {
        let req_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><NetworkMode>{}</NetworkMode><NetworkBand>{}</NetworkBand><LTEBand>{}</LTEBand></request>",
            xml_escape(network_mode),
            xml_escape(network_band),
            xml_escape(lte_band)
        );
        self.auth_post_raw("/api/net/net-mode", &req_xml)?;
        Ok(())
    }

    pub fn reboot(&mut self) -> Result<(), String> {
        let req_xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><request><Control>1</Control></request>";
        self.auth_post_raw("/api/device/control", req_xml)?;
        self.logged_in = false;
        Ok(())
    }
}

/// 华为 SCRAM 的 clientproof 与服务端签名计算。
///
/// 与标准 RFC 5802 的差异：两次 HMAC 的 key 与 msg 顺序相反。
/// - client_key = HMAC-SHA256(key = b"Client Key", msg = salted_pass)
/// - signature  = HMAC-SHA256(key = auth_msg, msg = stored_key)
/// - server_key = HMAC-SHA256(key = b"Server Key", msg = salted_pass)
/// - expected_server_signature = HMAC-SHA256(key = auth_msg, msg = server_key)
fn compute_scram_proof(
    password: &str,
    salt_hex: &str,
    iterations: u32,
    first_nonce: &str,
    server_nonce: &str,
) -> Result<ScramProof, String> {
    let salt_bytes = hex::decode(salt_hex).map_err(|e| format!("解析 salt hex 失败: {}", e))?;

    let mut salted_pass = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        &salt_bytes,
        iterations,
        &mut salted_pass,
    );

    let mut mac1 =
        HmacSha256::new_from_slice(b"Client Key").map_err(|e| format!("HMAC 初始化失败: {}", e))?;
    mac1.update(&salted_pass);
    let client_key = mac1.finalize().into_bytes();

    let stored_key = Sha256::digest(client_key.as_slice());
    let auth_msg = format!("{},{},{}", first_nonce, server_nonce, server_nonce);

    let mut mac2 = HmacSha256::new_from_slice(auth_msg.as_bytes())
        .map_err(|e| format!("HMAC 初始化失败: {}", e))?;
    mac2.update(stored_key.as_slice());
    let signature = mac2.finalize().into_bytes();

    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ signature[i];
    }

    let mut mac3 =
        HmacSha256::new_from_slice(b"Server Key").map_err(|e| format!("HMAC 初始化失败: {}", e))?;
    mac3.update(&salted_pass);
    let server_key = mac3.finalize().into_bytes();

    let mut mac4 = HmacSha256::new_from_slice(auth_msg.as_bytes())
        .map_err(|e| format!("HMAC 初始化失败: {}", e))?;
    mac4.update(&server_key);
    let expected_server_signature = hex::encode(mac4.finalize().into_bytes());

    Ok(ScramProof {
        client_proof: hex::encode(proof),
        expected_server_signature,
    })
}

/// 常量时间字节比较：不因提前返回而泄露差异位置。
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let max_len = left.len().max(right.len());
    let mut diff = left.len() ^ right.len();
    for index in 0..max_len {
        let l = left.get(index).copied().unwrap_or(0);
        let r = right.get(index).copied().unwrap_or(0);
        diff |= (l ^ r) as usize;
    }
    diff == 0
}

/// 校验 authentication_login 返回的 serversignature，缺失或不匹配均报错。
fn verify_server_signature(auth_xml: &str, expected_hex: &str) -> Result<(), String> {
    let fields = parse_flat_xml(auth_xml)?;
    let signature = fields
        .get("serversignature")
        .or_else(|| fields.get("serverSignature"))
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "authentication_login 缺少 serversignature 字段".to_string())?;
    let signature_lower = signature.to_ascii_lowercase();
    if constant_time_eq(signature_lower.as_bytes(), expected_hex.as_bytes()) {
        Ok(())
    } else {
        Err("authentication_login 的 serversignature 校验失败".to_string())
    }
}

/// 把 SesInfo 规整成可直接放进 Cookie 头的形式。
/// 设备返回的 SesInfo 通常不带 SessionID= 前缀，需要自动补全。
fn normalize_session_cookie(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.starts_with("SessionID=") {
        Some(trimmed.to_string())
    } else {
        Some(format!("SessionID={}", trimmed))
    }
}

/// 取井号分隔的 __RequestVerificationToken 中的第一个有效值。
fn first_token(value: &str) -> Option<&str> {
    value.split('#').map(str::trim).find(|s| !s.is_empty())
}

fn is_session_error(xml: &str) -> bool {
    ["125002", "125003", "100003"]
        .iter()
        .any(|code| xml.contains(&format!("<code>{}</code>", code)))
}

fn huawei_error_code(xml: &str) -> Option<String> {
    if !xml.contains("<error>") {
        return None;
    }
    parse_flat_xml(xml)
        .ok()
        .and_then(|fields| fields.get("code").cloned())
}

fn huawei_error_message(xml: &str, ctx: &str) -> Option<String> {
    if !xml.contains("<error>") {
        return None;
    }
    let map = parse_flat_xml(xml).unwrap_or_default();
    let code = map.get("code").cloned().unwrap_or_else(|| "unknown".into());
    let msg = map.get("message").cloned().unwrap_or_default();
    Some(format!("华为接口 {} 返回错误 code={} {}", ctx, code, msg))
}

fn check_huawei_error(xml: &str, ctx: &str) -> Result<(), String> {
    match huawei_error_message(xml, ctx) {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_flat_xml(xml: &str) -> Result<HashMap<String, String>, String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut out = HashMap::new();
    let mut current_tag: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if name != "response" && name != "error" {
                    current_tag = Some(name);
                }
            }
            Ok(Event::Text(e)) => {
                if let Some(ref tag) = current_tag {
                    let val = e
                        .unescape()
                        .map_err(|err| format!("XML 转义解析失败: {}", err))?
                        .into_owned();
                    out.entry(tag.clone())
                        .and_modify(|existing: &mut String| existing.push_str(&val))
                        .or_insert(val);
                }
            }
            Ok(Event::End(_)) => {
                current_tag = None;
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML 解析错误: {}", e)),
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

/// 取第一个非空字段并做 trim；同时把 NA/N/A/-- 这类占位归一化成空串。
fn normalized_field(fields: &HashMap<String, String>, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = fields.get(*key) {
            let trimmed = value.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("na")
                || trimmed.eq_ignore_ascii_case("n/a")
                || trimmed == "--"
            {
                continue;
            }
            return trimmed.to_string();
        }
    }
    String::new()
}

fn normalize_cqi(signal: &HashMap<String, String>) -> String {
    let (first, second) = if !normalized_field(signal, &["nrcqi0"]).is_empty()
        || !normalized_field(signal, &["nrcqi1"]).is_empty()
    {
        ("nrcqi0", "nrcqi1")
    } else {
        ("cqi0", "cqi1")
    };
    let a = normalized_field(signal, &[first]);
    let b = normalized_field(signal, &[second]);
    match (a.is_empty(), b.is_empty()) {
        (true, true) => String::new(),
        (false, true) => a,
        (true, false) => b,
        (false, false) => format!("{} / {}", a, b),
    }
}

/// 华为 MCS 串形如 NRmcsUpCarrier1:20 / NRmcsDownCarrier1Code0:4 NRmcsDownCarrier1Code1:NA。
/// 取冒号后的值，跳过 NA，多个有效值用 " / " 连接。
fn normalize_mcs(raw: &str) -> String {
    let values: Vec<&str> = raw
        .split_whitespace()
        .filter_map(|token| {
            let value = token
                .rsplit_once(':')
                .map(|(_, v)| v)
                .unwrap_or(token)
                .trim();
            if value.is_empty()
                || value.eq_ignore_ascii_case("na")
                || value.eq_ignore_ascii_case("n/a")
            {
                None
            } else {
                Some(value)
            }
        })
        .collect();
    values.join(" / ")
}

fn normalize_mcs_from_signal(
    signal: &HashMap<String, String>,
    nr_key: &str,
    lte_key: &str,
) -> String {
    let nr_value = normalized_field(signal, &[nr_key]);
    if !nr_value.is_empty() {
        return normalize_mcs(&nr_value);
    }
    normalize_mcs(&normalized_field(signal, &[lte_key]))
}

fn normalize_msisdn(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "--" {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn parse_uptime_secs(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PASSWORD: &str = "hunter2";
    const TEST_SALT_HEX: &str = "5c2f3a1b4d5e6f708192a3b4c5d6e7f8";
    const TEST_ITERATIONS: u32 = 4096;
    const TEST_FIRST_NONCE: &str =
        "3f7a9c1d2e4b5a69c0d4e8f2a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f3a5b7";
    const TEST_SERVER_NONCE: &str =
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

    #[test]
    fn scram_proof_matches_huawei_swapped_hmac_vector() {
        let proof = compute_scram_proof(
            TEST_PASSWORD,
            TEST_SALT_HEX,
            TEST_ITERATIONS,
            TEST_FIRST_NONCE,
            TEST_SERVER_NONCE,
        )
        .expect("SCRAM proof should compute");
        assert_eq!(
            proof.client_proof,
            "3393ada34d1c4142ea11b9a7297864acb9a5894ec71209c7cd690dfd3835f680"
        );
        assert_eq!(
            proof.expected_server_signature,
            "a1299a6a2f9924b944700211018dc1d140920b7dcae27fe5b331e4fac49a4379"
        );
        // 标准 RFC 5802 顺序（HMAC(key=stored_key, msg=auth_msg)）会得到另一个值：
        // 断言不等于它，确保走的是华为的 swapped HMAC 顺序。
        assert_ne!(
            proof.client_proof,
            "bb8e3e0c50e1e722377330c4a669f27162e6f019105fe235359914f5471ede96"
        );
    }

    #[test]
    fn constant_time_eq_handles_equal_unequal_and_different_lengths() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(b"same", b"diff"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(!constant_time_eq(b"", b"x"));
    }

    #[test]
    fn login_scram_server_signature_verification_rejects_missing_or_wrong() {
        let expected = "a1299a6a2f9924b944700211018dc1d140920b7dcae27fe5b331e4fac49a4379";
        let good = format!(
            "<response><serversignature>{}</serversignature></response>",
            expected
        );
        assert!(verify_server_signature(&good, expected).is_ok());

        let missing = "<response><result>OK</result></response>";
        let missing_err =
            verify_server_signature(missing, expected).expect_err("missing must fail");
        assert!(missing_err.contains("缺少 serversignature"));

        let wrong = format!(
            "<response><serversignature>{}</serversignature></response>",
            "0".repeat(64)
        );
        let wrong_err = verify_server_signature(&wrong, expected).expect_err("wrong must fail");
        assert!(wrong_err.contains("校验失败"));
    }

    #[test]
    fn tokinfo_xml_entity_is_unescaped() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<response>
  <TokInfo>7XTYfFlWouS9+Xj31pJLSbwRS&#x2F;mk1LFx</TokInfo>
  <SesInfo>c9749a6c0b4dc3f8</SesInfo>
</response>"#;
        let fields = parse_flat_xml(xml).unwrap_or_default();
        assert_eq!(
            fields.get("TokInfo").map(String::as_str),
            Some("7XTYfFlWouS9+Xj31pJLSbwRS/mk1LFx")
        );
        assert_eq!(
            fields.get("SesInfo").map(String::as_str),
            Some("c9749a6c0b4dc3f8")
        );
    }

    #[test]
    fn sesinfo_gets_sessionid_prefix_when_missing() {
        assert_eq!(
            normalize_session_cookie("c9749a6c0b4dc3f8c76c61663c2415d7").as_deref(),
            Some("SessionID=c9749a6c0b4dc3f8c76c61663c2415d7")
        );
        assert_eq!(
            normalize_session_cookie("SessionID=c9749a6c0b4dc3f8c76c61663c2415d7").as_deref(),
            Some("SessionID=c9749a6c0b4dc3f8c76c61663c2415d7")
        );
        assert_eq!(normalize_session_cookie("   "), None);
    }

    #[test]
    fn request_verification_token_takes_first_of_hash_separated_values() {
        assert_eq!(first_token("tokenA#tokenB#tokenC"), Some("tokenA"));
        assert_eq!(first_token("#tokenA#tokenB"), Some("tokenA"));
        assert_eq!(first_token("  #  tokenB # tokenC  "), Some("tokenB"));
        assert_eq!(first_token(""), None);
        assert_eq!(first_token("###"), None);
    }

    #[test]
    fn session_error_codes_are_recognized() {
        assert!(is_session_error("<error><code>125002</code></error>"));
        assert!(is_session_error("<error><code>125003</code></error>"));
        assert!(is_session_error("<error><code>100003</code></error>"));
        assert!(!is_session_error("<error><code>100002</code></error>"));
        assert!(!is_session_error("<response><code>0</code></response>"));
    }

    #[test]
    fn login_without_password_is_rejected() {
        let mut c = HuaweiClient::new("http://127.0.0.1:1".to_string(), "admin".to_string());
        let err = c.login().err().unwrap_or_default();
        assert!(err.contains("未登录"));
        assert!(!c.is_logged_in());
    }
    #[test]
    fn mcs_extraction_handles_nr_and_lte_formats_and_na() {
        assert_eq!(normalize_mcs("NRmcsUpCarrier1:20"), "20");
        assert_eq!(
            normalize_mcs("NRmcsDownCarrier1Code0:4 NRmcsDownCarrier1Code1:NA"),
            "4"
        );
        assert_eq!(
            normalize_mcs("NRmcsDownCarrier1Code0:4 NRmcsDownCarrier1Code1:6"),
            "4 / 6"
        );
        assert_eq!(normalize_mcs("NA"), "");
        assert_eq!(normalize_mcs(""), "");
        let sig = HashMap::from([
            ("nrulmcs".to_string(), "NRmcsUpCarrier1:20".to_string()),
            (
                "nrdlmcs".to_string(),
                "NRmcsDownCarrier1Code0:4 NRmcsDownCarrier1Code1:NA".to_string(),
            ),
        ]);
        assert_eq!(normalize_mcs_from_signal(&sig, "nrulmcs", "ul_mcs"), "20");
        assert_eq!(normalize_mcs_from_signal(&sig, "nrdlmcs", "dl_mcs"), "4");
        let lte = HashMap::from([("ul_mcs".to_string(), "17".to_string())]);
        assert_eq!(normalize_mcs_from_signal(&lte, "nrulmcs", "ul_mcs"), "17");
    }

    #[test]
    fn cqi_prefers_nr_pair_and_falls_back_to_lte() {
        let nr = HashMap::from([
            ("nrcqi0".to_string(), "12".to_string()),
            ("nrcqi1".to_string(), "10".to_string()),
            ("cqi0".to_string(), "9".to_string()),
        ]);
        assert_eq!(normalize_cqi(&nr), "12 / 10");
        let lte = HashMap::from([("cqi0".to_string(), "9".to_string())]);
        assert_eq!(normalize_cqi(&lte), "9");
        assert_eq!(normalize_cqi(&HashMap::new()), "");
    }

    #[test]
    fn wan_address_prefers_second_field_and_falls_back() {
        let device = HashMap::from([
            ("WanIPAddress".to_string(), "".to_string()),
            ("SecondWanIPAddress".to_string(), "10.0.0.8".to_string()),
            ("WanIPv6Address".to_string(), "".to_string()),
            ("SecondWanIPv6Address".to_string(), "2409::1".to_string()),
        ]);
        assert_eq!(
            normalized_field(&device, &["SecondWanIPAddress", "WanIPAddress"]),
            "10.0.0.8"
        );
        assert_eq!(
            normalized_field(&device, &["SecondWanIPv6Address", "WanIPv6Address"]),
            "2409::1"
        );
        let fallback = HashMap::from([("WanIPAddress".to_string(), "10.0.0.9".to_string())]);
        assert_eq!(
            normalized_field(&fallback, &["SecondWanIPAddress", "WanIPAddress"]),
            "10.0.0.9"
        );
    }

    #[test]
    fn software_version_entities_are_unescaped_into_parens() {
        let xml = r#"<response><SoftwareVersion>4.0.0.5&#40;H6623SP2C233&#41;</SoftwareVersion></response>"#;
        let fields = parse_flat_xml(xml).unwrap_or_default();
        assert_eq!(
            fields.get("SoftwareVersion").map(String::as_str),
            Some("4.0.0.5(H6623SP2C233)")
        );
    }

    #[test]
    fn msisdn_and_uptime_normalization_handles_boundaries() {
        assert_eq!(normalize_msisdn(" +8613812341234 "), "+8613812341234");
        assert_eq!(normalize_msisdn("--"), "");
        assert_eq!(normalize_msisdn(""), "");
        assert_eq!(parse_uptime_secs("5158"), Some(5158));
        assert_eq!(parse_uptime_secs(" 0 "), Some(0));
        assert_eq!(parse_uptime_secs("-1"), None);
        assert_eq!(parse_uptime_secs("abc"), None);
        assert_eq!(parse_uptime_secs(""), None);
    }
}
