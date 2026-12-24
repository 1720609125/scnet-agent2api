//! SCNet（国家超算互联网 / 曙光 "计算服务" 桌面端 4.4.1）免费模型 Agent2API 提供商插件。
//!
//! 三种登录：账号密码（RSA-PKCS1 加密后表单提交）、手机短信验证码（先发码再校验）、
//! 粘贴 LLM API KEY。登录成功后按桌面端同一流程签发/复用 Activity API Key，
//! 对话走 https://api.scnet.cn/api/llm/v1（OpenAI 兼容，Bearer KEY），
//! 管理面走 https://www.scnet.cn/acx（Token 头 + 会话 Cookie）。
//! SSE 原样转发并补 stream_options.include_usage，宿主可算 tokens/s。

use agent2api_wasm_sdk::{
    self as sdk, http, json,
    login::{self, sms},
    sse::SseDecoder,
    state::{self, Scope, Snapshot},
    Error, Result, Value,
};
use base64::Engine;
use std::io::Read;

sdk::export_provider!(handle);

const PROVIDER: &str = "scnet";
const WEB: &str = "https://www.scnet.cn";
const LLM_BASE: &str = "https://api.scnet.cn/api/llm/v1";
const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;

const LOGIN_PASSWORD: &str = "/ac/api/auth/loginDesktopClient.action";
const SEND_SMS: &str = "/ac/api/auth/sendDesktopClientPhoneCode.action";
const LOGIN_SMS: &str = "/ac/api/auth/loginDesktopClientByPhoneCode.action";
const LOGIN_TOKEN: &str = "/ac/api/auth/loginDesktopClientByToken.action";
const NEED_CAPTCHA: &str = "/ac/api/auth/isNeedCpatcha.action";
const GET_CAPTCHA: &str = "/ac/api/auth/getClientCaptcha.action";
const USER_INFO: &str = "/acx/user/users/current-user-info";
const GROUPS: &str = "/acx/user/customer/group/curuser-group-list";
const GROUPS_LEGACY: &str = "/acx/user/customer/group/curuser-group-names";
const ACCOUNT_INIT: &str = "/acx/user/accounts/account-init";
const CLUSTER: &str = "/acx/user/users/cluster-user-detail";
const KEY_ACTIVITY: &str = "/acx/llm/api-key/createActivityApiKey";
const KEY_QUERY: &str = "/acx/llm/api-key/query";
const KEY_DETAIL: &str = "/acx/llm/api-key/detail";
const KEY_CREATE: &str = "/acx/llm/api-key/create";
const CONFIG_STATUS: &str = "/acx/llm/account/config/status";
const CONFIG_AUTHORIZE: &str = "/acx/llm/account/config/authorize";
const STATISTICS: &str = "/acx/charge/account/llmapi/resource/list/statistics";
const ACTIVITY_LIST: &str = "/acx/operation/market/activity/published/list";
const ACTIVITY_CLAIM: &str = "/acx/market/coupon/claim-and-redeem";
const COUPON_REDEEM: &str = "/acx/market/coupon/activity/redeem";
const COUPON_STATUS: &str = "/acx/market/coupon/redeem-status";
/// 桌面端设备活动券的 AES-128-ECB 固定密钥（crypto-js Utf8.parse）。
const COUPON_AES_KEY: &[u8; 16] = b"1234567890abcdef";
/// 桌面端 package.json / scnetBuild.version（请求头 version 字段同源）。
const CLIENT_VERSION: &str = "4.4.1";

/// 桌面端内置的登录密码 RSA 公钥（SPKI DER，512-bit，PKCS#1 v1.5 填充）。
const RSA_SPKI: &str = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALaXEnbjI6fjy+t9W9AiO/KS0q+b/OZFS+7ykinLbiriUx9P8BcuuHnVbXNiZp5jW70eVGBtX4DhGUPzJa1YT/8CAwEAAQ==";

const LOGIN_KEY: &str = "scnet.login";
const SMS_KEY: &str = "scnet.sms";
const LOGIN_TTL_MS: i64 = 10 * 60 * 1000;
const SMS_TTL_MS: i64 = 5 * 60 * 1000;

// ---------------------------------------------------------------- metadata

fn fallback_models() -> Vec<Value> {
    [
        ("GLM-5.3-Flash", "GLM 5.3 Flash（免费额度）"),
        ("SCNet-Max", "SCNet Max（免费额度）"),
        ("GLM-5.3", "GLM 5.3"),
        ("DeepSeek-V4.1-Flash", "DeepSeek V4.1 Flash"),
    ]
    .iter()
    .map(|(id, name)| {
        json!({ "id": id, "name": name, "context_length": 128000,
            "supportsToolCall": true, "supportsReasoning": true, "supportsImages": false })
    })
    .collect()
}

fn metadata() -> Value {
    json!({
        "id": PROVIDER,
        "label": "SCNet 免费模型",
        "order": 1,
        "capabilities": {
            "chat": true, "stateful": false, "refresh": true, "model_refresh": true,
            "refresh_uses_account": true,
            "usage": true, "checkin": true, "claims": false, "web_login": true
        },
        "checkin": { "daily": true, "modes": ["checkin"],
            "description": "自动领取客户端活动券：clientActivity 领取兑换 + 设备序列号活动券兑换（每设备每账号一次）" },
        "login_methods": [
            { "kind": "browser", "button": "账号密码登录", "hint": "超算互联网账号密码（4.4.1 需图形验证码）；密码经 RSA 加密后提交，不落地保存。" },
            { "kind": "sms", "hint": "手机号验证码登录" },
            { "kind": "token", "label": "粘贴 API KEY", "placeholder": "控制台 LLM API Key（sk-…）", "extra_fields": [] }
        ],
        "account_features": { "identifier": ["id"], "long_lived": true, "usage": true },
        "default_models": fallback_models()
    })
}

fn file_label(locale: &str) -> &'static str {
    match locale {
        "en" => "Import credential file",
        "ja" => "認証ファイルを取り込む",
        "ko" => "인증 파일 가져오기",
        "pt-BR" => "Importar arquivo de credenciais",
        "zh-Hant" => "匯入憑據檔案",
        _ => "导入凭据文件",
    }
}

fn auth_methods(locale: &str) -> Value {
    json!({ "methods": [
        { "methodIndex": 0, "type": "oauth", "label": "账号密码登录",
            "prompts": [], "browserMode": "none", "manualCallback": false,
            "instructions": "点击下方登录按钮后，填写超算互联网账号、密码与图片中的图形验证码；密码用客户端内置 RSA 公钥加密后提交，插件不保存密码。" },
        sms::method(1, "验证码登录", sms::Config {
            phone_label: "手机号".into(),
            phone_placeholder: "中国大陆 11 位手机号".into(),
            country_codes: vec![sms::CountryCode { value: "86".into(), label: "+86".into() }],
            phone_min_length: 11, phone_max_length: 11,
            code_min_length: 4, code_max_length: 8,
            resend_after_seconds: 60, expires_after_seconds: 300,
        }),
        { "methodIndex": 2, "type": "api", "label": "KEY 登录",
            "prompts": [
                { "key": "api_key", "type": "text", "label": "LLM API Key", "secret": true },
                { "key": "device_serial", "type": "text", "label": "设备序列号（可选，领设备活动券）", "optional": true }
            ],
            "instructions": "粘贴控制台「LLM API Key」页的 sk-… 密钥即可对话；免费额度模型为 GLM-5.3-Flash / SCNet-Max。KEY 登录无管理面会话，不显示额度卡。" },
        // 宿主把带 file 声明的 api 方法渲染成「导入凭据文件」页：可粘贴、拖拽或一次选多个文件，
        // 每个文件建一个账号（单文件文本走 authFileContent，多文件由宿主按份提交）。
        { "methodIndex": 3, "type": "api", "label": file_label(locale),
            "file": { "field": "credentialJson", "accept": ".json,.txt,.info,.bin,.dsh", "maxBytes": 262144, "binary": false },
            "prompts": [{
                "key": "credentialJson", "type": "text", "label": "凭据 JSON",
                "placeholder": "{\"accessToken\":\"…\"} 或 {\"api_key\":\"sk-…\"}"
            }],
            "instructions": "选择或粘贴 SCNet 凭据文件即可导入账号：支持 accessToken（桌面端登录态）、API Key（sk-…）及 Agent2API 导出的账号文件，支持多选批量导入；含完整登录信息时自动续期。" }
    ] })
}

// ---------------------------------------------------------------- helpers

fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| value[*key].as_str().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string()
}

fn non_empty(list: &[String]) -> String {
    list.iter().find(|s| !s.trim().is_empty()).cloned().unwrap_or_default()
}

fn tail(value: &str) -> String {
    value.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()
}

fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    if path.is_empty() { base.to_string() } else { format!("{base}/{path}") }
}

/// 宿主响应头原样透传、大小写不定（SDK 不做归一），统一按不区分大小写取值。
fn header<'a>(headers: &'a Value, name: &str) -> &'a str {
    headers.as_object()
        .and_then(|m| m.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)))
        .and_then(|(_, v)| v.as_str())
        .unwrap_or("")
}

/// 宿主网络栈不解压 gzip/deflate（实测原样透传），这里自行解码。
fn decode_bytes(headers: &Value, bytes: Vec<u8>) -> Result<Vec<u8>> {
    let enc = header(headers, "content-encoding").to_ascii_lowercase();
    // 头缺失/大小写异常时按魔数兜底，避免把压缩二进制当 JSON 解析
    let br = enc.contains("br")
        || (enc.is_empty() && !bytes.is_empty() && bytes[0] == 0x1b);
    let gzip = enc.contains("gzip")
        || (enc.is_empty() && bytes.len() > 2 && bytes[0] == 0x1f && bytes[1] == 0x8b);
    let deflate = enc.contains("deflate")
        || (enc.is_empty() && !bytes.is_empty() && bytes[0] == 0x78);
    if br {
        let mut out = Vec::new();
        brotli::Decompressor::new(bytes.as_slice(), 4096).read_to_end(&mut out)
            .map_err(|_| Error::http(502, "SCNet 响应 brotli 解码失败"))?;
        Ok(out)
    } else if gzip {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_slice()).read_to_end(&mut out)
            .map_err(|_| Error::http(502, "SCNet 响应 gzip 解码失败"))?;
        Ok(out)
    } else if deflate {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(bytes.as_slice()).read_to_end(&mut out)
            .map_err(|_| Error::http(502, "SCNet 响应 deflate 解码失败"))?;
        Ok(out)
    } else {
        Ok(bytes)
    }
}

fn llm_headers(key: &str, accept: &str) -> Value {
    json!({
        "authorization": format!("Bearer {key}"),
        "accept": accept,
        "content-type": "application/json",
        "accept-encoding": "gzip, deflate, br",
        "connection": "keep-alive"
    })
}

fn cookie_header(secret: &Value) -> String {
    secret["cookies"].as_object()
        .map(|m| m.values().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("; "))
        .unwrap_or_default()
}

fn feed_cookies(secret: &mut Value, raw: &[(String, String)]) {
    for (name, value) in raw {
        if !name.eq_ignore_ascii_case("set-cookie") { continue; }
        let pair = value.split(';').next().unwrap_or("").trim();
        let Some((key, _)) = pair.split_once('=') else { continue };
        let key = key.trim();
        if key.is_empty() { continue; }
        secret["cookies"][key] = json!(pair);
    }
}

fn base_headers() -> Value {
    // 与桌面端 axios 实例默认头对齐：source/version 必带，Accept-Encoding 含 br（Electron 网络栈同口径）
    json!({ "accept": "application/json", "accept-encoding": "gzip, deflate, br",
        "connection": "keep-alive", "source": "Electron", "version": CLIENT_VERSION })
}

/// 管理面请求：Token 头 + 会话 Cookie（与桌面端 authenticated-request 一致）。
fn mgmt(secret: &mut Value, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
    let mut headers = base_headers();
    headers["token"] = json!(secret["access_token"].as_str().unwrap_or(""));
    let cookie = cookie_header(secret);
    if !cookie.is_empty() { headers["cookie"] = json!(cookie); }
    let bytes = body.map(|v| v.to_string().into_bytes());
    if bytes.is_some() { headers["content-type"] = json!("application/json"); }
    let resp = http::open_raw_timeout(method, &join_url(WEB, path), headers, bytes.as_deref(), 30_000)?;
    feed_cookies(secret, &resp.headers_raw);
    let status = resp.status;
    let headers = resp.headers.clone();
    let raw = decode_bytes(&headers, resp.bytes(4 * 1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, format!("SCNet 管理面响应不是 JSON（HTTP {status}")))?;
    if status == 401 || v["code"].as_str() == Some("401") {
        return Err(Error::http(401, "SCNet 会话已失效，请重新登录").with_code("login_required"));
    }
    let code = v["code"].as_str().map(str::to_string)
        .or_else(|| v["code"].as_i64().map(|c| c.to_string()))
        .unwrap_or_default();
    if !matches!(code.as_str(), "0" | "200") {
        let msg = text(&v, &["msg", "message", "error_description"]);
        return Err(Error::http(502, format!("SCNet 管理面错误 {code}：{msg}"))
            .with_code("scnet_mgmt_error"));
    }
    Ok(v["data"].clone())
}

/// 登录接口为表单编码（桌面端 axios 默认 transformRequest）。
fn auth_form(path: &str, form: &str, cookie: &str) -> Result<(Value, Vec<(String, String)>)> {
    auth_form_with(path, form, cookie, false)
}

fn auth_form_with(path: &str, form: &str, cookie: &str, minimal: bool) -> Result<(Value, Vec<(String, String)>)> {
    let ua = format!("scnet-client/{}", CLIENT_VERSION);
    let mut headers = if minimal {
        // 登录链路（短信表单）口径：仅 form + scnet-client UA。
        // 服务端会校验 UA 里的客户端版本（实测 4.1.2 → 1016，4.2.3 → code 0），故与 CLIENT_VERSION 同源。
        json!({ "content-type": "application/x-www-form-urlencoded", "user-agent": ua })
    } else {
        let mut h = base_headers();
        h["content-type"] = json!("application/x-www-form-urlencoded; charset=UTF-8");
        h["user-agent"] = json!(ua);
        h
    };
    if !cookie.is_empty() { headers["cookie"] = json!(cookie); }
    let resp = http::open_raw_timeout("POST", &join_url(WEB, path), headers, Some(form.as_bytes()), 30_000)?;
    let status = resp.status;
    let headers = resp.headers.clone();
    let raw_headers = resp.headers_raw.clone();
    let raw = decode_bytes(&headers, resp.bytes(1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, format!("SCNet 登录响应不是 JSON（HTTP {status}")))?;
    Ok((v, raw_headers))
}

/// 登录前 JSON 查询（图形验证码需求 / 图片）：GET、返回 JSON 与原始 Set-Cookie。
fn auth_get(path: &str, cookie: &str) -> Result<(Value, Vec<(String, String)>)> {
    let mut headers = base_headers();
    headers["user-agent"] = json!(format!("scnet-client/{}", CLIENT_VERSION));
    if !cookie.is_empty() { headers["cookie"] = json!(cookie); }
    let resp = http::open_raw_timeout("GET", &join_url(WEB, path), headers, None, 30_000)?;
    let status = resp.status;
    let headers = resp.headers.clone();
    let raw_headers = resp.headers_raw.clone();
    let raw = decode_bytes(&headers, resp.bytes(1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&raw)
        .map_err(|_| Error::http(502, format!("SCNet 登录配置响应不是 JSON（HTTP {status}）")))?;
    Ok((v, raw_headers))
}

fn response_code(v: &Value) -> String {
    v["code"].as_str().map(str::to_string)
        .or_else(|| v["code"].as_i64().map(|c| c.to_string()))
        .unwrap_or_default()
}

fn login_code_ok(v: &Value) -> Result<()> {
    let code = v["code"].as_str().map(str::to_string)
        .or_else(|| v["code"].as_i64().map(|c| c.to_string()))
        .unwrap_or_default();
    if matches!(code.as_str(), "0" | "200") { return Ok(()); }
    let msg = text(v, &["msg", "message"]);
    Err(Error::http(401, format!("SCNet 登录失败 {code}：{msg}")).with_code("login_failed"))
}

// ---------------------------------------------------------------- RSA（密码加密）

struct HostRng;

impl rand_core::RngCore for HostRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        let _ = self.try_fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        let _ = self.try_fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let _ = self.try_fill_bytes(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        let raw = sdk::host("random.bytes", json!({ "length": dest.len() }))
            .map_err(|_| rand_core::Error::new("host random unavailable"))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw.as_str().unwrap_or(""))
            .map_err(|_| rand_core::Error::new("host random invalid"))?;
        if bytes.len() != dest.len() {
            return Err(rand_core::Error::new("host random length invalid"));
        }
        dest.copy_from_slice(&bytes);
        Ok(())
    }
}

impl rand_core::CryptoRng for HostRng {}

// 纯 wasm 无系统熵源：把 getrandom 接宿主 random.bytes（rsa/rand_core 内部也会走这里）
getrandom::register_custom_getrandom!(host_getrandom);
fn host_getrandom(dest: &mut [u8]) -> std::result::Result<(), getrandom::Error> {
    rand_core::RngCore::try_fill_bytes(&mut HostRng, dest).map_err(|_| getrandom::Error::UNEXPECTED)
}

fn rsa_encrypt_password(password: &str) -> Result<String> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::RandomizedEncryptor;
    let der = base64::engine::general_purpose::STANDARD.decode(RSA_SPKI)
        .map_err(|_| Error::http(500, "内置 RSA 公钥无效"))?;
    let public = rsa::RsaPublicKey::from_public_key_der(&der)
        .map_err(|_| Error::http(500, "内置 RSA 公钥解析失败"))?;
    let key = rsa::pkcs1v15::EncryptingKey::new(public);
    if password.len() > 53 {
        return Err(Error::http(400, "密码过长（RSA-512 上限 53 字节）"));
    }
    let cipher = key.encrypt_with_rng(&mut HostRng, password.as_bytes())
        .map_err(|_| Error::http(500, "密码 RSA 加密失败"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(cipher))
}

// ---------------------------------------------------------------- 会话装配

fn new_secret(kind: &str) -> Value {
    json!({ "schema_version": 1, "login_kind": kind, "access_token": "", "cookies": {},
        "api_key": "", "account_id": "", "group_id": "", "user_id": "", "user_name": "",
        "device_serial": "", "redeemed": {}, "lastCheckinDay": "",
        "refreshedAt": sdk::now() })
}

/// 登录后按桌面端流程补齐：用户信息 → 团队账户 → 模型服务开通 → Activity KEY。
/// 团队账户选择（对齐 4.4.1 客户端 VBt）：Leader 优先；成员 ≥2 时取加入时间最早者，否则取首个成员。
fn group_is_leader(g: &Value) -> bool {
    g["isGroupLeader"].as_str() == Some("Leader") || g["groupRole"].as_str() == Some("Leader")
}

fn group_is_member(g: &Value) -> bool {
    g["isGroupLeader"].as_str() == Some("Member")
        || (g["isGroupLeader"].is_null() && g["groupRole"].as_str() == Some("Member"))
}

fn group_join_ms(g: &Value) -> Option<f64> {
    let raw = ["joinTime", "joinGroupTime", "joinedAt"].iter()
        .find_map(|k| g.get(*k).filter(|v| !v.is_null()))?;
    let s = match raw {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    if (s.len() == 10 || s.len() == 13) && s.bytes().all(|c| c.is_ascii_digit()) {
        let value: f64 = s.parse().ok()?;
        return Some(if s.len() == 10 { value * 1000.0 } else { value });
    }
    parse_iso_ms(&s).map(|ms| ms as f64)
}

fn pick_group(list: &[Value]) -> Option<&Value> {
    if let Some(leader) = list.iter().find(|g| group_is_leader(g)) {
        return Some(leader);
    }
    let members: Vec<&Value> = list.iter().filter(|g| group_is_member(g)).collect();
    if members.len() < 2 {
        return members.first().copied().or_else(|| list.first());
    }
    let times: Vec<Option<f64>> = members.iter().map(|g| group_join_ms(g)).collect();
    if times.iter().all(Option::is_some) {
        let mut best_idx = 0usize;
        let mut best_time = times[0].unwrap_or(f64::MAX);
        for (i, t) in times.iter().enumerate().skip(1) {
            if let Some(ts) = t {
                if *ts < best_time {
                    best_idx = i;
                    best_time = *ts;
                }
            }
        }
        return Some(members[best_idx]);
    }
    members.first().copied()
}

fn enrich_session(secret: &mut Value) -> Result<()> {
    let info = mgmt(secret, "GET", &format!("{USER_INFO}?includeToken=true&refresh=true"), None)?;
    if let Some(t) = info["accessToken"].as_str().filter(|t| !t.is_empty()) {
        secret["access_token"] = json!(t);
    }
    secret["user_id"] = json!(info["id"].as_str().map(str::to_string)
        .or_else(|| info["id"].as_i64().map(|v| v.to_string())).unwrap_or_default());
    secret["user_name"] = json!(text(&info, &["userName", "username", "name"]));

    // 4.4.1 起团队账户列表改走 curuser-group-list（分页参数 start/limit）；
    // 空列表时按官方流程先 account-init 再重拉，旧端点仅作兜底。
    let mut groups = mgmt(secret, "GET", &format!("{GROUPS}?start=0&limit=9999"), None)
        .unwrap_or(Value::Null);
    let mut group_list = groups.as_array().cloned().unwrap_or_default();
    if group_list.is_empty() {
        let _ = mgmt(secret, "POST", ACCOUNT_INIT, None);
        groups = mgmt(secret, "GET", &format!("{GROUPS}?start=0&limit=9999"), None)
            .unwrap_or(Value::Null);
        group_list = groups.as_array().cloned().unwrap_or_default();
    }
    if group_list.is_empty() {
        let legacy = mgmt(secret, "GET", GROUPS_LEGACY, None).unwrap_or(Value::Null);
        group_list = legacy.as_array().cloned().unwrap_or_default();
    }
    let chosen = pick_group(&group_list);
    if let Some(g) = chosen {
        if g["accountStatus"].as_str() == Some("Disable") {
            return Err(Error::http(
                403,
                "当前账号已停用，您可添加自定义模型或前往SCNet充值。如有疑问，请联系平台客服。",
            )
            .with_code("account_suspended"));
        }
    }
    let mut account_id = chosen.and_then(|g| g["accountId"].as_str()).unwrap_or("").to_string();
    let mut group_id = chosen.and_then(|g| g["groupId"].as_str()).unwrap_or("").to_string();
    if account_id.is_empty() {
        let cluster = mgmt(secret, "GET", CLUSTER, None).unwrap_or(Value::Null);
        if let Some(first) = cluster.as_array().and_then(|l| l.first()) {
            account_id = first["accountId"].as_str().unwrap_or("").to_string();
            group_id = first["groupId"].as_str().unwrap_or("").to_string();
        }
    }
    secret["account_id"] = json!(account_id);
    secret["group_id"] = json!(group_id);

    if !account_id.is_empty() {
        let status = mgmt(secret, "GET", &format!("{CONFIG_STATUS}?accountId={account_id}"), None).unwrap_or(Value::Null);
        let enabled = status["modelServiceEnabled"].as_i64().unwrap_or(0);
        if enabled != 1 {
            let _ = mgmt(secret, "POST", &format!("{CONFIG_AUTHORIZE}?accountId={account_id}"), None);
        }
    }

    // 免费额度 KEY：优先 Activity Key（4.4.1 起请求体按客户端传 accountId）；
    // API010010 时走团队 key 查询/创建（与桌面端一致）。
    let mut key = String::new();
    let key_body = if account_id.is_empty() { json!({}) } else { json!({ "accountId": account_id }) };
    match mgmt(secret, "POST", KEY_ACTIVITY, Some(&key_body)) {
        Ok(data) => key = pick_key(&data),
        Err(e) if e.message.contains("API010010") => {}
        Err(e) => return Err(e),
    }
    if key.is_empty() && !account_id.is_empty() {
        let user_id = secret["user_id"].as_str().unwrap_or("").to_string();
        let query = json!({ "createUser": user_id, "accountId": account_id, "groupId": group_id,
            "serviceType": "model", "page": 1, "size": 100 });
        let records = mgmt(secret, "POST", KEY_QUERY, Some(&query)).unwrap_or(Value::Null);
        let list = records.as_array().cloned()
            .or_else(|| records["records"].as_array().cloned()).unwrap_or_default();
        let wanted = format!("scnet-client-member-{user_id}");
        let cand = list.iter().find(|r| r["apiKeyName"].as_str() == Some(wanted.as_str())
            && r["keyStatus"].as_str() == Some("100"))
            .or_else(|| list.iter().find(|r| r["keyStatus"].as_str() == Some("100")));
        if let Some(record) = cand {
            let id = record["id"].as_str().unwrap_or("");
            let detail = mgmt(secret, "GET", &format!("{KEY_DETAIL}?id={id}"), None).unwrap_or(Value::Null);
            key = pick_key(&detail);
        }
        if key.is_empty() {
            let create = json!({ "createUser": user_id, "apiKeyName": wanted,
                "serviceTypes": ["model"], "accessibleModelScope": "ALL",
                "groupId": group_id, "accountId": account_id });
            let created = mgmt(secret, "POST", KEY_CREATE, Some(&create))?;
            key = pick_key(&created);
            if key.is_empty() {
                let id = created["id"].as_str().unwrap_or("");
                let detail = mgmt(secret, "GET", &format!("{KEY_DETAIL}?id={id}"), None).unwrap_or(Value::Null);
                key = pick_key(&detail);
            }
        }
    }
    if key.is_empty() {
        return Err(Error::http(502, "SCNet 未返回可用 API Key（免费额度未开通或账号受限）"));
    }
    secret["api_key"] = json!(key);
    secret["refreshedAt"] = json!(sdk::now());
    Ok(())
}

fn pick_key(data: &Value) -> String {
    if let Some(s) = data.as_str() { return s.trim().to_string(); }
    text(data, &["apiKey", "apikey", "key", "secretKey"])
}

/// 上游数值字段可能是字符串（"101405464"），统一解析。
fn num(v: &Value) -> f64 {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())).unwrap_or(0.0)
}

fn num_opt(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        .filter(|n| n.is_finite())
}

fn view(secret: &Value) -> Value {
    let kind = secret["login_kind"].as_str().unwrap_or("password");
    let name = secret["user_name"].as_str().unwrap_or("");
    let api_key = secret["api_key"].as_str().unwrap_or("");
    let token = secret["access_token"].as_str().unwrap_or("");
    let cookies = secret["cookies"].as_str().unwrap_or("");
    let uid = if kind == "key" {
        format!("key-{}", tail(api_key))
    } else {
        secret["user_id"].as_str().unwrap_or("").to_string()
    };
    let account_id = match &secret["account_id"] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let safe = |s: String| -> String {
        if [api_key, token, cookies].iter().any(|p| !p.is_empty() && s.contains(p)) {
            String::new()
        } else { s }
    };
    let name = safe(if name.is_empty() { format!("SCNet …{}", tail(&uid)) } else { name.to_string() });
    // 宿主公开字段白名单（对照官方 quwork/astudio）：只允许下列键，自定义键会被判"字段类型无效"。
    json!({
        "name": if name.is_empty() { "SCNet".to_string() } else { name },
        "uid": safe(uid),
        "nickname": safe(secret["user_name"].as_str().unwrap_or("").to_string()),
        "accountId": safe(account_id),
        "tokenTail": tail(api_key),
        "hasToken": !api_key.is_empty(),
        "available": !api_key.is_empty(),
        "hasCredentials": !api_key.is_empty(),
        "hasAccessToken": !token.is_empty(),
        "hasSession": !token.is_empty(),
        "hasRefreshToken": false,
        "canRefresh": !token.is_empty(),
        "desktopAuth": false
    })
}

fn identity(secret: &Value) -> Result<String> {
    let kind = secret["login_kind"].as_str().unwrap_or("password");
    if kind == "key" {
        let key = secret["api_key"].as_str().unwrap_or("");
        if key.is_empty() { return Err(Error::http(400, "缺少 API Key")); }
        return Ok(format!("scnet-key-{}", tail(key)));
    }
    let id = secret["user_id"].as_str().unwrap_or("");
    if id.is_empty() { return Err(Error::http(400, "缺少 SCNet 用户 ID")); }
    Ok(format!("scnet-{id}"))
}

fn account_json(secret: &Value) -> Result<Value> {
    Ok(json!({ "identity": identity(secret)?, "public": view(secret), "secret": secret, "desktop": false }))
}

// ---------------------------------------------------------------- 登录：密码

fn login_flow(params: &Value) -> Result<String> {
    params["flow"].as_str()
        .filter(|f| !f.is_empty() && f.len() <= 256
            && f.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
        .map(str::to_string)
        .ok_or_else(|| Error::http(503, "主程序未提供有效登录流程"))
}

fn random_hex(len: usize) -> Result<String> {
    let raw = sdk::host("random.bytes", json!({ "length": len }))?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(raw.as_str().unwrap_or(""))
        .map_err(|_| Error::http(503, "主程序随机数据无效"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn cas_replace(snapshot: &Snapshot, key: &str, value: Value, ttl_ms: i64) -> Result<()> {
    if !state::compare_exchange(Scope::Login, key, 1, snapshot.revision, value, ttl_ms)? {
        return Err(Error::http(409, "登录状态已变化，请重新发起").with_code("account_changed"));
    }
    Ok(())
}

struct CaptchaTicket {
    key: String,
    image: String,
    cookies: String,
}

fn merge_cookie(cookie: &str, raw: &[(String, String)]) -> String {
    let mut jar = json!({ "cookies": {} });
    for part in cookie.split(';') {
        let part = part.trim();
        let Some((key, _)) = part.split_once('=') else { continue };
        let key = key.trim();
        if !key.is_empty() { jar["cookies"][key] = json!(part); }
    }
    feed_cookies(&mut jar, raw);
    cookie_header(&jar)
}

/// 4.4.1 登录页新增图形验证码：先问 isNeedCpatcha，需要时取 getClientCaptcha 的图片与 captchaKey。
fn fetch_captcha(cookie: &str) -> Result<Option<CaptchaTicket>> {
    let (need, need_raw) = auth_get(NEED_CAPTCHA, cookie)?;
    let code = response_code(&need);
    if code != "0" {
        let msg = text(&need, &["msg", "message"]);
        return Err(Error::http(502, format!("SCNet 图形验证码状态查询失败（{code}：{msg}）")));
    }
    let mut cookies = merge_cookie(cookie, &need_raw);
    if need["data"].as_bool() != Some(true) {
        return Ok(None);
    }
    let (cap, cap_raw) = auth_get(GET_CAPTCHA, &cookies)?;
    let code = response_code(&cap);
    if code != "0" {
        let msg = text(&cap, &["msg", "message"]);
        return Err(Error::http(502, format!("SCNet 图形验证码获取失败（{code}：{msg}）")));
    }
    cookies = merge_cookie(&cookies, &cap_raw);
    let key = text(&cap, &["captchaKey"]);
    let image = cap["data"].as_str().unwrap_or("").trim().to_string();
    let image_ok = ["data:image/jpeg;base64,", "data:image/png;base64,", "data:image/webp;base64,"]
        .iter().any(|prefix| image.starts_with(prefix));
    if key.is_empty() || !image_ok || image.len() > 170_000 {
        return Err(Error::http(502, "SCNet 图形验证码响应格式无效"));
    }
    Ok(Some(CaptchaTicket { key, image, cookies }))
}

fn password_interaction(step: &str, message: &str, image: Option<&str>, expires_at: i64) -> Value {
    let mut fields = vec![
        json!({ "key": "username", "label": "账号（用户名/手机号）", "type": "text",
            "secret": false, "optional": false, "options": [] }),
        json!({ "key": "password", "label": "密码", "type": "text",
            "secret": true, "optional": false, "options": [] }),
    ];
    if image.is_some() {
        fields.push(json!({ "key": "captcha", "label": "图形验证码（上方图片）", "type": "text",
            "secret": false, "optional": false, "options": [] }));
    }
    let mut interaction = json!({
        "id": step, "title": "SCNet 账号密码登录", "message": message, "fields": fields
    });
    if let Some(image) = image {
        // 宿主 Interaction 没有独立的位图字段：用 qr.imageDataUrl 渲染 4.4.1 图形验证码。
        interaction["qr"] = json!({ "imageDataUrl": image, "expiresAt": expires_at });
    }
    interaction
}

fn password_started(flow: &str, interaction: &Value) -> Value {
    json!({
        "flow": flow, "url": "", "poll_interval_ms": 1500,
        "instructions": interaction["message"].as_str().unwrap_or(""),
        "interaction": interaction,
        "login_ui": { "browserMode": "none", "manualCallback": false,
            "callbackInput": "url", "cookieCapture": null, "captureCallback": false }
    })
}

fn login_live(created: i64) -> bool {
    created > 0 && sdk::now().saturating_sub(created) < LOGIN_TTL_MS - 1000
}

fn login_start(params: &Value) -> Result<Value> {
    let flow = login_flow(params)?;
    let index = params["payload"]["methodIndex"].as_u64().unwrap_or(0);
    if index != 0 {
        return Err(Error::http(400, "验证码请用短信入口，KEY 请用表单提交"));
    }
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let phase = snapshot.value["phase"].as_str().unwrap_or("");
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    // 只有"正在进行中"的密码步骤才阻止新登录；done/failed 墓碑允许直接重新发起
    if phase == "password" && login_live(created) {
        return Err(Error::http(409, "已有进行中的登录，请先完成或取消"));
    }
    let ticket = fetch_captcha("")?;
    let step = random_hex(12)?;
    let created_at = sdk::now();
    let message = if ticket.is_some() {
        "填写超算互联网账号与密码，并输入图片中的图形验证码；密码经 RSA 加密提交，不保存。"
    } else {
        "填写超算互联网账号与密码；密码经 RSA 加密提交，不保存。"
    };
    let interaction = password_interaction(
        &step, message, ticket.as_ref().map(|t| t.image.as_str()), created_at + LOGIN_TTL_MS,
    );
    cas_replace(&snapshot, LOGIN_KEY, json!({
        "phase": "password", "step": step, "flow": flow, "created_at": created_at, "attempts": 0,
        "message": message,
        "captcha_key": ticket.as_ref().map(|t| t.key.as_str()).unwrap_or(""),
        "captcha_image": ticket.as_ref().map(|t| t.image.as_str()).unwrap_or(""),
        "cookies": ticket.as_ref().map(|t| t.cookies.as_str()).unwrap_or("")
    }), LOGIN_TTL_MS)?;
    Ok(password_started(&flow, &interaction))
}

fn password_login(username: &str, password: &str, captcha: &str, captcha_key: &str, cookie: &str) -> Result<Value> {
    if username.is_empty() || username.len() > 128 || password.is_empty() {
        return Err(Error::http(400, "请填写账号与密码"));
    }
    let encrypted = rsa_encrypt_password(password)?;
    let form = format!(
        "username={}&password={}&captcha={}&encrypted=true&isSevenDaysValidity=true&sensors_anon_id=&captchaKey={}",
        form_encode(username), form_encode(&encrypted), form_encode(captcha.trim()), form_encode(captcha_key)
    );
    let (v, resp) = auth_form(LOGIN_PASSWORD, &form, cookie)?;
    let code = response_code(&v);
    if code == "1006" {
        return Err(Error::http(400, "图形验证码错误或已过期").with_code("captcha_invalid"));
    }
    if code == "1014" {
        return Err(Error::http(401, "账号或密码错误（1014）").with_code("login_failed"));
    }
    if code == "1021" {
        return Err(Error::http(429, "登录尝试过于频繁（1021），请 5 分钟后再试").with_code("login_failed"));
    }
    login_code_ok(&v).map_err(|e| redact(e, &[password.to_string()]))?;
    let mut secret = new_secret("password");
    feed_cookies(&mut secret, &resp);
    let token = text(&v["data"], &["token", "accessToken"]);
    if token.is_empty() { return Err(Error::http(502, "SCNet 登录未返回 token")); }
    secret["access_token"] = json!(token);
    enrich_session(&mut secret).map_err(|e| redact(e, &[password.to_string(), token.clone()]))?;
    account_json(&secret)
}

fn password_retry(snapshot: &Snapshot, flow: &str) -> Result<Value> {
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    let attempts = snapshot.value["attempts"].as_u64().unwrap_or(0) + 1;
    let fail = |message: &str| -> Value {
        let _ = cas_replace(snapshot, LOGIN_KEY, json!({
            "phase": "failed", "flow": flow, "created_at": sdk::now(), "message": message
        }), 120_000);
        json!({ "state": "failed", "message": message })
    };
    if !login_live(created) {
        return Ok(fail("登录已过期，请重新发起"));
    }
    if attempts >= 5 {
        return Ok(fail("图形验证码连续错误次数过多，请重新发起登录"));
    }
    let ticket = match fetch_captcha("") {
        Ok(ticket) => ticket,
        Err(e) => return Ok(fail(&format!("图形验证码刷新失败：{}", e.message))),
    };
    let step = random_hex(12)?;
    let message = if ticket.is_some() {
        "需要图形验证码或验证码已过期，已刷新，请重新填写账号、密码和新的图形验证码。"
    } else {
        "图形验证码已取消要求，请重新填写账号与密码。"
    };
    let interaction = password_interaction(
        &step, message, ticket.as_ref().map(|t| t.image.as_str()), created + LOGIN_TTL_MS,
    );
    let ttl = (created + LOGIN_TTL_MS - sdk::now()).max(1000);
    cas_replace(snapshot, LOGIN_KEY, json!({
        "phase": "password", "step": step, "flow": flow, "created_at": created, "attempts": attempts,
        "message": message,
        "captcha_key": ticket.as_ref().map(|t| t.key.as_str()).unwrap_or(""),
        "captcha_image": ticket.as_ref().map(|t| t.image.as_str()).unwrap_or(""),
        "cookies": ticket.as_ref().map(|t| t.cookies.as_str()).unwrap_or("")
    }), ttl)?;
    Ok(json!({ "state": "pending", "interaction": interaction }))
}

fn login_submit(params: &Value) -> Result<Value> {
    let flow = login_flow(params)?;
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    if snapshot.value["phase"].as_str() != Some("password")
        || snapshot.value["flow"].as_str() != Some(flow.as_str())
        || !login_live(created)
        || params["interaction"].as_str() != snapshot.value["step"].as_str()
    {
        return Err(Error::http(409, "登录步骤已变化或过期，请重新发起"));
    }
    let username = text(&params["inputs"], &["username"]);
    let password = params["inputs"]["password"].as_str().unwrap_or("").to_string();
    let captcha = text(&params["inputs"], &["captcha"]);
    if username.is_empty() || username.len() > 128 || password.is_empty() {
        return Err(Error::http(400, "请填写账号与密码"));
    }
    let captcha_key = snapshot.value["captcha_key"].as_str().unwrap_or("");
    if !captcha_key.is_empty() && captcha.is_empty() {
        return Err(Error::http(400, "请填写图形验证码（见上方图片）"));
    }
    let cookie = snapshot.value["cookies"].as_str().unwrap_or("");
    let result = password_login(&username, &password, &captcha, captcha_key, cookie);
    let current = state::get(Scope::Login, LOGIN_KEY, 1)?;
    // 墓碑 + 幂等：宿主可能在 submit 之后仍补一轮 poll，不能把结果清成 null，
    // 否则迟到的 poll 只能报"过期或取消"，真实失败原因也会被吞掉。
    match result {
        Ok(account) => {
            let _ = cas_replace(&current, LOGIN_KEY, json!({
                "phase": "done", "flow": flow, "created_at": sdk::now(), "account": account
            }), 120_000);
            Ok(login::done(account))
        }
        Err(e) if e.code.as_deref() == Some("captcha_invalid") => password_retry(&current, &flow),
        Err(e) => {
            let _ = cas_replace(&current, LOGIN_KEY, json!({
                "phase": "failed", "flow": flow, "created_at": sdk::now(), "message": e.message
            }), 120_000);
            Ok(json!({ "state": "failed", "message": e.message }))
        }
    }
}

fn login_poll(params: &Value) -> Result<Value> {
    let flow = login_flow(params)?;
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let phase = snapshot.value["phase"].as_str().unwrap_or("");
    let same_flow = snapshot.value["flow"].as_str() == Some(flow.as_str());
    if same_flow && phase == "done" {
        return Ok(login::done(snapshot.value["account"].clone()));
    }
    if same_flow && phase == "failed" {
        return Ok(json!({ "state": "failed",
            "message": snapshot.value["message"].as_str().unwrap_or("SCNet 登录失败") }));
    }
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    if phase != "password" || !same_flow || !login_live(created) {
        return Ok(json!({ "state": "failed", "message": "登录已过期或取消，请重新发起" }));
    }
    let step = snapshot.value["step"].as_str().unwrap_or("");
    let image = snapshot.value["captcha_image"].as_str().filter(|s| !s.is_empty());
    let message = snapshot.value["message"].as_str()
        .unwrap_or("填写超算互联网账号与密码；密码经 RSA 加密提交，不保存。");
    let interaction = password_interaction(step, message, image, created + LOGIN_TTL_MS);
    Ok(json!({ "state": "pending", "interaction": interaction }))
}

fn login_cancel(params: &Value) -> Result<Value> {
    let _ = login_flow(params)?;
    let snapshot = state::get(Scope::Login, LOGIN_KEY, 1)?;
    let _ = cas_replace(&snapshot, LOGIN_KEY, Value::Null, 1000);
    let sms_snapshot = state::get(Scope::Login, SMS_KEY, 1)?;
    let _ = cas_replace(&sms_snapshot, SMS_KEY, Value::Null, 1000);
    Ok(Value::Null)
}

// ---------------------------------------------------------------- 登录：短信

fn sms_send(params: &Value) -> Result<Value> {
    let params = if params["payload"].is_object() { &params["payload"] } else { params };
    let req: sms::Request = serde_json::from_value(params.clone())
        .map_err(|_| Error::http(400, "短信登录参数无效"))?;
    let phone = req.phone.trim().to_string();
    if phone.len() != 11 || !phone.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::http(400, "请填写 11 位中国大陆手机号"));
    }
    let form = format!("phoneNum={}", form_encode(&phone));
    let (v, resp) = auth_form_with(SEND_SMS, &form, "", true)?;
    login_code_ok(&v).map_err(|e| {
        if e.message.contains("1022") {
            Error::http(401, "该手机号未注册或未绑定 SCNet 账号（1022），请改用账号密码或 API KEY 登录")
                .with_code("login_failed")
        } else if e.message.contains("1021") {
            Error::http(429, "验证码请求过于频繁（1021），请 5 分钟后再试").with_code("login_failed")
        } else if e.message.contains("1016") {
            Error::http(401, format!("{}（SCNet 拒绝发送验证码：请确认该手机号是账号绑定的安全手机，或 5 分钟后再试；也可改用账号密码 / API KEY 登录）", e.message))
                .with_code("login_failed")
        } else { e }
    })?;
    let mut cookie_secret = new_secret("sms");
    feed_cookies(&mut cookie_secret, &resp);
    let ticket = random_hex(16)?;
    let snapshot = state::get(Scope::Login, SMS_KEY, 1)?;
    cas_replace(&snapshot, SMS_KEY, json!({
        "phone": phone, "ticket": ticket, "cookies": cookie_secret["cookies"],
        "created_at": sdk::now()
    }), SMS_TTL_MS)?;
    Ok(sms::sent(json!({ "ticket": ticket }), 60, 300))
}

fn sms_verify(params: &Value) -> Result<Value> {
    let params = if params["payload"].is_object() { &params["payload"] } else { params };
    let req: sms::Request = serde_json::from_value(params.clone())
        .map_err(|_| Error::http(400, "短信登录参数无效"))?;
    let snapshot = state::get(Scope::Login, SMS_KEY, 1)?;
    if snapshot.value["phase"].as_str() == Some("done") {
        // 宿主合同：login.sms.verify 成功必须直接返回账号对象（identity/public/secret 在顶层），
        // 不能包成 {state:"done", account:{…}}，否则宿主报「插件必须返回稳定、非空的账号身份」。
        let account = snapshot.value["account"].clone();
        if account["identity"].as_str().map(|v| !v.trim().is_empty()).unwrap_or(false) {
            return Ok(account);
        }
    }
    if snapshot.value["phase"].as_str() == Some("failed") {
        return Err(Error::http(401, snapshot.value["message"].as_str().unwrap_or("SCNet 短信登录失败"))
            .with_code("login_failed"));
    }
    let created = snapshot.value["created_at"].as_i64().unwrap_or(0);
    let ticket = req.ticket["ticket"].as_str().unwrap_or("");
    if created <= 0 || sdk::now() - created > SMS_TTL_MS
        || ticket.is_empty() || ticket != snapshot.value["ticket"].as_str().unwrap_or("")
        || req.phone.trim() != snapshot.value["phone"].as_str().unwrap_or("")
    {
        return Err(Error::http(409, "验证码会话已过期或不匹配，请重新发送"));
    }
    if req.code.trim().is_empty() { return Err(Error::http(400, "请填写短信验证码")); }
    let cookie = snapshot.value["cookies"].as_object()
        .map(|m| m.values().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("; "))
        .unwrap_or_default();
    let result = (|| -> Result<Value> {
        let anon = random_hex(16)?;
        let form = format!(
            "messageCode={}&sensors_anon_id={}&isSevenDaysValidity=true",
            form_encode(req.code.trim()),
            anon
        );
        let (v, resp) = auth_form_with(LOGIN_SMS, &form, &cookie, true)?;
        login_code_ok(&v).map_err(|e| {
            if e.message.contains("1006") {
                Error::http(401, "验证码无效或已过期（1006），请重新发送").with_code("login_failed")
            } else { e }
        })?;
        let mut secret = new_secret("sms");
        secret["cookies"] = snapshot.value["cookies"].clone();
        feed_cookies(&mut secret, &resp);
        let token = text(&v["data"], &["token", "accessToken"]);
        if token.is_empty() { return Err(Error::http(502, "SCNet 短信登录未返回 token")); }
        secret["access_token"] = json!(token);
        enrich_session(&mut secret)?;
        account_json(&secret)
    })();
    let current = state::get(Scope::Login, SMS_KEY, 1)?;
    // 墓碑 + 幂等：成功后重放同一个账号对象（顶层 identity），失败按宿主合同返回错误
    match result {
        Ok(account) => {
            let _ = cas_replace(&current, SMS_KEY, json!({
                "phase": "done", "created_at": sdk::now(), "account": account
            }), 120_000);
            Ok(account)
        }
        Err(e) => {
            let message = e.message.clone();
            let _ = cas_replace(&current, SMS_KEY, json!({
                "phase": "failed", "created_at": sdk::now(), "message": message
            }), 120_000);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- 账号表单（KEY / 桌面令牌）

fn normalize(params: &Value) -> Result<Value> {
    let secret_in = if params["secret"].is_object() { &params["secret"] }
        else if params["payload"]["secret"].is_object() { &params["payload"]["secret"] }
        else if params["pluginSecret"].is_object() { &params["pluginSecret"] }
        else { &params["secret"] };
    // 常驻表单（type api + prompts）：宿主把 inputs 经 normalize 送入，信封兼容 source/payload/顶层
    let inputs = if params["source"]["payload"]["inputs"].is_object() { &params["source"]["payload"]["inputs"] }
        else if params["payload"]["inputs"].is_object() { &params["payload"]["inputs"] }
        else if params["inputs"].is_object() { &params["inputs"] }
        else { secret_in };
    let username = text(inputs, &["username", "accountName", "phoneNum"]);
    if !username.is_empty() && inputs.get("password").is_some() {
        // 4.4.1 图形验证码需要登录交互展示图片，不能走无交互的静态表单。
        return Err(Error::http(400, "账号密码登录已升级为交互式图形验证码，请选择「账号密码登录」后点击登录按钮填写")
            .with_code("login_method_required"));
    }
    // 凭据文件 / 粘贴 JSON：把 accessToken、API Key 从任意常见形状里挑出来
    let raw_credential = credential_text(params, inputs);
    if !raw_credential.is_empty() {
        return credential_import(&raw_credential);
    }
    // 常驻表单（KEY 登录等）宿主把字段放在 inputs 里（source.payload.inputs / payload.inputs / 顶层 inputs），
    // 兼容旧信封 secret / payload.secret / pluginSecret 与顶层平铺字段（issue #1：API Key 只读 secret_in 导致 KEY 登录恒报缺 Key）。
    let field = |keys: &[&str]| -> String {
        non_empty(&[
            text(inputs, keys),
            text(secret_in, keys),
            text(&params["source"]["payload"], keys),
            text(&params["payload"], keys),
            text(params, keys),
        ])
    };
    let api_key = field(&["api_key", "apiKey", "key", "llm_api_key", "llmApiKey"]);
    if !api_key.is_empty() {
        let serial = field(&["device_serial", "deviceSerial", "serial"]);
        return login_with_key(&api_key, &serial);
    }
    let desktop_token = field(&["desktop_token", "desktopToken", "accessToken", "access_token"]);
    if !desktop_token.is_empty() {
        return login_with_desktop(&desktop_token);
    }
    Err(Error::http(400, "请提供 API Key，或使用账号密码 / 验证码登录"))
}

/// API Key 登录：先用 /models 探活，再落 secret（KEY 无管理面会话）。
fn login_with_key(api_key: &str, serial: &str) -> Result<Value> {
    if !api_key.starts_with("sk-") || api_key.len() > 512 {
        return Err(Error::http(400, "API Key 形态无效（应为 sk-… ）"));
    }
    let resp = http::open_raw_timeout("GET", &join_url(LLM_BASE, "/models"),
        llm_headers(api_key, "application/json"), None, 30_000)?;
    if resp.status == 401 || resp.status == 403 {
        return Err(Error::http(401, "API Key 无效或已禁用").with_code("login_required"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(Error::http(502, format!("SCNet 模型接口 HTTP {}", resp.status)));
    }
    let mut secret = new_secret("key");
    secret["api_key"] = json!(api_key);
    secret["device_serial"] = json!(serial);
    account_json(&secret)
}

/// 桌面端登录态（accessToken）登录：重建 Cookie 会话后补齐 accountId / 组 / Activity Key。
fn login_with_desktop(desktop_token: &str) -> Result<Value> {
    let form = format!("desktopToken={}&sensors_anon_id=", form_encode(desktop_token));
    let (v, resp) = auth_form(LOGIN_TOKEN, &form, "")?;
    login_code_ok(&v)?;
    let mut secret = new_secret("desktop");
    feed_cookies(&mut secret, &resp);
    let token = text(&v["data"], &["token", "accessToken"]);
    secret["access_token"] = json!(if token.is_empty() { desktop_token.to_string() } else { token });
    enrich_session(&mut secret)?;
    account_json(&secret)
}

// ---------------------------------------------------------------- 凭据文件导入

/// 取凭据文本：宿主「导入凭据文件」单文件走 `authFileContent`，多文件按份逐次提交；
/// 粘贴或非 file 声明方法则落在 `inputs.credentialJson`。
fn credential_text(params: &Value, inputs: &Value) -> String {
    for candidate in [
        &params["authFileContent"],
        &params["payload"]["authFileContent"],
        &params["source"]["content"],
        &params["source"]["payload"]["credentialJson"],
        &params["source"]["payload"]["credentialText"],
        &params["source"]["payload"]["credential"],
        &params["source"]["payload"]["credentials"],
        &inputs["credentialJson"],
        &inputs["credentialText"],
        &inputs["credential"],
        &inputs["credentials"],
    ] {
        if let Some(value) = candidate.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return value.to_string();
        }
    }
    String::new()
}

/// 递归找第一个非空的字符串字段（同层优先，再逐层深入）。
fn pick_str(value: &Value, keys: &[&str], depth: usize) -> String {
    if depth > 6 {
        return String::new();
    }
    if let Some(obj) = value.as_object() {
        for key in keys {
            if let Some(found) = obj.get(*key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                return found.to_string();
            }
        }
        for (_, child) in obj {
            if child.is_object() || child.is_array() {
                let found = pick_str(child, keys, depth + 1);
                if !found.is_empty() {
                    return found;
                }
            }
        }
    } else if let Some(items) = value.as_array() {
        for child in items {
            let found = pick_str(child, keys, depth + 1);
            if !found.is_empty() {
                return found;
            }
        }
    }
    String::new()
}

/// 凭据文件解析：JSON（含 Agent2API 账号导出、会话文件）或纯文本令牌。
fn credential_import(raw: &str) -> Result<Value> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(Error::http(400, "凭据内容为空"));
    }
    if trimmed.contains("desktopActiveSession") {
        return Err(Error::http(400,
            "这是 4.3.0 桌面端加密后的 config.json（AES-256-GCM，密钥绑定本机路径），插件无法解密；请改用账号密码 / 验证码 / API Key"));
    }
    let parsed = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        Some(serde_json::from_str::<Value>(trimmed)
            .map_err(|_| Error::http(400, "凭据 JSON 格式无效"))?)
    } else {
        None
    };
    let (token, key, serial) = match &parsed {
        Some(v) => (
            pick_str(v, &["accessToken", "access_token", "desktop_token", "desktopToken", "token"], 0),
            pick_str(v, &["api_key", "apiKey", "llm_api_key", "llmApiKey"], 0),
            pick_str(v, &["device_serial", "deviceSerial", "serial"], 0),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    if !key.is_empty() {
        return login_with_key(&key, &serial);
    }
    if !token.is_empty() {
        return login_with_desktop(&token);
    }
    if parsed.is_none() {
        // 纯文本：sk- 当 API Key，其余按桌面登录态处理
        return if trimmed.starts_with("sk-") {
            login_with_key(trimmed, "")
        } else {
            login_with_desktop(trimmed)
        };
    }
    Err(Error::http(400, "凭据 JSON 里找不到 accessToken / access_token / api_key，请确认是 SCNet 登录凭据"))
}

// ---------------------------------------------------------------- 活动自动领取（签到）

fn beijing_day() -> String {
    ((sdk::now() / 1000 + 8 * 3600) / 86400).to_string()
}

/// 设备活动券：AES-128-ECB / Pkcs7 / base64，与桌面端 crypto-js 参数逐字一致。
fn coupon_code(serial: &str) -> Result<String> {
    use aes::Aes128;
    use cipher::{BlockEncryptMut, KeyInit};
    let enc = ecb::Encryptor::<Aes128>::new_from_slice(COUPON_AES_KEY)
        .map_err(|_| Error::http(500, "活动券 AES 密钥无效"))?;
    let out = enc.encrypt_padded_vec_mut::<cipher::block_padding::Pkcs7>(serial.as_bytes());
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

fn device_serial(secret: &Value) -> Option<String> {
    let manual = secret["device_serial"].as_str().unwrap_or("").trim().to_string();
    if !manual.is_empty() { return Some(manual); }
    sdk::client_device::machine_id(PROVIDER).ok().flatten()
}

/// 与桌面端登录后自动执行的活动领取同一流程：
/// 1) 拉取启用中的 clientActivity 并逐个 claim-and-redeem；
/// 2) 设备序列号活动券（2kFHnfgb 加密券码 / 4BORvkfC 空券码），每设备每账号只领一次。
fn checkin(secret: &mut Value) -> Result<Value> {
    let mut claimed: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let list = mgmt(secret, "POST", ACTIVITY_LIST, Some(&json!({
        "activityName": "", "activityType": "clientActivity", "createBy": "",
        "endTime": "", "page": 1, "size": 20, "startTime": "",
        "status": "enable", "timeType": "activityTime"
    }))).unwrap_or(Value::Null);
    if let Some(records) = list["records"].as_array() {
        for record in records {
            // 券接口用的 activityCode 实际是列表里的 marketActivityId（桌面端同口径）
            let code = record["marketActivityId"].as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| record["activityCode"].as_str())
                .unwrap_or("");
            if code.is_empty() { continue; }
            match mgmt(secret, "POST", ACTIVITY_CLAIM, Some(&json!({ "activityCode": code }))) {
                Ok(_) => claimed.push(code.to_string()),
                Err(e) if e.message.contains("已") || e.message.contains("重复") || e.message.contains("试用")
                    || e.message.contains("MARKET030037")
                    || e.message.contains("already") || e.message.contains("redeemed") => skipped.push(code.to_string()),
                Err(e) => failed.push(format!("{code}: {}", e.message)),
            }
        }
    }
    let mut serial_used = false;
    if let Some(serial) = device_serial(secret) {
        serial_used = true;
        let encrypted = coupon_code(&serial).unwrap_or_default();
        for (code, coupon) in [("2kFHnfgb", encrypted.as_str()), ("4BORvkfC", "")] {
            if secret["redeemed"][code].as_bool() == Some(true) { skipped.push(code.to_string()); continue; }
            match mgmt(secret, "POST", COUPON_REDEEM,
                Some(&json!({ "activityCode": code, "couponCode": coupon })))
            {
                Ok(_) => { secret["redeemed"][code] = json!(true); claimed.push(code.to_string()); }
                Err(e) if e.message.contains("已") || e.message.contains("重复")
                    || e.message.contains("already") || e.message.contains("redeemed") =>
                {
                    secret["redeemed"][code] = json!(true);
                    skipped.push(code.to_string());
                }
                // 1001 = 服务端活动不可用（当前设备券即如此）：不标记已领，留待日后重试
                Err(e) if e.message.contains("1001") => skipped.push(format!("{code}(服务端1001)")),
                Err(e) => failed.push(format!("{code}: {}", e.message)),
            }
        }
    }
    Ok(json!({ "claimed": claimed, "skipped": skipped, "failed": failed, "serialUsed": serial_used }))
}

/// 每天（北京时区）首次续期时自动领一次，失败不阻断对话。
fn auto_checkin(secret: &mut Value) {
    if secret["login_kind"].as_str() == Some("key") { return; }
    if secret["lastCheckinDay"].as_str() == Some(beijing_day().as_str()) { return; }
    let _ = checkin(secret);
    secret["lastCheckinDay"] = json!(beijing_day());
}

/// 宿主签到报告形状（与官方插件一致）：outcome/message/credit/streak/retryAt。
fn checkin_report(r: &Value) -> Value {
    let joined = |k: &str| r[k].as_array().map(|a| a.iter()
        .filter_map(|v| v.as_str()).collect::<Vec<_>>().join("、")).unwrap_or_default();
    let claimed = joined("claimed");
    let failed = joined("failed");
    let skipped = joined("skipped");
    let (outcome, message) = if !claimed.is_empty() {
        ("claimed", format!("已领取活动券：{claimed}"))
    } else if !failed.is_empty() {
        ("failed", format!("活动券领取失败：{failed}"))
    } else {
        ("done", format!("今日活动券已领取或无待领取项（{skipped}）"))
    };
    json!({
        "outcome": outcome, "message": message, "credit": Value::Null,
        "streak": Value::Null, "retryAt": Value::Null,
        "claimed": r["claimed"], "skipped": r["skipped"], "failed": r["failed"],
        "serialUsed": r["serialUsed"]
    })
}

/// 只读预览：活动列表 + 批量 redeem-status，绝不附带领取副作用。
fn claim_status() -> Result<Value> {
    let mut secret = sdk::account()?["secret"].clone();
    if secret["login_kind"].as_str() == Some("key")
        || secret["access_token"].as_str().unwrap_or("").is_empty()
    {
        return Ok(json!({ "status": "unknown", "claimable": false, "retryAt": Value::Null,
            "resultUnconfirmed": false, "note": "KEY 登录无管理面会话，无法查询活动券状态" }));
    }
    let list = mgmt(&mut secret, "POST", ACTIVITY_LIST, Some(&json!({
        "activityName": "", "activityType": "clientActivity", "createBy": "",
        "endTime": "", "page": 1, "size": 20, "startTime": "",
        "status": "enable", "timeType": "activityTime"
    }))).unwrap_or(Value::Null);
    let mut activities: Vec<Value> = Vec::new();
    let mut codes: Vec<String> = Vec::new();
    if let Some(records) = list["records"].as_array() {
        for r in records {
            let code = r["marketActivityId"].as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| r["activityCode"].as_str())
                .unwrap_or("").to_string();
            if code.is_empty() { continue; }
            codes.push(code.clone());
            activities.push(json!({ "code": code, "name": r["activityName"], "claimed": Value::Null }));
        }
    }
    let mut all = codes.clone();
    all.push("2kFHnfgb".into());
    all.push("4BORvkfC".into());
    let st = mgmt(&mut secret, "POST", COUPON_STATUS, Some(&json!({
        "activityCodeList": all, "activityCode": all.first().cloned().unwrap_or_default()
    }))).unwrap_or(Value::Null);
    let entries: Vec<Value> = st["activityStatusList"].as_array().cloned()
        .unwrap_or_else(|| if st.is_object() && !st.is_null() { vec![st.clone()] } else { Vec::new() });
    let claimed_flag = |v: &Value| -> bool {
        if let Some(b) = v.as_bool() { return b; }
        let s = &v["status"];
        !s.is_null() && s.as_i64() != Some(0) && (s.as_i64() == Some(20) || s.is_null())
    };
    let mut claimable = false;
    for a in activities.iter_mut() {
        let code = a["code"].as_str().unwrap_or("").to_string();
        if let Some(e) = entries.iter().find(|e| e["activityCode"].as_str() == Some(code.as_str())) {
            let c = claimed_flag(e);
            a["claimed"] = json!(c);
            if !c { claimable = true; }
        } else {
            claimable = true;
        }
    }
    Ok(json!({
        "status": if claimable { "inactive" } else { "active" },
        "claimable": claimable, "retryAt": Value::Null, "resultUnconfirmed": false,
        "activities": activities, "lastCheckinDay": secret["lastCheckinDay"]
    }))
}

// ---------------------------------------------------------------- token 续期

fn ensure(force: bool) -> Result<String> {
    let original = sdk::account()?["secret"].clone();
    let mut secret = original.clone();
    let kind = secret["login_kind"].as_str().unwrap_or("password").to_string();
    if kind == "key" {
        let key = secret["api_key"].as_str().unwrap_or("").to_string();
        if key.is_empty() { return Err(Error::http(401, "缺少 API Key").with_code("login_required")); }
        return Ok(key);
    }
    let token = secret["access_token"].as_str().unwrap_or("").to_string();
    if token.is_empty() { return Err(Error::http(401, "缺少 SCNet 会话").with_code("login_required")); }
    let recent = secret["refreshedAt"].as_i64().unwrap_or(0);
    if !force && recent > 0 && sdk::now() - recent < 60_000 && !secret["api_key"].as_str().unwrap_or("").is_empty() {
        return Ok(secret["api_key"].as_str().unwrap_or("").to_string());
    }
    // 会话续期：refresh=true 拿新 token；401 时用 desktopToken 重建 Cookie。
    let mut refreshed = mgmt(&mut secret, "GET", &format!("{USER_INFO}?includeToken=true&refresh=true"), None);
    if refreshed.is_err() {
        let form = format!("desktopToken={}&sensors_anon_id=", form_encode(&token));
        let (v, resp) = auth_form(LOGIN_TOKEN, &form, &cookie_header(&secret))?;
        login_code_ok(&v)?;
        feed_cookies(&mut secret, &resp);
        let new_token = text(&v["data"], &["token", "accessToken"]);
        if !new_token.is_empty() { secret["access_token"] = json!(new_token); }
        refreshed = mgmt(&mut secret, "GET", &format!("{USER_INFO}?includeToken=true&refresh=true"), None);
    }
    let info = refreshed.map_err(|_| Error::http(401, "SCNet 会话已失效，请重新登录").with_code("login_required"))?;
    if let Some(t) = info["accessToken"].as_str().filter(|t| !t.is_empty()) {
        secret["access_token"] = json!(t);
    }
    if secret["api_key"].as_str().unwrap_or("").is_empty() {
        enrich_session(&mut secret)?;
    }
    auto_checkin(&mut secret);
    secret["refreshedAt"] = json!(sdk::now());
    let result = sdk::host("account.update",
        json!({ "expect": original, "secret": secret, "public": view(&secret) }))?;
    if result["updated"] != true {
        return Err(Error::http(409, "SCNet 账号在续期期间已变化，请重试").with_code("account_changed"));
    }
    Ok(secret["api_key"].as_str().unwrap_or("").to_string())
}

fn expiring(_params: &Value) -> bool {
    // SCNet accessToken 无公开 exp；失效靠 401 → token.refresh 兜底。
    false
}

// ---------------------------------------------------------------- models / usage

fn models_list() -> Result<Value> {
    let cached = sdk::catalog::cached().unwrap_or(Value::Null);
    if cached.is_array() && !cached.as_array().unwrap().is_empty() {
        return Ok(cached);
    }
    models_refresh()
}

fn models_refresh() -> Result<Value> {
    let key = ensure(false)?;
    let resp = http::open_raw_timeout("GET", &join_url(LLM_BASE, "/models"),
        llm_headers(&key, "application/json"), None, 30_000)?;
    let status = resp.status;
    if !(200..300).contains(&status) {
        return Ok(sdk::catalog::failed(&format!("SCNet 模型目录 HTTP {status}")));
    }
    let headers = resp.headers.clone();
    let bytes = decode_bytes(&headers, resp.bytes(4 * 1024 * 1024)?)?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let models: Vec<Value> = v["data"].as_array().map(|list| list.iter().filter_map(|m| {
        let id = m["id"].as_str()?;
        Some(json!({ "id": id, "name": m["name"].as_str().unwrap_or(id),
            "context_length": m["context_length"].as_i64().unwrap_or(128000),
            "supportsToolCall": true, "supportsReasoning": true, "supportsImages": false }))
    }).collect()).unwrap_or_default();
    if models.is_empty() { return Ok(sdk::catalog::failed("SCNet 模型目录为空")); }
    Ok(sdk::catalog::refreshed(models))
}

/// 拉取全部额度记录：4.4.1 起统计接口返回 `records` + 分页（`pages`/`total`），
/// 旧响应 `list` 仍兼容；同时返回官方合计 `totalBalance`（字符串/数字均解析）。
fn statistics_records(secret: &mut Value, account_id: &str) -> Result<(Vec<Value>, Option<f64>)> {
    let size = 100u64;
    let first = mgmt(
        secret,
        "POST",
        STATISTICS,
        Some(&json!({ "accountId": account_id, "page": 1, "size": size })),
    )?;
    let mut records = first["records"].as_array().cloned()
        .or_else(|| first["list"].as_array().cloned())
        .unwrap_or_default();
    let official_total = first.get("totalBalance").and_then(num_opt).filter(|v| *v >= 0.0);
    if first["records"].is_array() {
        let pages = first["pages"].as_u64()
            .or_else(|| first["pages"].as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            .unwrap_or(1)
            .min(50);
        for page in 2..=pages {
            let data = mgmt(
                secret,
                "POST",
                STATISTICS,
                Some(&json!({ "accountId": account_id, "page": page, "size": size })),
            )?;
            let more = data["records"].as_array().cloned().unwrap_or_default();
            if more.is_empty() {
                break;
            }
            records.extend(more);
        }
    }
    Ok((records, official_total))
}

fn usage_query() -> Result<Value> {
    let mut secret = sdk::account()?["secret"].clone();
    if secret["login_kind"].as_str() == Some("key") || secret["access_token"].as_str().unwrap_or("").is_empty() {
        return Ok(json!({ "provider": PROVIDER, "plan": "免费额度", "windows": [],
            "note": "KEY 登录无管理面会话；额度请在超算互联网控制台查看" }));
    }
    let account_id = secret["account_id"].as_str().unwrap_or("").to_string();
    if account_id.is_empty() {
        return Ok(json!({ "provider": PROVIDER, "windows": [] }));
    }
    let (records, official_total) = statistics_records(&mut secret, &account_id)?;
    // 同一模型的多个套餐自动叠加：剩余与总量都求和。
    // 有效套餐（未停用、未过期）一律建窗口，剩余为 0 也保留 —— 面板才能显示「该模型 0 额度」，
    // 限制器也才有分模型数据可判；过期的套餐由 plan_enabled 剔除。不输出总额窗口。
    let plans = merge_plans(&records);
    let mut windows: Vec<Value> = Vec::new();
    let mut sources: Vec<Value> = Vec::new();
    let mut total_left = 0.0f64;
    for p in &plans {
        let used = (p.limit - p.balance).max(0.0);
        total_left += p.balance;
        let label = if p.plans > 1 {
            format!("{}（{} 个套餐叠加）", p.model, p.plans)
        } else {
            p.model.clone()
        };
        let percent = if p.limit > 0.0 { p.balance / p.limit * 100.0 } else { 0.0 };
        // 不写 window 字段：宿主把未知窗口码原样当标题（会显示成 "model"），
        // 省略后标题回落到 label（模型名），分组仍由 group 承担。
        windows.push(json!({
            "label": label, "key": p.model.clone(), "group": "模型额度",
            "unit": "tokens",
            "amount": used, "remaining": p.balance, "limit": p.limit,
            "remainingPercent": percent,
            "models": json!([p.model.clone()])
        }));
        // quotaSources 是宿主「限制器」认的分窗口数据源：id=模型 id，条件里可按模型精确选。
        sources.push(json!({
            "id": p.model.clone(), "label": label, "provider": PROVIDER, "channel": "免费额度",
            "models": json!([p.model.clone()]), "unit": "tokens",
            "remaining": p.balance, "total": p.limit, "used": used,
            "remainingPercent": percent,
            "expiresAt": p.expires_at
        }));
    }
    let mut usage = json!({
        "provider": PROVIDER, "unit": "tokens", "plan": "免费额度",
        "windows": windows, "quotaSources": sources
    });
    // 宿主「账号主额度·全部模型」只认顶层标量 totalLeft/available：
    // 各窗口都带 window/group/remainingPercent，锚不到唯一标量，必须显式给合计，
    // 否则「剩余额度 < 阈值」的条件永远判不出真假，账号不会被限制器跳过。
    // 4.3.0 起上游直接给官方合计 totalBalance（4.4.1 实测为字符串数值），优先采用；缺失时退回各模型剩余求和。
    usage["totalLeft"] = json!(official_total.unwrap_or(total_left));
    Ok(usage)
}

// ---------------------------------------------------------------- 错误分类

fn classify(status: u16, body: &Value) -> Value {
    let raw = text(body, &["msg", "message", "error_description"]);
    let raw = if raw.is_empty() {
        body["error"]["message"].as_str().unwrap_or("").to_string()
    } else { raw };
    let code = body["error"]["code"].as_str().unwrap_or("")
        .to_string();
    let kind = if status == 401 || status == 403 || code == "401" {
        "token_expired"
    } else if status == 402 || code == "402" || raw.contains("Insufficient Balance") {
        "quota_limited"
    } else if status == 429 {
        "quota_limited"
    } else {
        "fatal"
    };
    let mapped = match kind {
        "token_expired" => 401,
        "quota_limited" => if status == 402 { 402 } else { 429 },
        _ => match status { 400 | 404 | 413 | 422 | 503 => status, _ => 502 },
    };
    json!({ "kind": kind, "status": mapped, "message": raw, "upstream_code": null, "reset_at": null })
}

fn http_error(status: u16, body: &Value) -> Error {
    let class = classify(status, body);
    let mapped = class["status"].as_u64().unwrap_or(502) as u16;
    let code = match class["kind"].as_str() {
        Some("token_expired") => "login_required",
        Some("quota_limited") => if mapped == 402 { "quota_exhausted" } else { "rate_limited" },
        _ => "upstream_error",
    };
    Error::http(mapped, class["message"].as_str().unwrap_or("SCNet 上游错误")).with_code(code)
}

/// 账号「免费额度」明细：同一模型的多套餐自动叠加（剩余/总量都求和），只认未过期且未停用的套餐。
#[derive(Clone)]
struct QuotaPlan {
    model: String,
    balance: f64,
    limit: f64,
    plans: usize,
    /// 该模型所有套餐里最晚的到期时间（ms）；0 表示无到期时间。
    expires_at: i64,
}

const QUOTA_CACHE_KEY: &str = "scnet-quota-plans-v5";
const QUOTA_CACHE_SCHEMA: u32 = 5;
const QUOTA_CACHE_TTL_MS: i64 = 60_000;

/// 单个套餐条目 → (剩余, 总量)。总量优先取 purchaseCount（套餐购买额度），缺失时退回剩余量。
fn plan_amounts(r: &Value) -> (f64, f64) {
    let balance = num(&r["balance"]);
    let purchased = num(&r["purchaseCount"]);
    let limit = if purchased > 0.0 { purchased } else { balance };
    (balance, limit.max(balance))
}

/// 套餐是否有效：`status=disable` 一律剔除；其余（enable / 空）再看到期时间，过期的剔除。
/// 注意：有效但剩余为 0 的套餐要保留 —— 面板与限制器都要能看到「这个模型没额度了」。
fn plan_enabled(r: &Value) -> bool {
    let status = match &r["status"] {
        Value::String(s) => s.to_ascii_lowercase(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    if status == "disable" {
        return false;
    }
    match plan_expiry(r) {
        0 => true,
        at => at > sdk::now(),
    }
}

/// 套餐到期时间（ms）：兼容 `expireTime` / `endTime` / `validEndTime`。
/// 4.3.0 起上游改给 ISO 字符串（如 `2026-12-20T23:59:59`，无时区按北京时间）；旧数值秒/毫秒仍兼容。
fn plan_expiry(r: &Value) -> i64 {
    for key in ["expireTime", "endTime", "validEndTime"] {
        let raw = &r[key];
        if let Some(value) = raw.as_i64() {
            if value > 0 {
                // 秒级时间戳 ~1e9，毫秒级 ~1e12
                return if value < 100_000_000_000 { value.saturating_mul(1000) } else { value };
            }
            continue;
        }
        let Some(s) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else { continue };
        if let Ok(value) = s.parse::<i64>() {
            if value > 0 {
                return if value < 100_000_000_000 { value.saturating_mul(1000) } else { value };
            }
            continue;
        }
        if let Some(ms) = parse_iso_ms(s) {
            return ms;
        }
    }
    0
}

/// 解析 `YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|±HH:MM]` → epoch ms；无时区后缀按 UTC+8（上游为北京时间）。
fn parse_iso_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if b[10] != b'T' && b[10] != b' ' {
        return None;
    }
    let digits = |from: usize, to: usize| -> Option<i64> {
        let part = s.get(from..to)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<i64>().ok()
    };
    let year = digits(0, 4)?;
    let month = digits(5, 7)?;
    let day = digits(8, 10)?;
    let hour = digits(11, 13)?;
    let minute = digits(14, 16)?;
    let second = digits(17, 19)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // 时区后缀：Z=UTC；±HH:MM / ±HHMM 按偏移；缺省 UTC+8
    let mut offset_sec = 8 * 3600i64;
    let tail = &s[19..];
    let tz = tail.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if tz == "Z" || tz == "z" {
        offset_sec = 0;
    } else if let Some(sign) = tz.chars().next().filter(|c| *c == '+' || *c == '-') {
        let t = &tz[1..];
        let (oh, om) = if t.len() == 5 && t.as_bytes()[2] == b':' {
            (t.get(0..2)?.parse::<i64>().ok()?, t.get(3..5)?.parse::<i64>().ok()?)
        } else if t.len() == 4 {
            (t.get(0..2)?.parse::<i64>().ok()?, t.get(2..4)?.parse::<i64>().ok()?)
        } else if t.len() == 2 {
            (t.parse::<i64>().ok()?, 0)
        } else {
            return None;
        };
        offset_sec = (oh * 3600 + om * 60) * if sign == '-' { -1 } else { 1 };
    } else if !tz.is_empty() {
        return None;
    }
    // days_from_civil（Howard Hinnant 算法）：公历 → 距 1970-01-01 的天数
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let utc_sec = days * 86400 + hour * 3600 + minute * 60 + second - offset_sec;
    Some(utc_sec.saturating_mul(1000))
}

/// 把上游「套餐×模型」条目叠加成「模型」条目：同模型多套餐剩余/总量各自求和。
fn merge_plans(list: &[Value]) -> Vec<QuotaPlan> {
    let mut acc: Vec<QuotaPlan> = Vec::new();
    for r in list {
        let model = r["resourceId"].as_str().unwrap_or("").trim();
        if model.is_empty() || !plan_enabled(r) {
            continue;
        }
        let (balance, limit) = plan_amounts(r);
        if limit <= 0.0 {
            continue; // 没有购买量的空套餐
        }
        let expiry = plan_expiry(r);
        match acc.iter_mut().find(|p| p.model == model) {
            Some(p) => {
                p.balance += balance;
                p.limit += limit;
                p.plans += 1;
                p.expires_at = p.expires_at.max(expiry);
            }
            None => acc.push(QuotaPlan { model: model.to_string(), balance, limit, plans: 1, expires_at: expiry }),
        }
    }
    acc
}

/// 读额度清单：优先账号作用域缓存（宿主 TTL 60s），未命中再打管理面统计接口。
/// None 表示无管理面会话（KEY 登录 / 令牌缺失），无法判定。
fn quota_plans() -> Option<Vec<QuotaPlan>> {
    if let Ok(snapshot) = state::get(Scope::Account, QUOTA_CACHE_KEY, QUOTA_CACHE_SCHEMA) {
        if let Some(list) = snapshot.value["plans"].as_array() {
            let parsed: Vec<QuotaPlan> = list
                .iter()
                .filter_map(|p| {
                    let model = p["model"].as_str()?.to_string();
                    Some(QuotaPlan {
                        model,
                        balance: num(&p["balance"]),
                        limit: num(&p["limit"]),
                        plans: p["plans"].as_u64().unwrap_or(1) as usize,
                        expires_at: p["expiresAt"].as_i64().unwrap_or(0),
                    })
                })
                .collect();
            if !parsed.is_empty() {
                return Some(parsed);
            }
        }
    }
    let mut secret = sdk::account().ok()?["secret"].clone();
    if secret["login_kind"].as_str() == Some("key") {
        return None;
    }
    if secret["access_token"].as_str().unwrap_or("").is_empty() {
        return None;
    }
    let account_id = secret["account_id"].as_str().unwrap_or("").to_string();
    if account_id.is_empty() {
        return None;
    }
    let (records, _) = statistics_records(&mut secret, &account_id).ok()?;
    let acc = merge_plans(&records);
    let value = json!({
        "plans": acc.iter()
            .map(|p| json!({ "model": p.model, "balance": p.balance, "limit": p.limit, "plans": p.plans, "expiresAt": p.expires_at }))
            .collect::<Vec<_>>(),
        "at": sdk::now()
    });
    let revision = state::get(Scope::Account, QUOTA_CACHE_KEY, QUOTA_CACHE_SCHEMA)
        .map(|s| s.revision)
        .unwrap_or(0);
    let _ = state::compare_exchange(
        Scope::Account,
        QUOTA_CACHE_KEY,
        QUOTA_CACHE_SCHEMA,
        revision,
        value,
        QUOTA_CACHE_TTL_MS,
    );
    Some(acc)
}

/// 模型命中判定：允许请求名带后缀（如 `SCNet-Max-128k` → `SCNet-Max`），大小写不敏感。
fn quota_plan_hit<'a>(plans: &'a [QuotaPlan], model: &str) -> Option<&'a QuotaPlan> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    plans.iter().find(|p| {
        let pm = p.model.to_ascii_lowercase();
        pm == lower || lower.starts_with(&pm)
    })
}

fn plan_available_text(plans: &[QuotaPlan]) -> String {
    if plans.is_empty() {
        return "暂无".to_string();
    }
    plans
        .iter()
        .map(|p| format!("{}(剩 {:.0})", p.model, p.balance))
        .collect::<Vec<_>>()
        .join(" / ")
}

/// 请求前预检（限制器核心）：模型不在免费额度清单 → 直接 402，不下发上游；
/// 在清单但余额为 0 → 直接 402「额度已用尽」。读不到明细（KEY 登录）时放行，交给 402 兜底。
fn preflight_quota(model: &str) -> Option<Error> {
    if model.trim().is_empty() {
        return None;
    }
    let plans = quota_plans()?;
    if plans.is_empty() {
        return None;
    }
    match quota_plan_hit(&plans, model) {
        None => Some(
            Error::http(
                402,
                format!(
                    "模型「{model}」不在本账号的免费额度范围｜当前有额度的模型：{}。请换用免费模型，或到超算互联网控制台为该模型开通额度。",
                    plan_available_text(&plans)
                ),
            )
            .with_code("quota_exhausted"),
        ),
        Some(p) if p.balance <= 0.0 => Some(
            Error::http(
                402,
                format!(
                    "模型「{model}」的免费额度已用尽（合计 {:.0} tokens 已用完，包含 {} 个套餐）｜额度重置或领取活动券后即可继续。",
                    p.limit,
                    p.plans
                ),
            )
            .with_code("quota_exhausted"),
        ),
        Some(_) => None,
    }
}

/// 402 精准归因：区分「该模型本来就没有免费额度」与「额度已用尽」。
fn quota_hint_error(model: &str, body: &Value) -> Error {
    let raw = text(body, &["msg", "message", "error_description"]);
    let raw = if raw.is_empty() {
        body["error"]["message"].as_str().unwrap_or("Insufficient Balance").to_string()
    } else { raw };
    match quota_plans() {
        Some(plans) if !model.is_empty() && quota_plan_hit(&plans, model).is_none() => {
            let avail = plan_available_text(&plans);
            Error::http(
                402,
                format!("{raw}｜模型「{model}」不在当前账号的免费额度范围内（有额度的模型：{avail}）。换用免费模型，或到控制台为该模型开通额度。"),
            )
            .with_code("quota_exhausted")
        }
        Some(_) => Error::http(
            402,
            format!("{raw}｜模型「{model}」的免费额度已用尽，等待额度重置或先领取活动券。"),
        )
        .with_code("quota_exhausted"),
        None => Error::http(
            402,
            format!("{raw}｜额度不足（KEY 登录读不到额度明细，请在超算互联网控制台核对该模型是否开通）。"),
        )
        .with_code("quota_exhausted"),
    }
}

fn error_event(error: &Error) -> Value {
    let status = error.status.unwrap_or(502);
    json!({ "error": { "message": error.message, "status": status,
        "type": error.code, "code": error.code, "upstreamCode": error.upstream_code, "resetAt": error.reset_at } })
}

fn redact_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() { out = out.replace(secret.as_str(), "[redacted]"); }
    }
    let mut result = String::new();
    let mut rest = out.as_str();
    while let Some(start) = rest.find("eyJ") {
        result.push_str(&rest[..start]);
        let after = &rest[start..];
        let len = after.bytes().take_while(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b)).count();
        if len >= 20 { result.push_str("[redacted]"); } else { result.push_str(&after[..len]); }
        rest = &after[len..];
    }
    result.push_str(rest);
    result.chars().take(4096).collect()
}

fn redact(mut error: Error, secrets: &[String]) -> Error {
    error.message = redact_text(&error.message, secrets);
    error
}

// ---------------------------------------------------------------- conversation

struct ChunkFeed { buf: Vec<u8>, pos: usize, eof: bool }

impl ChunkFeed {
    fn push(&mut self, chunk: &[u8]) {
        if self.pos >= self.buf.len() { self.buf.clear(); self.pos = 0; }
        else if self.pos >= 64 * 1024 { self.buf.drain(..self.pos); self.pos = 0; }
        self.buf.extend_from_slice(chunk);
    }
}

impl Read for ChunkFeed {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.buf.len() {
            if self.eof { return Ok(0); }
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

enum BodyStream {
    Plain(ChunkFeed),
    Gzip(flate2::read::GzDecoder<ChunkFeed>),
    Deflate(flate2::read::ZlibDecoder<ChunkFeed>),
    Br(brotli::Decompressor<ChunkFeed>),
}

impl BodyStream {
    fn new(enc: &str) -> Self {
        let feed = ChunkFeed { buf: Vec::new(), pos: 0, eof: false };
        if enc.contains("gzip") { Self::Gzip(flate2::read::GzDecoder::new(feed)) }
        else if enc.contains("deflate") { Self::Deflate(flate2::read::ZlibDecoder::new(feed)) }
        else if enc.contains("br") { Self::Br(brotli::Decompressor::new(feed, 4096)) }
        else { Self::Plain(feed) }
    }
    fn feed(&mut self) -> &mut ChunkFeed {
        match self { Self::Plain(f) => f, Self::Gzip(d) => d.get_mut(), Self::Deflate(d) => d.get_mut(), Self::Br(d) => d.get_mut() }
    }
    fn pull(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        match self { Self::Plain(f) => f.read(out), Self::Gzip(d) => d.read(out), Self::Deflate(d) => d.read(out), Self::Br(d) => d.read(out) }
    }
}

#[derive(Default)]
struct Output { pending: Vec<u8>, started: bool, finish: bool, done: bool }

impl Output {
    fn emit(&mut self, bytes: &[u8], useful: bool) -> Result<()> {
        if self.started { return sdk::stream_bytes(bytes); }
        if self.pending.len().saturating_add(bytes.len()) > 256 * 1024 {
            return Err(Error::http(502, "SCNet 持续返回空事件，没有有效回答"));
        }
        self.pending.extend_from_slice(bytes);
        if useful {
            sdk::stream_head(200)?;
            self.started = true;
            sdk::stream_bytes(&self.pending)?;
            self.pending.clear();
        }
        Ok(())
    }

    fn event(&mut self, raw: &str) -> Result<()> {
        if self.done { return Ok(()); }
        if raw.trim() == "[DONE]" {
            if !self.finish { return Err(Error::http(502, "SCNet 流提前结束，缺少 finish_reason")); }
            self.emit(b"data: [DONE]\n\n", true)?;
            self.done = true;
            return Ok(());
        }
        let value: Value = serde_json::from_str(raw)
            .map_err(|_| Error::http(502, "SCNet 流事件不是有效 JSON"))?;
        if value.get("error").is_some_and(|e| !e.is_null()) { return Err(http_error(200, &value)); }
        let mut useful = false;
        if let Some(choices) = value["choices"].as_array() {
            for choice in choices {
                if choice["finish_reason"].as_str().is_some_and(|r| !r.is_empty()) { self.finish = true; useful = true; }
                for key in ["content", "reasoning_content", "reasoning"] {
                    if choice["delta"][key].as_str().is_some_and(|t| !t.is_empty()) { useful = true; }
                }
                if choice["delta"]["tool_calls"].as_array().is_some_and(|c| !c.is_empty()) { useful = true; }
            }
        }
        if self.finish && value.get("usage").is_some_and(|u| !u.is_null()) { useful = true; }
        self.emit(format!("data: {raw}\n\n").as_bytes(), useful)
    }

    fn fail(&self, error: &Error) -> Result<()> {
        if self.started { sdk::stream_event(&error_event(error))?; }
        Ok(())
    }
}

fn relay_json(v: Value) -> Result<()> {
    if v.get("error").is_some_and(|e| !e.is_null()) { return Err(http_error(502, &v)); }
    let choice = &v["choices"][0];
    let message = &choice["message"];
    sdk::stream_head(200)?;
    let base = json!({ "id": v["id"].as_str().unwrap_or("chatcmpl-scnet"),
        "object": "chat.completion.chunk", "created": v["created"], "model": v["model"] });
    let mut first = base.clone();
    first["choices"] = json!([{ "index": 0,
        "delta": { "role": "assistant", "content": message["content"].as_str().unwrap_or("") },
        "finish_reason": null }]);
    sdk::stream_event(&first)?;
    let mut last = base;
    last["choices"] = json!([{ "index": 0, "delta": {},
        "finish_reason": choice["finish_reason"].as_str().unwrap_or("stop") }]);
    sdk::stream_event(&last)?;
    sdk::stream_bytes(b"data: [DONE]\n\n")?;
    Ok(())
}

fn conversation(params: &mut Value) -> Result<()> {
    let key = ensure(false)?;
    let secret = sdk::account()?["secret"].clone();
    let protected = vec![
        key.clone(),
        secret["access_token"].as_str().unwrap_or("").to_string(),
    ];
    let mut body = sdk::take_body(params).unwrap_or_else(|| json!({}));
    body["stream"] = json!(true);
    if body.get("stream_options").is_none_or(Value::is_null) {
        body["stream_options"] = json!({ "include_usage": true });
    } else if let Some(options) = body["stream_options"].as_object_mut() {
        options.insert("include_usage".into(), json!(true));
    }
    let url = join_url(LLM_BASE, "/chat/completions");
    // 请求前额度预检：模型没有免费额度 / 额度已用尽时直接拒绝，不消耗上游调用。
    if let Some(model) = body["model"].as_str() {
        if let Some(error) = preflight_quota(model) {
            return Err(redact(error, &protected));
        }
    }
    let mut response = http::open_timeout("POST", &url, llm_headers(&key, "text/event-stream"), Some(&body), 600_000)
        .map_err(|e| redact(e, &protected))?;
    if !(200..300).contains(&response.status) {
        let status = response.status;
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let v: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        if status == 402 {
            let model = body["model"].as_str().unwrap_or("").to_string();
            return Err(redact(quota_hint_error(&model, &v), &protected));
        }
        return Err(redact(http_error(status, &v), &protected));
    }
    let content_type = header(&response.headers, "content-type").to_ascii_lowercase();
    if content_type.contains("text/html") {
        return Err(Error::http(502, "SCNet 返回了网页而不是模型回答").with_code("protocol_error"));
    }
    if content_type.contains("application/json") {
        let headers = response.headers.clone();
        let bytes = response.bytes(4 * 1024 * 1024).map_err(|e| redact(e, &protected))?;
        let bytes = decode_bytes(&headers, bytes).map_err(|e| redact(e, &protected))?;
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::http(502, "SCNet 上游响应不是有效 JSON"))?;
        return relay_json(v).map_err(|e| redact(e, &protected));
    }
    let mut output = Output::default();
    let mut decoder = SseDecoder::default();
    let mut total = 0usize;
    let enc = header(&response.headers, "content-encoding").to_ascii_lowercase();
    let mut body = BodyStream::new(&enc);
    let mut chunk_out = [0u8; 64 * 1024];
    let result = (|| -> Result<()> {
        loop {
            loop {
                match body.pull(&mut chunk_out) {
                    Ok(0) => {
                        if output.done { return Ok(()); }
                        return Err(Error::http(502, "SCNet 上游流提前中断，没有完整结束标记")
                            .with_code("scnet_stream_incomplete"));
                    }
                    Ok(n) => {
                        total = total.saturating_add(n);
                        if total > MAX_STREAM_BYTES {
                            return Err(Error::http(502, "SCNet 单次回答超过 64 MiB 限制"));
                        }
                        for raw in decoder.push(&chunk_out[..n])? {
                            output.event(&raw)?;
                            if output.done { return Ok(()); }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(Error::http(502, format!("SCNet 响应解码失败：{e}"))),
                }
            }
            match response.read().map_err(|e| redact(e, &protected))? {
                Some(bytes) => body.feed().push(&bytes),
                None => body.feed().eof = true,
            }
        }
    })();
    match result {
        Ok(()) => Ok(()),
        Err(mut error) => {
            error = redact(error, &protected);
            if error.status.is_none() { error.status = Some(502); }
            if output.started && !output.done { let _ = output.fail(&error); }
            Err(error)
        }
    }
}

// ---------------------------------------------------------------- dispatch

fn handle(method: &str, mut params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" if params["action"] == "auth.methods" => Ok(auth_methods(
            params["payload"]["locale"].as_str().unwrap_or("zh-CN"))),
        "admin.action" if params["action"] == "quota.sources" => Ok(json!([])),
        // 宿主短信走 admin.action 受控任务入口（payload 内才是 sms::Request）
        "admin.action" if params["action"] == sms::SEND => sms_send(&params["payload"]),
        "admin.action" if params["action"] == sms::VERIFY => sms_verify(&params["payload"]),
        "account.normalize" => normalize(&params),
        "account.view" => Ok(view(&params["secret"])),
        "account.identity" => Ok(json!({ "id": identity(&params["secret"])? })),
        "login.start" => login_start(&params),
        "login.submit" => login_submit(&params),
        "login.poll" => login_poll(&params),
        "login.cancel" => login_cancel(&params),
        sms::SEND => sms_send(&params),
        sms::VERIFY => sms_verify(&params),
        "token.ensure" => Ok(json!(ensure(false)?)),
        "token.refresh" => Ok(json!(ensure(true)?)),
        "token.expiring" => Ok(json!(expiring(&params))),
        "models.list" => models_list(),
        "models.refresh" => models_refresh(),
        "usage.query" => usage_query(),
        "checkin.claim" | "checkin" => {
            let mut secret = sdk::account()?["secret"].clone();
            if secret["login_kind"].as_str() == Some("key")
                && secret["device_serial"].as_str().unwrap_or("").is_empty()
            {
                return Ok(checkin_report(&json!({ "claimed": [], "skipped": [], "failed": [],
                    "note": "KEY 登录无管理面会话；填写设备序列号后可领设备活动券" })));
            }
            let result = checkin(&mut secret)?;
            secret["lastCheckinDay"] = json!(beijing_day());
            let original = sdk::account()?["secret"].clone();
            let _ = sdk::host("account.update",
                json!({ "expect": original, "secret": secret, "public": view(&secret) }));
            Ok(checkin_report(&result))
        }
        "claim.status" => claim_status(),
        "conversation" => { conversation(&mut params)?; Ok(Value::Null) }
        "classify" => Ok(classify(
            params["status"].as_u64().and_then(|n| u16::try_from(n).ok()).unwrap_or(502),
            &params["body"],
        )),
        "is_error_response" => Ok(json!(
            params["status"].as_u64().unwrap_or(502) >= 400
                || params["body"].get("error").is_some_and(|e| !e.is_null())
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({ "action": "skip", "reason": "保留 SCNet 上游的思考参数与历史思考块" })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        _ => Err(Error::unsupported()),
    }
}