//! Amnezia subscription gateway client (official AmneziaVPN in-app protocol).
//!
//! Reconstructed from the official AmneziaVPN client (`SubscriptionController` /
//! `GatewayController`) and the public transport SDK `github.com/amnezia-vpn/libagw`:
//! - Requests are JSON `{"key_payload": ..., "api_payload": ...}` sent via HTTP POST
//!   to the API gateway (`http://gw.amnezia.org:80/v1/...`) with `Content-Type: application/json`
//!   and `X-Client-Request-ID: <uuid4>` headers.
//! - Envelope: 32-byte AES key, 32-byte IV (CBC uses first 16 bytes), 8-byte salt are
//!   JSON-encoded `{aes_key, aes_iv, aes_salt}` (base64) and RSA-PKCS#1-v1.5 encrypted
//!   with the gateway's public key (`key_payload`, base64). The JSON payload itself is
//!   AES-256-CBC (PKCS7) encrypted (`api_payload`, base64).
//! - Response body is raw AES-256-CBC ciphertext decryptable with the same key and IV.
//!   Decrypted JSON carries `http_status` (e.g. 200/201 on success) and API fields.
//! - Premium `vpn://` key (`qCompress`/zlib + base64url JSON) contains:
//!   `api_config: {service_type, service_protocol, user_country_code}` and
//!   `auth_data: {api_key}`.
//! - Endpoints used (same as official app):
//!   - `v1/account_info` — read-only catalog/slots (`auth_data` = `{api_key}`).
//!   - `v1/native_config` — native AmneziaWG `.conf` for `server_country_code`; takes
//!     client X25519 `public_key` and returns `config` with `$WIREGUARD_CLIENT_PRIVATE_KEY`.
//!   - `v1/revoke_native_config` — releases a `country_config` slot (`server_country_code`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;

use std::time::Duration;

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use rand_core::{CryptoRng, RngCore};
use rsa::pkcs1v15::Pkcs1v15Encrypt;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::RsaPublicKey;
use serde_json::{Value, json};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};

use purrwall_core::amneziawg::{decode_vpn_json, parse_amneziawg_conf, parse_vpn_uri};
use purrwall_core::doh::encode_base64;

pub const DEFAULT_GATEWAY: &str = "https://gw.amnezia.org";

pub const GATEWAY_PUBLIC_KEY_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAj5mxl/4DL3Sk89ntxs5G
X3JawGQWIoq6rvNkOzNGuNgedNS2+pi6hZl3Izl1Io9om4KiUlMT6mgLO1hTr9q+
s7CYhlvroFA7ErucF+9L+7FCt0Igi0kIK/R2/vxd/2HaUrorn/aSvvutkYwbfxqW
SwtzE+RuBeDWGvEt937OW0oqYONPYv9E4T56Dz/EZ6v2t8ejAnKLbGD/GocMmipK
7etFSiSMAB2RmaztqTq4NleBepfO80XpYlW9pCSXuHcE8wxHczkzxsbyMAMsG/K3
vUQY6qPtohqqzSSBwa/8u2ptNHBeor7l7DdYXeR/Nqcc4z92VUkZ5lOVR4evkS5V
/wQqp5tnOJEj3NjUhEhXFoNEapbZd1bh6iQoUk7jC1TdvKJ/nPKGZAsHRpr0rNKz
fx/N/Oo6lr2yh/+ps6VxTkbPmB6E85WOO3UvjImZUY0XQdBjWle/4iJLdEC77Nr0
jXhdgeypucy6jkB6iBHMeVMlrNMEV7UxoBR/cCNx55zu/8sml5ByiDvCDT7sRomN
NgVt5S/FaVjYuzFUifJ12ToChXFgESKFmuso7WluEaWvMIGREdrMrKQKHfYLOzWF
2B5ZJDqw4o03fU4J/6rw61M1b+rjVpXMjPnzc2A+RgcjTvXv955gfZkwe4lt5wk/
3j8zMVo3+zLrMTAaEeIUM0UCAwEAAQ==
-----END PUBLIC KEY-----";

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// CryptoRng adapter backed by the operating system CSPRNG (`getrandom`).
struct OsCsprng;

impl RngCore for OsCsprng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        getrandom::getrandom(&mut b).expect("OS CSPRNG unavailable");
        u32::from_ne_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        getrandom::getrandom(&mut b).expect("OS CSPRNG unavailable");
        u64::from_ne_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::getrandom(dest).expect("OS CSPRNG unavailable");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        getrandom::getrandom(dest).map_err(|e| rand_core::Error::new(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())))
    }
}
impl CryptoRng for OsCsprng {}

#[derive(Clone)]
pub struct VpnKeyInfo {
    pub api_key: String,
    pub service_type: String,
    pub service_protocol: String,
    pub user_country_code: String,
}

pub fn parse_vpn_key_info(link: &str) -> Result<VpnKeyInfo, String> {
    let trimmed = link.trim();
    if !trimmed.starts_with("vpn://") {
        return Err("Ключ подписки должен начинаться с vpn:// — скопируйте полный ключ Amnezia Premium".to_owned());
    }
    let (value, _) = decode_vpn_json(trimmed).map_err(|e| format!("Не удалось прочитать ключ vpn://: {e}"))?;
    let api_cfg = value.get("api_config").and_then(Value::as_object);
    let auth_data = value.get("auth_data").and_then(Value::as_object)
        .ok_or_else(|| "В ключе vpn:// нет auth_data — это не подписочный ключ Amnezia Premium".to_owned())?;
    let api_key = auth_data.get("api_key").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
        .ok_or_else(|| "В ключе vpn:// не найден auth_data.api_key — проверьте ключ подписки".to_owned())?;
    if api_key.chars().any(char::is_whitespace) || api_key.len() > 256 {
        return Err("Некорректный формат auth_data.api_key в ключе подписки".to_owned());
    }
    let service_type = api_cfg.and_then(|o| o.get("service_type")).and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).unwrap_or("amnezia-premium").to_owned();
    let service_protocol = api_cfg.and_then(|o| o.get("service_protocol")).and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).unwrap_or("awg").to_owned();
    let user_country_code = api_cfg.and_then(|o| o.get("user_country_code")).and_then(Value::as_str)
        .map(str::trim).filter(|s| !s.is_empty()).unwrap_or("ru").to_owned();
    Ok(VpnKeyInfo { api_key: api_key.to_owned(), service_type, service_protocol, user_country_code })
}

pub fn random_array<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|e| format!("генератор случайных чисел ОС недоступен: {e}"))?;
    Ok(out)
}

pub fn uuid_v4() -> String {
    let mut b = random_array::<16>().unwrap_or([0u8; 16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn parse_gateway_public_key(pem_text: &str) -> Result<RsaPublicKey, String> {
    if let Ok(k) = RsaPublicKey::from_public_key_pem(pem_text) { return Ok(k); }
    RsaPublicKey::from_pkcs1_pem(pem_text).map_err(|e| format!("некорректный публичный ключ шлюза: {e}"))
}

/// Builds the exact wire JSON envelope `{"key_payload": b64, "api_payload": b64}`.
pub fn build_envelope_with_key(payload: &[u8], pubkey: &RsaPublicKey) -> Result<(Vec<u8>, [u8; 32], [u8; 32]), String> {
    let key = random_array::<32>()?;
    let iv = random_array::<32>()?;
    let salt = random_array::<8>()?;
    let keys_json = json!({
        "aes_key": encode_base64(&key),
        "aes_iv": encode_base64(&iv),
        "aes_salt": encode_base64(&salt),
    }).to_string();
    let enc_keys = pubkey.encrypt(&mut OsCsprng, Pkcs1v15Encrypt, keys_json.as_bytes())
        .map_err(|e| format!("RSA-шифрование ключа конверта не удалось: {e}"))?;
    let enc_api = Aes256CbcEnc::new_from_slices(&key, &iv[..16])
        .map_err(|e| format!("инициализация AES не удалась: {e}"))?
        .encrypt_padded_vec_mut::<cbc::cipher::block_padding::Pkcs7>(payload);
    let body = json!({
        "key_payload": encode_base64(&enc_keys),
        "api_payload": encode_base64(&enc_api),
    }).to_string().into_bytes();
    Ok((body, key, iv))
}

pub fn decrypt_envelope_response(raw: &[u8], key: &[u8; 32], iv: &[u8; 32]) -> Result<Vec<u8>, String> {
    let plain_padded = Aes256CbcDec::new_from_slices(key, &iv[..16])
        .map_err(|e| format!("инициализация расшифровки: {e}"))?
        .decrypt_padded_vec_mut::<cbc::cipher::block_padding::Pkcs7>(raw)
        .map_err(|_| "не удалось расшифровать ответ шлюза (неверный ключ/формат)".to_owned())?;
    Ok(plain_padded)
}

pub fn validate_gateway_url(raw: &str) -> Result<String, String> {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() { return Ok(DEFAULT_GATEWAY.to_owned()); }
    let rest = if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        r
    } else {
        return Err("Адрес шлюза Amnezia должен начинаться с https:// или http://".to_owned());
    };
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() || host_port.chars().any(char::is_whitespace) || host_port.contains('@') {
        return Err("Некорректный хост в адресе шлюза Amnezia".to_owned());
    }
    Ok(s.to_owned())
}


#[derive(Debug)]
struct CurlFailure {
    message: String,
    retry_without_proxy: bool,
}

fn curl_binary() -> PathBuf {
    #[cfg(unix)]
    {
        let bundled = PathBuf::from("/usr/libexec/purrwall/curl");
        if bundled.exists() { return bundled; }
    }
    PathBuf::from("curl")
}

fn run_curl_once(url: &str, body: &[u8], extra_headers: &[(String, String)], timeout: Duration, proxy_url: Option<&str>) -> Result<(u16, Vec<u8>), CurlFailure> {
    use std::process::{Command, Stdio};
    let timeout_secs = timeout.as_secs().clamp(5, 30).to_string();
    let mut cmd = Command::new(curl_binary());
    cmd.args([
        "--silent", "--show-error", "--http1.1",
        "--connect-timeout", "8",
        "--max-time", &timeout_secs,
        "-H", "Content-Type: application/json",
        "-H", "Accept: application/json",
        "-H", "User-Agent: AmneziaVPN/5.1.1.10",
        "-H", "Expect:",
        "--data-binary", "@-",
        "-w", "\n%{http_code}",
    ]);
    for (k, v) in extra_headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) { continue; }
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    if let Some(px) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("--proxy").arg(px);
    }
    cmd.arg(url);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| CurlFailure {
        message: format!("не удалось запустить curl для запроса к шлюзу Amnezia: {e}"),
        retry_without_proxy: false,
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(body) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(CurlFailure { message: format!("отправка тела запроса шлюзу прервана: {e}"), retry_without_proxy: false });
        }
        drop(stdin);
    }
    let out = child.wait_with_output().map_err(|e| CurlFailure {
        message: format!("чтение ответа шлюза прервано: {e}"),
        retry_without_proxy: false,
    })?;
    if !out.status.success() {
        let code = out.status.code().unwrap_or(-1);
        let err_text: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(200).collect();
        let retry = matches!(code, 5 | 6 | 7 | 28 | 35 | 56);
        return Err(CurlFailure {
            message: format!("запрос к шлюзу не выполнен (curl код {code}): {err_text}"),
            retry_without_proxy: proxy_url.is_some() && retry,
        });
    }
    if out.stdout.len() < 4 || out.stdout[out.stdout.len() - 4] != b'\n' {
        return Err(CurlFailure { message: "шлюз вернул неполный HTTP-ответ".to_owned(), retry_without_proxy: false });
    }
    let n = out.stdout.len();
    let status: u16 = std::str::from_utf8(&out.stdout[n - 3..n]).ok()
        .and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    Ok((status, out.stdout[..n - 4].to_vec()))
}

/// Sends HTTP POST via bundled curl. First tries the local Meow HTTP proxy so the
/// request exits inside the VPN tunnel (direct WAN often blocks/resets gw.amnezia.org);
/// if the local proxy itself is unreachable, retries direct once.
fn bundled_curl_present() -> bool {
    #[cfg(unix)]
    { PathBuf::from("/usr/libexec/purrwall/curl").exists() }
    #[cfg(not(unix))]
    { true }
}

/// Parses host, port and path from an http:// or https:// URL without external crates.
pub(crate) fn split_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("шлюз Amnezia: адрес должен начинаться с http:// или https://".to_owned());
    };
    let (authority, path_part) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains(char::is_whitespace) {
        return Err("шлюз Amnezia: некорректный хост в URL".to_owned());
    }
    if let Some(after_br) = authority.strip_prefix('[').and_then(|r| r.split_once(']')) {
        let port = after_br.1.strip_prefix(':').and_then(|v| v.parse::<u16>().ok()).unwrap_or(default_port);
        return Ok((is_https, after_br.0.to_owned(), port, path_part.to_owned()));
    }
    if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':').unwrap_or((authority, "80"));
        let port = p.parse::<u16>().map_err(|_| "шлюз Amnezia: некорректный порт".to_owned())?;
        return Ok((is_https, h.to_owned(), port, path_part.to_owned()));
    }
    Ok((is_https, authority.to_owned(), default_port, path_part.to_owned()))
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("не удалось разрешить имя {host}: {e}"))?.collect();
    if addrs.is_empty() { return Err(format!("имя {host} не дало IP-адресов")); }
    let mut last_err = None;
    for addr in addrs.into_iter().take(4) {
        match TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(8))) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!("TCP {host}:{port} недоступен: {}", last_err.map(|e| e.to_string()).unwrap_or_default()))
}

fn read_crlf_line<R: BufRead>(r: &mut R) -> Result<String, String> {
    let mut buf = Vec::with_capacity(128);
    let n = r.read_until(b'\n', &mut buf).map_err(|e| format!("чтение строки ответа HTTP: {e}"))?;
    if n == 0 || !buf.ends_with(b"\n") { return Err("неожиданный конец HTTP-ответа".to_owned()); }
    while buf.last() == Some(&b'\n') || buf.last() == Some(&b'\r') { buf.pop(); }
    if buf.len() > 8192 { return Err("слишком длинная строка в заголовках ответа шлюза".to_owned()); }
    String::from_utf8(buf).map_err(|_| "не-UTF8 строка в заголовках ответа шлюза".to_owned())
}

fn read_http_head<R: BufRead>(r: &mut R) -> Result<(u16, Vec<(String, String)>), String> {
    for _ in 0..3u8 {
        let status_line = read_crlf_line(r)?;
        let status: u16 = status_line.split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        if status == 0 { return Err(format!("некорректная строка статуса HTTP: {status_line}")); }
        let mut headers = Vec::new();
        for _ in 0..64u16 {
            let line = read_crlf_line(r)?;
            if line.is_empty() { break; }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        if status >= 100 && status < 200 { continue; }
        return Ok((status, headers));
    }
    Err("шлюз вернул слишком много промежуточных HTTP 1xx ответов".to_owned())
}

fn read_chunked_body<R: BufRead>(r: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for _ in 0..65536u32 {
        let line = read_crlf_line(r)?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| format!("некорректный размер chunk: {size_hex}"))?;
        if size == 0 {
            // Consume trailers until blank line.
            for _ in 0..64u16 {
                if read_crlf_line(r)?.is_empty() { break; }
            }
            return Ok(out);
        }
        if size > 32 * 1024 * 1024 || out.len().saturating_add(size) > 32 * 1024 * 1024 {
            return Err("ответ шлюза слишком большой".to_owned());
        }
        let start = out.len();
        out.resize(start + size, 0u8);
        r.read_exact(&mut out[start..]).map_err(|e| format!("chunk тела ответа обрезан: {e}"))?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).map_err(|e| format!("не хватает CRLF после chunk: {e}"))?;
    }
    Err("слишком много chunk в ответе шлюза".to_owned())
}

/// Pure-Rust framed HTTP/1.1 POST. Reads exact Content-Length or chunked body and
/// returns immediately without waiting for TCP EOF (keep-alive safe, no os error 11).
/// Used on Lite builds where the 10 MB bundled curl is omitted.
fn http_post_rust_plain(url: &str, body: &[u8], extra_headers: &[(String, String)], timeout: Duration, proxy_url: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let (is_https, host, orig_port, path_part) = split_http_url(url)?;
    // Plain HTTP on port 80 through Meow's proxy exits inside the VPN tunnel (encrypted envelope
    // protects payload confidentiality anyway). Proxy expects absolute-form request-target.
    let plain_port = if is_https { 80u16 } else { orig_port };
    let host_header = if plain_port == 80 { host.clone() } else { format!("{host}:{plain_port}") };
    let proxy_hp: Option<(String, u16)> = proxy_url.and_then(|px| {
        let px = px.trim();
        if px.is_empty() || px.contains('@') || px.contains('\r') || px.contains('\n') { return None; }
        split_http_url(px).ok().map(|(_, h, p, _)| (h, p))
    });

    let mut candidates: Vec<((String, u16), bool)> = Vec::new();
    if let Some((ph, pp)) = &proxy_hp { candidates.push(((ph.clone(), *pp), true)); }
    candidates.push(((host.clone(), plain_port), false));

    let mut last_err = String::new();
    for ((ch, cp), via_proxy) in candidates {
        let mut stream = match connect_tcp(&ch, cp, timeout) {
            Ok(s) => s,
            Err(e) => { last_err = e; continue; }
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let target = if via_proxy { format!("http://{host_header}:{plain_port}{path_part}") } else { path_part.clone() };
        let mut req = format!(
            "POST {target} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nAccept: application/json\r\nUser-Agent: AmneziaVPN/5.1.1.10\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) { continue; }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let io_res = stream.write_all(req.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush());
        if let Err(e) = io_res { last_err = format!("отправка запроса шлюзу: {e}"); continue; }

        let mut reader = BufReader::new(stream);
        let (status, headers) = match read_http_head(&mut reader) {
            Ok(h) => h,
            Err(e) => { last_err = e; continue; }
        };
        if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
            return Err(format!("шлюз вернул HTTP {status} перенаправление — вероятна подмена ответа провайдером (нужен VPN-туннель/прокси Meow)"));
        }
        let header_val = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("");
        let body_bytes = if header_val("transfer-encoding").to_ascii_lowercase().contains("chunked") {
            match read_chunked_body(&mut reader) { Ok(b) => b, Err(e) => { last_err = e; continue; } }
        } else if !header_val("content-length").is_empty() {
            let cl: usize = match header_val("content-length").parse() {
                Ok(v) if v <= 32 * 1024 * 1024 => v,
                _ => { last_err = "некорректный Content-Length ответа шлюза".to_owned(); continue; }
            };
            let mut b = vec![0u8; cl];
            if let Err(e) = reader.read_exact(&mut b) { last_err = format!("тело ответа шлюза обрезано: {e}"); continue; }
            b
        } else {
            let mut b = Vec::new();
            match reader.take(32 * 1024 * 1024).read_to_end(&mut b) { Ok(_) => b, Err(e) => { last_err = format!("чтение тела ответа шлюза: {e}"); continue; } }
        };
        return Ok((status, body_bytes));
    }
    Err(format!("шлюз Amnezia недоступен (чистый Rust HTTP-транспорт): {last_err}"))
}

fn http_post_raw(url: &str, body: &[u8], extra_headers: &[(String, String)], timeout: Duration, proxy_url: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let proxy_clean = proxy_url.map(str::trim).filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n') && !s.contains('@'));
    if !bundled_curl_present() {
        return http_post_rust_plain(url, body, extra_headers, timeout, proxy_clean);
    }
    match run_curl_once(url, body, extra_headers, timeout, proxy_clean) {
        Ok(res) => Ok(res),
        Err(fe) if fe.retry_without_proxy => {
            match run_curl_once(url, body, extra_headers, timeout, None) {
                Ok(res) => Ok(res),
                Err(de) => Err(format!("шлюз Amnezia недоступен ни через прокси Meow ({}), ни напрямую ({})", fe.message, de.message)),
            }
        }
        Err(fe) => Err(fe.message),
    }
}

/// Sends an encrypted request to the Amnezia API gateway and returns the decrypted JSON.
pub fn post_gateway(gateway_base: &str, path: &str, payload: &Value, timeout_secs: u64, proxy_url: Option<&str>) -> Result<Value, String> {
    let base = validate_gateway_url(gateway_base)?;
    let url = format!("{base}/{}", path.trim_start_matches('/'));
    let pubkey = parse_gateway_public_key(GATEWAY_PUBLIC_KEY_PEM)?;
    let plain = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let (body, key, iv) = build_envelope_with_key(&plain, &pubkey)?;
    let headers = vec![
        ("X-Client-Request-ID".to_owned(), uuid_v4()),
    ];
    let (status, raw_resp) = http_post_raw(&url, &body, &headers, Duration::from_secs(timeout_secs.clamp(5, 25)), proxy_url)?;
    if status == 0 || raw_resp.is_empty() {
        return Err(format!("шлюз Amnezia не вернул тело ответа (HTTP {status})"));
    }
    let plain_body = match decrypt_envelope_response(&raw_resp, &key, &iv) {
        Ok(pt) => pt,
        Err(_) => {
            if serde_json::from_slice::<Value>(&raw_resp).map(|v| v.is_object()).unwrap_or(false) {
                raw_resp
            } else {
                return Err(format!("не удалось расшифровать ответ шлюза Amnezia (HTTP {status})"));
            }
        }
    };
    let doc: Value = serde_json::from_slice(&plain_body).map_err(|_| "ответ шлюза после расшифровки не является JSON".to_owned())?;
    let http_status = doc.get("http_status").and_then(Value::as_i64).unwrap_or(status as i64);
    if (200..300).contains(&http_status) || (status >= 200 && status < 300 && doc.get("http_status").is_none()) {
        return Ok(doc);
    }
    Err(format_gateway_error(http_status as u16, &doc))
}

pub fn format_gateway_error(code: u16, doc: &Value) -> String {
    let msg_raw = doc.get("message").and_then(Value::as_str).unwrap_or("");
    let mut msg: String = crate::amnezia_premium::mask_vpn_tokens(msg_raw).chars().take(160).collect();
    if msg.is_empty() { msg = "без пояснения".to_owned(); }
    let lower = msg.to_lowercase();
    if code == 401 || lower.contains("unauthorized") || lower.contains("invalid key") || lower.contains("api_key") {
        return format!("Шлюз Amnezia отклонил ключ подписки (HTTP {code}): {msg}. Проверьте ключ vpn:// и срок действия подписки.");
    }
    if lower.contains("limit") || lower.contains("exceeded") {
        return format!("Достигнут лимит конфигураций/устройств подписки Amnezia (HTTP {code}): {msg}");
    }
    if lower.contains("captcha") || lower.contains("rate_limit") || code == 429 {
        return format!("Шлюз Amnezia временно ограничил частоту запросов (HTTP {code}: {msg}) — повторите через минуту.");
    }
    format_gateway_fallback_error(code, &msg)
}

fn format_gateway_fallback_error(code: u16, msg: &str) -> String {
    format!("Шлюз Amnezia вернул ошибку (HTTP {code}): {msg}")
}

fn common_builder_fields() -> Value {
    json!({
        "os_version": "linux",
        "app_version": "5.1.1.10",
        "cli_name": "AmneziaVPN",
        "distribution": "direct",
        "app_language": "ru",
        "installation_uuid": uuid_v4(),
    })
}

pub fn with_common_fields(payload: Value) -> Value {
    let mut m = common_builder_fields();
    if let (Some(dst), Some(src)) = (m.as_object_mut(), payload.as_object()) {
        for (k, v) in src { dst.insert(k.clone(), v.clone()); }
    }
    m
}

/// Generates a WireGuard/X25519 keypair: `(private_key_b64, public_key_b64)` of clamped 32-byte scalars.
pub fn generate_awg_keypair() -> Result<(String, String), String> {
    let mut priv_raw = random_array::<32>()?;
    // RFC 7748 X25519 clamping (matches `wg genkey` semantics).
    priv_raw[0] &= 248;
    priv_raw[31] = (priv_raw[31] & 127) | 64;
    let secret = StaticSecret::from(priv_raw);
    let public = XPublicKey::from(&secret);
    Ok((encode_base64(&priv_raw), encode_base64(public.as_bytes())))
}

pub fn extract_native_conf_text(doc: &Value, client_priv_b64: &str) -> Result<String, String> {
    let cfg = doc.get("config").and_then(Value::as_str)
        .ok_or_else(|| "шлюз Amnezia не вернул поле config с файлом туннеля".to_owned())?;
    let text = cfg.replace("$WIREGUARD_CLIENT_PRIVATE_KEY", client_priv_b64);
    if text.trim_start().starts_with("vpn://") {
        let (v, _) = decode_vpn_json(text.trim()).map_err(|e| format!("ответ шлюза vpn:// не читается: {e}"))?;
        if let Some(s) = v.get("config").and_then(Value::as_str) { return Ok(s.to_owned()); }
    }
    Ok(text)
}

pub fn profile_from_native_conf(conf_text: &str, short_code: &str, label_name: &str) -> Result<purrwall_core::amneziawg::AmneziaWgProfile, String> {
    let mut profile = if conf_text.contains("[Interface]") {
        parse_amneziawg_conf(conf_text, Some(label_name))
    } else {
        parse_vpn_uri(conf_text, Some(label_name))
    }.map_err(|e| format!("полученный от шлюза AmneziaWG конфиг не прошёл проверку: {e}"))?;
    if profile.country_code.is_none() { profile.country_code = Some(short_code.to_owned()); }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use purrwall_core::doh::decode_base64_any;
    use rsa::RsaPrivateKey;
    use rsa::traits::PrivateKeyParts;

    #[test]
    fn envelope_roundtrip_matches_rsa_pkcs1v15_and_aes256cbc() {
        let mut rng = OsCsprng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let payload = b"{\"user_country_code\":\"nl\",\"service_type\":\"amnezia-premium\"}";
        let (body_json, key, iv) = build_envelope_with_key(payload, &pub_key).unwrap();
        let body: Value = serde_json::from_slice(&body_json).unwrap();
        let key_payload = decode_base64_any(body["key_payload"].as_str().unwrap()).unwrap();
        let decrypted_keys = priv_key.decrypt(Pkcs1v15Encrypt, &key_payload).unwrap();
        let kj: Value = serde_json::from_slice(&decrypted_keys).unwrap();
        let k2 = decode_base64_any(kj["aes_key"].as_str().unwrap()).unwrap();
        assert_eq!(k2, key.to_vec());
        assert_eq!(decode_base64_any(kj["aes_iv"].as_str().unwrap()).unwrap(), iv.to_vec());
        assert_eq!(decode_base64_any(kj["aes_salt"].as_str().unwrap()).unwrap().len(), 8);

        let api_payload = decode_base64_any(body["api_payload"].as_str().unwrap()).unwrap();
        let dec = Aes256CbcDec::new_from_slices(&k2, &iv[..16]).unwrap()
            .decrypt_padded_vec_mut::<cbc::cipher::block_padding::Pkcs7>(&api_payload).unwrap();
        assert_eq!(dec, payload);
        // Response decrypt helper also recovers plaintext
        assert_eq!(decrypt_envelope_response(&api_payload, &key, &iv).unwrap(), payload);
        let _ = priv_key.primes();
    }

    #[test]
    fn vpn_key_info_parses_raw_json_and_rejects_missing_fields() {
        let raw = serde_json::json!({
            "config_version": 2,
            "api_config": { "service_type": "amnezia-premium", "service_protocol": "awg", "user_country_code": "nl" },
            "auth_data": { "api_key": "secret-api-key-123" }
        }).to_string();
        let link = format!("vpn://{}", encode_base64(raw.as_bytes()));
        let info = parse_vpn_key_info(&link).unwrap();
        assert_eq!(info.api_key, "secret-api-key-123");
        assert_eq!(info.user_country_code, "nl");
        assert_eq!(info.service_type, "amnezia-premium");
        assert!(parse_vpn_key_info("vpn://aGVsbG8=").is_err());
        assert!(parse_vpn_key_info("not-a-vpn-link").is_err());
    }

    #[test]
    fn awg_keypair_is_valid_32_byte_clamped_x25519() {
        let (priv_b64, pub_b64) = generate_awg_keypair().unwrap();
        let priv_bytes = decode_base64_any(&priv_b64).unwrap();
        let pub_bytes = decode_base64_any(&pub_b64).unwrap();
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 32);
        assert_eq!(priv_bytes[0] & 7, 0);
        let secret = StaticSecret::from(<[u8; 32]>::try_from(priv_bytes).unwrap());
        assert_eq!(XPublicKey::from(&secret).as_bytes().to_vec(), pub_bytes);
    }
    #[test]
    fn pure_rust_http_returns_before_keepalive_close_for_content_length_and_chunked() {
        use std::net::TcpListener;
        use std::thread;
        use std::time::Instant;

        // 1. Content-Length + keep-alive: server sleeps 3s before closing; client must finish < 2s.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h1 = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                use std::io::Read as _;
                let n = sock.read(&mut tmp).unwrap_or(0);
                if n == 0 { break; }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(he) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..he]).to_lowercase();
                    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
                    if buf.len() >= he + 4 + cl { break; }
                }
            }
            assert!(String::from_utf8_lossy(&buf).starts_with("POST "));
            use std::io::Write as _;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nhello world").unwrap();
            sock.flush().unwrap();
            thread::sleep(Duration::from_secs(3));
        });
        let url = format!("http://127.0.0.1:{port}/v1/test");
        let t0 = Instant::now();
        let (st, body) = http_post_rust_plain(&url, b"{}", &[], Duration::from_secs(10), None).unwrap();
        let dt = t0.elapsed();
        assert_eq!(st, 200);
        assert_eq!(body, b"hello world");
        assert!(dt.as_secs_f32() < 2.0, "client waited for keep-alive close: {dt:?}");
        h1.join().unwrap();

        // Helper: read full request (headers + Content-Length body), write response,
        // graceful half-close and drain EOF so Windows never emits TCP RST (10054).
        fn serve_clean(listener: std::net::TcpListener, resp: &[u8]) -> String {
            use std::io::{Read, Write};
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            loop {
                let n = sock.read(&mut tmp).unwrap_or(0);
                if n == 0 { break; }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(he) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..he]).to_lowercase();
                    let cl = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
                    if buf.len() >= he + 4 + cl { break; }
                }
            }
            sock.write_all(resp).unwrap();
            sock.flush().unwrap();
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut drain = [0u8; 256];
            let _ = sock.read(&mut drain);
            String::from_utf8_lossy(&buf).to_string()
        }

        // 2. Chunked body with chunk extension
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let h2 = thread::spawn(move || {
            serve_clean(listener2, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        });
        let url2 = format!("http://127.0.0.1:{port2}/v1/chunk");
        let (st2, body2) = http_post_rust_plain(&url2, b"{}", &[], Duration::from_secs(5), None).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(body2, b"hello world");
        h2.join().unwrap();

        // 3. Via local HTTP proxy -> absolute-form request target and custom X-Client-Request-ID header
        let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port3 = listener3.local_addr().unwrap().port();
        let h3 = thread::spawn(move || {
            let req = serve_clean(listener3, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody");
            assert!(req.starts_with("POST http://gw.amnezia.org:80/v1/account_info HTTP/1.1\r\n"), "proxy request line: {}", req.lines().next().unwrap_or(""));
            assert!(req.to_lowercase().contains("x-client-request-id: test-id"));
        });
        let proxy = format!("http://127.0.0.1:{port3}");
        let (st3, body3) = http_post_rust_plain("https://gw.amnezia.org/v1/account_info", b"abc", &[("X-Client-Request-ID".to_owned(), "test-id".to_owned())], Duration::from_secs(5), Some(&proxy)).unwrap();
        assert_eq!(st3, 200);
        assert_eq!(body3, b"body");
        h3.join().unwrap();
    }
}

