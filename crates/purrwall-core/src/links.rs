use std::collections::BTreeMap;

use serde_json::Value;

use crate::config::{
    Hysteria2Obfs, Hysteria2Proxy, Proxy, ShadowsocksProxy, TcpWsNetwork, TrojanProxy, VlessFlow,
    VlessProxy, VlessSecurity, VmessCipher, VmessProxy, WebSocketOptions,
};
use crate::{Error, Result};

pub fn parse_share_link(input: &str, fallback_name: Option<&str>) -> Result<Proxy> {
    let input = input.trim();
    if input.is_empty() || input.len() > 16 * 1024 || input.chars().any(|ch| ch == '\r' || ch == '\n' || ch == '\0') {
        return Err(Error::Message("share link has an invalid length or control characters".to_owned()));
    }
    let (scheme, rest) = input.split_once("://").ok_or_else(|| Error::Message("share link has no scheme".to_owned()))?;
    let (body, fragment) = match rest.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment)),
        None => (rest, None),
    };
    let name = fallback_name.filter(|value| !value.trim().is_empty()).map(str::to_owned)
        .or_else(|| fragment.map(|value| percent_decode(value, false)).transpose().ok().flatten())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| format!("{scheme}-node"));
    let name = sanitize_name(&name);
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(body, name),
        "ss" => parse_ss(body, name),
        "trojan" => parse_trojan(body, name),
        "vmess" => parse_vmess(body, name),
        "hysteria2" | "hy2" => parse_hysteria2(body, name),
        _ => Err(Error::Message("unsupported share-link scheme".to_owned())),
    }
}

fn parse_vless(body: &str, name: String) -> Result<Proxy> {
    let (userinfo, endpoint_query) = body.split_once('@').ok_or_else(|| Error::Message("VLESS link has no uuid@server part".to_owned()))?;
    let (endpoint, query_text) = split_endpoint(endpoint_query)?;
    let (server, port) = split_host_port(endpoint)?;
    let query = query_map(query_text)?;
    let security = match query.get("security").map(String::as_str).unwrap_or("none") {
        "none" => VlessSecurity::None,
        "tls" => VlessSecurity::Tls,
        "reality" => VlessSecurity::Reality,
        _ => return Err(Error::Message("unsupported VLESS security mode".to_owned())),
    };
    use crate::config::{VlessNetwork, XHttpOptions};
    let transport = query.get("type").map(String::as_str).unwrap_or("tcp");
    let flow = match query.get("flow").map(String::as_str) {
        None | Some("") => None,
        Some("xtls-rprx-vision") => Some(VlessFlow::XtlsRprxVision),
        Some(_) => return Err(Error::Message("unsupported VLESS flow".to_owned())),
    };
    let (network, ws_opts, xhttp_opts) = match transport {
        "tcp" => (VlessNetwork::Tcp, None, None),
        "ws" => {
            if flow.is_some() { return Err(Error::Message("VLESS Vision flow requires TCP transport".to_owned())); }
            let host = query.get("host").cloned().filter(|value| !value.trim().is_empty());
            let headers = match host {
                Some(value) => BTreeMap::from([("Host".to_owned(), value)]),
                None => BTreeMap::new(),
            };
            let path = query.get("path").filter(|value| !value.is_empty()).cloned().unwrap_or_else(|| "/".to_owned());
            (VlessNetwork::WebSocket, Some(WebSocketOptions { path, headers }), None)
        }
        "xhttp" => {
            if flow.is_some() { return Err(Error::Message("VLESS XHTTP does not support Vision flow".to_owned())); }
            let mode = match query.get("mode").map(String::as_str) {
                None | Some("") | Some("auto") | Some("stream-one") => "stream-one".to_owned(),
                Some(_) => return Err(Error::Message("Meow supports only VLESS XHTTP mode 'stream-one'".to_owned())),
            };
            let host = query.get("host").cloned().filter(|value| !value.trim().is_empty());
            let headers = host.clone().map(|value| BTreeMap::from([("Host".to_owned(), value)])).unwrap_or_default();
            let x_padding_bytes = query.get("x_padding_bytes").or_else(|| query.get("x-padding-bytes")).cloned();
            (VlessNetwork::XHttp, None, Some(XHttpOptions { path: query.get("path").filter(|value| !value.is_empty()).cloned().unwrap_or_else(|| "/".to_owned()), host, mode, headers, x_padding_bytes }))
        }
        _ => return Err(Error::Message("unsupported VLESS transport type (supported: tcp, ws, xhttp)".to_owned())),
    };
    let secured = security != VlessSecurity::None;
    let fingerprint = if secured { query.get("fp").cloned().filter(|value| !value.is_empty()).or_else(|| Some("chrome".to_owned())) } else { None };
    Ok(Proxy::Vless(VlessProxy {
        name,
        server: server.clone(),
        port,
        uuid: userinfo.to_owned(),
        udp: query_bool(&query, "udp").unwrap_or(false),
        security,
        flow,
        servername: if secured { Some(query.get("sni").or_else(|| query.get("servername")).cloned().unwrap_or(server)) } else { None },
        reality: if security == VlessSecurity::Reality {
            Some(crate::config::RealityConfig {
                public_key: query.get("pbk").cloned().ok_or_else(|| Error::Message("REALITY link has no pbk".to_owned()))?,
                short_id: query.get("sid").cloned().unwrap_or_default(),
            })
        } else { None },
        client_fingerprint: fingerprint,
        network,
        ws_opts,
        xhttp_opts,
    }))
}

fn parse_ss(body: &str, name: String) -> Result<Proxy> {
    let (credentials, endpoint): (String, String) = if let Some(at) = body.rfind('@') {
        let raw = &body[..at];
        let decoded = decode_credentials(raw)?;
        (decoded, body[at + 1..].to_owned())
    } else {
        let decoded = base64_decode(body)?;
        let text = String::from_utf8(decoded).map_err(|_| Error::Message("invalid SS credentials encoding".to_owned()))?;
        let (credentials, endpoint) = text.split_once('@').ok_or_else(|| Error::Message("invalid legacy SS link".to_owned()))?;
        (credentials.to_owned(), endpoint.to_owned())
    };
    let (method, password) = credentials.split_once(':').ok_or_else(|| Error::Message("invalid SS method:password".to_owned()))?;
    let (server, port) = split_host_port(&endpoint)?;
    Ok(Proxy::Shadowsocks(ShadowsocksProxy {
        name, server, port, cipher: method.to_owned(), password: password.to_owned(), udp: true,
    }))
}

fn parse_trojan(body: &str, name: String) -> Result<Proxy> {
    let (password, rest) = body.split_once('@').ok_or_else(|| Error::Message("Trojan link has no password@server".to_owned()))?;
    let (endpoint, query_text) = split_endpoint(rest)?;
    let (server, port) = split_host_port(endpoint)?;
    let query = query_map(query_text)?;
    let network = match query.get("type").map(String::as_str).unwrap_or("tcp") {
        "tcp" => TcpWsNetwork::Tcp,
        "ws" => TcpWsNetwork::WebSocket,
        _ => return Err(Error::Message("unsupported Trojan transport".to_owned())),
    };
    let ws_opts = if network == TcpWsNetwork::WebSocket {
        let mut headers = BTreeMap::new();
        if let Some(host) = query.get("host").filter(|value| !value.is_empty()) { headers.insert("Host".to_owned(), host.clone()); }
        Some(WebSocketOptions { path: query.get("path").cloned().unwrap_or_else(|| "/".to_owned()), headers })
    } else { None };
    Ok(Proxy::Trojan(TrojanProxy {
        name, server, port, password: percent_decode(password, false)?, sni: query.get("sni").cloned(),
        skip_cert_verify: query_bool(&query, "allowInsecure").or_else(|| query_bool(&query, "insecure")).unwrap_or(false),
        udp: true, network, ws_opts,
    }))
}

fn parse_vmess(body: &str, name: String) -> Result<Proxy> {
    let decoded = base64_decode(body)?;
    let value: Value = serde_json::from_slice(&decoded).map_err(|_| Error::Message("invalid VMess JSON payload".to_owned()))?;
    let map = value.as_object().ok_or_else(|| Error::Message("VMess payload is not an object".to_owned()))?;
    let text = |key: &str| map.get(key).and_then(Value::as_str).map(str::to_owned);
    let server = text("add").ok_or_else(|| Error::Message("VMess link has no server".to_owned()))?;
    let port = match map.get("port") {
        Some(Value::Number(number)) => number.as_u64().and_then(|value| u16::try_from(value).ok()),
        Some(Value::String(value)) => value.parse().ok(),
        _ => None,
    }.ok_or_else(|| Error::Message("invalid VMess port".to_owned()))?;
    let network = match text("net").as_deref() {
        Some("ws") => TcpWsNetwork::WebSocket,
        None | Some("tcp") => TcpWsNetwork::Tcp,
        _ => return Err(Error::Message("unsupported VMess transport".to_owned())),
    };
    let ws_opts = if network == TcpWsNetwork::WebSocket {
        let mut headers = BTreeMap::new();
        if let Some(host) = text("host").filter(|value| !value.is_empty()) { headers.insert("Host".to_owned(), host); }
        Some(WebSocketOptions { path: text("path").unwrap_or_else(|| "/".to_owned()), headers })
    } else { None };
    let cipher = match text("scy").as_deref().unwrap_or("auto") {
        "auto" => VmessCipher::Auto, "aes-128-gcm" => VmessCipher::Aes128Gcm,
        "chacha20-poly1305" => VmessCipher::Chacha20Poly1305, "none" => VmessCipher::None,
        _ => return Err(Error::Message("unsupported VMess cipher".to_owned())),
    };
    Ok(Proxy::Vmess(VmessProxy {
        name,
        server, port, uuid: text("id").ok_or_else(|| Error::Message("VMess link has no id".to_owned()))?, cipher, udp: true,
        tls: text("tls").is_some_and(|value| value == "tls" || value == "true"),
        servername: text("sni").or_else(|| text("tlsServerName")),
        skip_cert_verify: false, network, ws_opts, client_fingerprint: text("fp"),
    }))
}

fn parse_hysteria2(body: &str, name: String) -> Result<Proxy> {
    let (password, rest) = body.split_once('@').ok_or_else(|| Error::Message("Hysteria2 link has no password@server".to_owned()))?;
    let (endpoint, query_text) = split_endpoint(rest)?;
    let (server, port) = split_host_port(endpoint)?;
    let query = query_map(query_text)?;
    let obfs = match query.get("obfs").map(String::as_str) {
        None | Some("") => None,
        Some("salamander") => Some(Hysteria2Obfs::Salamander),
        Some("gecko") => Some(Hysteria2Obfs::Gecko),
        _ => return Err(Error::Message("unsupported Hysteria2 obfs mode".to_owned())),
    };
    Ok(Proxy::Hysteria2(Hysteria2Proxy {
        name, server, port, password: percent_decode(password, false)?, sni: query.get("sni").cloned(),
        skip_cert_verify: query_bool(&query, "insecure").unwrap_or(false), udp: true,
        up: query.get("upmbps").map(|value| format!("{value} Mbps")),
        down: query.get("downmbps").map(|value| format!("{value} Mbps")),
        obfs, obfs_password: query.get("obfs-password").cloned(),
        ports: query.get("mport").cloned(), hop_interval: query.get("hop-interval").cloned(), fast_open: true,
    }))
}

fn split_endpoint(value: &str) -> Result<(&str, &str)> {
    Ok(match value.split_once('?') { Some((endpoint, query)) => (endpoint, query), None => (value, "") })
}

fn split_host_port(value: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| Error::Message("invalid IPv6 brackets".to_owned()))?;
        let port = tail.strip_prefix(':').ok_or_else(|| Error::Message("endpoint has no port".to_owned()))?;
        (host, port)
    } else {
        value.rsplit_once(':').ok_or_else(|| Error::Message("endpoint has no port".to_owned()))?
    };
    let port = port.parse::<u16>().ok().filter(|port| *port != 0).ok_or_else(|| Error::Message("invalid endpoint port".to_owned()))?;
    if host.is_empty() { return Err(Error::Message("endpoint host is empty".to_owned())); }
    Ok((host.to_owned(), port))
}

fn query_map(value: &str) -> Result<BTreeMap<String, String>> {
    let mut output = BTreeMap::new();
    for pair in value.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        output.insert(percent_decode(key, true)?, percent_decode(value, true)?);
    }
    Ok(output)
}

fn query_bool(query: &BTreeMap<String, String>, key: &str) -> Option<bool> {
    query.get(key).map(|value| matches!(value.as_str(), "1" | "true" | "yes" | "on"))
}

pub fn sanitize_name(value: &str) -> String {
    let output: String = value.trim().chars().map(|ch| {
        if ch.is_whitespace() || ch == ',' { '-' } else if ch.is_control() { '-' } else { ch }
    }).collect();
    let output = output.trim_matches('-');
    if output.is_empty() { "imported-node".to_owned() } else { output.to_owned() }
}

pub(crate) fn percent_decode(value: &str, plus_space: bool) -> Result<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let raw = value.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        if raw[index] == b'%' {
            if index + 2 >= raw.len() { return Err(Error::Message("invalid percent encoding".to_owned())); }
            let hex = std::str::from_utf8(&raw[index + 1..index + 3]).map_err(|_| Error::Message("invalid percent encoding".to_owned()))?;
            bytes.push(u8::from_str_radix(hex, 16).map_err(|_| Error::Message("invalid percent encoding".to_owned()))?);
            index += 3;
        } else {
            bytes.push(if plus_space && raw[index] == b'+' { b' ' } else { raw[index] });
            index += 1;
        }
    }
    String::from_utf8(bytes).map_err(|_| Error::Message("share link is not valid UTF-8".to_owned()))
}

fn decode_credentials(value: &str) -> Result<String> {
    if value.contains(':') { percent_decode(value, false) } else { String::from_utf8(base64_decode(value)?).map_err(|_| Error::Message("invalid credentials encoding".to_owned())) }
}

pub(crate) fn base64_decode(value: &str) -> Result<Vec<u8>> {
    let cleaned = value.trim_end_matches('=').as_bytes();
    let mut output = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut acc = 0_u32;
    let mut bits = 0_u32;
    for &byte in cleaned {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(Error::Message("invalid base64 encoding".to_owned())),
        } as u32;
        acc = (acc << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_links_without_leaking_credentials_in_errors() {
        let vless = parse_share_link("vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=reality&sni=www.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&flow=xtls-rprx-vision#Edge%20One", None).unwrap();
        assert_eq!(vless.name(), "Edge-One");
        let ss = parse_share_link("ss://YWVzLTI1Ni1nY206c2VjcmV0@127.0.0.1:8388#SS", None).unwrap();
        assert!(matches!(ss, Proxy::Shadowsocks(_)));
        let trojan = parse_share_link("trojan://pass%20word@127.0.0.1:443?type=ws&path=%2Fws#T", None).unwrap();
        assert!(matches!(trojan, Proxy::Trojan(_)));
        let vmess_json = r#"{"add":"127.0.0.1","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"tcp","tls":""}"#;
        let vmess_link = format!("vmess://{}", {
            const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in vmess_json.as_bytes().chunks(3) {
                let value = ((chunk[0] as u32) << 16) | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8) | chunk.get(2).copied().unwrap_or(0) as u32;
                out.push(TABLE[((value >> 18) & 63) as usize] as char);
                out.push(TABLE[((value >> 12) & 63) as usize] as char);
                if chunk.len() > 1 { out.push(TABLE[((value >> 6) & 63) as usize] as char); }
                if chunk.len() > 2 { out.push(TABLE[(value & 63) as usize] as char); }
            }
            out
        });
        assert!(matches!(parse_share_link(&vmess_link, None).unwrap(), Proxy::Vmess(_)));
        let hy = parse_share_link("hy2://secret@127.0.0.1:443?sni=example.com&obfs=salamander&obfs-password=x#HY", None).unwrap();
        assert!(matches!(hy, Proxy::Hysteria2(_)));
        let error = parse_share_link("vless://bad-secret@host:bad", None).unwrap_err().to_string();
        assert!(!error.contains("bad-secret"));
    }
}
