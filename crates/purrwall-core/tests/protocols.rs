use purrwall_core::config::Proxy;
use purrwall_core::{AppConfig, render, validate};
use serde_json::{Value, json};

fn config_with_proxy(proxy: Value) -> AppConfig {
    let mut config = AppConfig::example();
    config.proxies = vec![serde_json::from_value(proxy).unwrap()];
    config.proxy_groups[0].proxies = vec!["edge-01".to_owned(), "DIRECT".to_owned()];
    config
}

#[test]
fn shadowsocks_schema_is_rendered() {
    let config = config_with_proxy(json!({
        "type": "ss", "name": "edge-01", "server": "ss.example.com", "port": 8388,
        "cipher": "chacha20-ietf-poly1305", "password": "test-password", "udp": true
    }));
    validate(&config).unwrap();
    let document: Value = serde_json::from_str(&render(&config).unwrap()).unwrap();
    assert_eq!(document["proxies"][0]["type"], "ss");
    assert_eq!(document["proxies"][0]["cipher"], "chacha20-ietf-poly1305");
}

#[test]
fn trojan_websocket_schema_is_rendered() {
    let config = config_with_proxy(json!({
        "type": "trojan", "name": "edge-01", "server": "trojan.example.com", "port": 443,
        "password": "test-password", "sni": "tls.example.com", "network": "ws",
        "ws_opts": {"path": "/trojan", "headers": {"Host": "cdn.example.com"}}
    }));
    validate(&config).unwrap();
    let document: Value = serde_json::from_str(&render(&config).unwrap()).unwrap();
    assert_eq!(document["proxies"][0]["network"], "ws");
    assert_eq!(document["proxies"][0]["ws-opts"]["headers"]["Host"], "cdn.example.com");
}

#[test]
fn vmess_websocket_tls_schema_is_rendered() {
    let config = config_with_proxy(json!({
        "type": "vmess", "name": "edge-01", "server": "vmess.example.com", "port": 443,
        "uuid": "11111111-1111-4111-8111-111111111111", "cipher": "auto", "tls": true,
        "servername": "tls.example.com", "network": "ws", "ws_opts": {"path": "/vmess", "headers": {}}
    }));
    validate(&config).unwrap();
    let document: Value = serde_json::from_str(&render(&config).unwrap()).unwrap();
    assert_eq!(document["proxies"][0]["cipher"], "auto");
    assert_eq!(document["proxies"][0]["ws-opts"]["path"], "/vmess");
}

#[test]
fn hysteria2_schema_is_rendered() {
    let config = config_with_proxy(json!({
        "type": "hysteria2", "name": "edge-01", "server": "hy2.example.com", "port": 443,
        "password": "test-password", "sni": "hy2.example.com", "up": "30 Mbps", "down": "100 Mbps",
        "obfs": "salamander", "obfs_password": "test-obfs", "ports": "443,8443-8445", "hop_interval": "30"
    }));
    validate(&config).unwrap();
    let document: Value = serde_json::from_str(&render(&config).unwrap()).unwrap();
    assert_eq!(document["proxies"][0]["type"], "hysteria2");
    assert_eq!(document["proxies"][0]["obfs"], "salamander");
}

#[test]
fn websocket_options_cannot_be_used_with_tcp() {
    let mut config = config_with_proxy(json!({
        "type": "trojan", "name": "edge-01", "server": "trojan.example.com", "port": 443,
        "password": "test-password", "network": "tcp", "ws_opts": {"path": "/wrong", "headers": {}}
    }));
    assert!(validate(&config).is_err());
    let Proxy::Trojan(proxy) = &mut config.proxies[0] else { panic!("expected Trojan") };
    proxy.ws_opts = None;
    validate(&config).unwrap();
}

#[test]
fn providers_and_subscriptions_have_safe_schema() {
    let mut config = AppConfig::example();
    config.proxy_providers = vec![serde_json::from_value(json!({
        "name": "airport", "type": "http", "url": "https://provider.example/nodes",
        "path": "providers/airport.yaml", "interval": 86400,
        "health_check": {"enable": true, "url": "https://www.gstatic.com/generate_204", "interval": 300, "timeout": 5000}
    })).unwrap()];
    config.proxy_groups[0].use_providers = vec!["airport".to_owned()];
    config.subscriptions = vec![serde_json::from_value(json!({
        "name": "full-profile", "url": "https://provider.example/config", "interval": 3600, "prepend_rules": false
    })).unwrap()];
    validate(&config).unwrap();
    let document: Value = serde_json::from_str(&render(&config).unwrap()).unwrap();
    assert_eq!(document["proxy-providers"]["airport"]["health-check"]["enable"], true);
    assert_eq!(document["proxy-groups"][0]["use"][0], "airport");
    assert_eq!(document["subscriptions"][0]["prepend-rules"], false);
    assert!(document["subscriptions"][0].get("proxy").is_none());
}

#[test]
fn unsafe_provider_path_and_zero_subscription_interval_are_rejected() {
    let mut config = AppConfig::example();
    config.proxy_providers = vec![serde_json::from_value(json!({
        "name": "airport", "type": "http", "url": "https://provider.example/nodes", "path": "../outside.yaml"
    })).unwrap()];
    config.subscriptions = vec![serde_json::from_value(json!({
        "name": "profile", "url": "https://provider.example/config", "interval": 0
    })).unwrap()];
    let error = validate(&config).unwrap_err().to_string();
    assert!(error.contains("inside providers/"));
    assert!(error.contains("non-zero interval"));
}

#[test]
fn vless_ws_and_xhttp_stream_one_render_for_meow() {
    let mut config = AppConfig::example();
    let base = config.proxies[0].clone();
    let mut v = match base { purrwall_core::config::Proxy::Vless(v) => v, _ => unreachable!() };
    v.flow = None;
    v.name = "ws-node".to_owned();
    v.network = purrwall_core::config::VlessNetwork::WebSocket;
    v.ws_opts = Some(purrwall_core::config::WebSocketOptions { path: "/ws".to_owned(), headers: [("Host".to_owned(), "cdn.example".to_owned())].into_iter().collect() });
    config.proxies.push(purrwall_core::config::Proxy::Vless(v));

    let mut x = match config.proxies[0].clone() { purrwall_core::config::Proxy::Vless(v) => v, _ => unreachable!() };
    x.name = "xhttp-node".to_owned();
    x.flow = None;
    x.network = purrwall_core::config::VlessNetwork::XHttp;
    x.ws_opts = None;
    x.xhttp_opts = Some(purrwall_core::config::XHttpOptions { path: "/xhttp".to_owned(), host: Some("sni.example".to_owned()), mode: "stream-one".to_owned(), headers: Default::default(), x_padding_bytes: Some("100-1000".to_owned()) });
    config.proxies.push(purrwall_core::config::Proxy::Vless(x));

    let yaml = render(&config).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&yaml).unwrap();
    let arr = doc["proxies"].as_array().unwrap();
    assert_eq!(arr[1]["network"], "ws");
    assert_eq!(arr[2]["network"], "xhttp");
    assert_eq!(arr[2]["xhttp-opts"]["mode"], "stream-one");

    // XHTTP packet-up must be rejected explicitly for Meow.
    if let purrwall_core::config::Proxy::Vless(v) = &mut config.proxies[2] {
        v.xhttp_opts.as_mut().unwrap().mode = "packet-up".to_owned();
    }
    assert!(validate(&config).is_err());
}
