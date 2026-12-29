use purrwall_core::config::{GroupType, Proxy, ProxyGroup, VlessFlow, VlessSecurity};
use purrwall_core::{AppConfig, Error, validate};

fn validation_errors(config: &AppConfig) -> Vec<String> {
    match validate(config) {
        Err(Error::Validation(errors)) => errors
            .into_iter()
            .map(|error| format!("{}: {}", error.path, error.message))
            .collect(),
        Err(error) => panic!("unexpected error: {error}"),
        Ok(()) => panic!("configuration unexpectedly passed validation"),
    }
}

#[test]
fn example_is_valid() {
    validate(&AppConfig::example()).unwrap();
}

#[test]
fn duplicate_proxy_name_is_rejected() {
    let mut config = AppConfig::example();
    let duplicate = config.proxies[0].clone();
    config.proxies.push(duplicate);
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("must be unique")));
}

#[test]
fn unknown_group_member_is_rejected() {
    let mut config = AppConfig::example();
    config.proxy_groups[0].proxies[0] = "missing".to_owned();
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("unknown target 'missing'")));
}

#[test]
fn group_cycle_is_rejected() {
    let mut config = AppConfig::example();
    config.proxy_groups.push(ProxyGroup {
        name: "GroupA".to_owned(),
        kind: GroupType::Select,
        proxies: vec!["GroupB".to_owned()],
        use_providers: Vec::new(),
        url: None,
        interval: None,
        tolerance: None,
    });
    config.proxy_groups.push(ProxyGroup {
        name: "GroupB".to_owned(),
        kind: GroupType::Select,
        proxies: vec!["GroupA".to_owned()],
        use_providers: Vec::new(),
        url: None,
        interval: None,
        tolerance: None,
    });
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("dependency cycle")));
}

#[test]
fn final_match_is_mandatory() {
    let mut config = AppConfig::example();
    config.rules.pop();
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("last rule must be MATCH")));
}

#[test]
fn reality_requires_options() {
    let mut config = AppConfig::example();
    let Proxy::Vless(proxy) = &mut config.proxies[0] else { panic!("expected VLESS") };
    proxy.security = VlessSecurity::Reality;
    proxy.reality = None;
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("is required for REALITY")));
}

#[test]
fn gateway_safety_and_non_loopback_api_requirements_are_enforced() {
    let mut config = AppConfig::example();
    config.general.external_controller = "0.0.0.0:9090".to_owned();
    assert!(purrwall_core::validate(&config).is_err());
    config.general.secret = "test-api-secret".to_owned();
    assert!(purrwall_core::validate(&config).is_ok());

    config.transparent_proxy.interfaces = vec!["br-lan; reboot".to_owned()];
    assert!(purrwall_core::validate(&config).is_err());
    config.transparent_proxy.interfaces = vec!["br-lan".to_owned()];
    config.transparent_proxy.dns_hijack = true;
    config.dns.listen = "127.0.0.1:1053".to_owned();
    assert!(purrwall_core::validate(&config).is_err());
}

#[test]
fn url_test_requires_url_and_interval() {
    let mut config = AppConfig::example();
    config.proxy_groups[0].kind = GroupType::UrlTest;
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("requires an HTTP(S) URL")));
    assert!(errors.iter().any(|error| error.contains("non-zero interval")));
}

#[test]
fn vision_udp_is_rejected_without_mux_support() {
    let mut config = AppConfig::example();
    let Proxy::Vless(proxy) = &mut config.proxies[0] else { panic!("expected VLESS") };
    proxy.flow = Some(VlessFlow::XtlsRprxVision);
    proxy.udp = true;
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("set udp=false")));
}

#[test]
fn unknown_json_fields_are_rejected() {
    let input = r#"{
        "schema_version": 1,
        "unexpected": true
    }"#;
    assert!(serde_json::from_str::<AppConfig>(input).is_err());
}

#[test]
fn fake_ip_cannot_be_sent_direct() {
    let mut config = AppConfig::example();
    config.rules[0].value = Some(config.dns.fake_ip_range.clone());
    let errors = validation_errors(&config);
    assert!(errors.iter().any(|error| error.contains("would break domain routing")));
}
