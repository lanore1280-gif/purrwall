//! User routing lists (NetShift-style routing sections for PurrWall).
//!
//! Each list groups preset community `.mrs` rule sets chosen from a menu, plus
//! user-entered domains (`domain.com`, `full:host`, `keyword:part`, `*.suffix`)
//! and user subnets/single IPs, into ONE Meow route target (`Proxy` group,
//! `DIRECT`, `REJECT` or any configured proxy/group name).
//!
//! Lists are materialized deterministically into `AppConfig.rules` (tagged with
//! `list_id`) and `AppConfig.rule_providers` (provider keys prefixed `ul-`)
//! immediately before the final `MATCH` rule. Re-running materialization is
//! idempotent: previously generated rules and providers are stripped first.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::amneziawg::normalize_cidr;
use crate::config::{
    AppConfig, ProviderKind, Rule, RuleBehavior, RuleKind, RuleProvider, RuleProviderFormat,
};
use crate::migrate::{ALLOW_DOMAINS_RELEASE, COMMUNITY_WITH_IPCIDR, KNOWN_COMMUNITY_LISTS};
use crate::{Error, Result};

pub const USER_LIST_PROVIDER_PREFIX: &str = "ul-";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserList {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub target: String,
    #[serde(default)]
    pub community_lists: Vec<String>,
    #[serde(default = "default_list_type")]
    pub domain_list_type: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domains_text: String,
    #[serde(default = "default_list_type")]
    pub subnet_list_type: String,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub subnets_text: String,
    #[serde(default = "default_true")]
    pub no_resolve: bool,
}

const fn default_true() -> bool { true }
fn default_list_type() -> String { "text".to_owned() }

fn validate_list_type(value: &str, label: &str, list_name: &str) -> Result<()> {
    if matches!(value, "disabled" | "dynamic" | "text") {
        Ok(())
    } else {
        Err(Error::Message(format!(
            "Список «{list_name}»: неизвестный тип «{label}» ({value}); допустимо disabled, dynamic или text"
        )))
    }
}

/// Ready-made menu options. Every key is a published `itdoginfo/allow-domains`
/// release `.mrs` domain asset (and `_ipcidr.mrs` for `COMMUNITY_WITH_IPCIDR`).
pub fn community_catalog() -> Vec<(&'static str, &'static str)> {
    vec![
        ("russia_inside", "Россия внутри (russia_inside)"),
        ("russia_outside", "Россия снаружи (russia_outside)"),
        ("ukraine_inside", "Украина (ukraine_inside)"),
        ("geoblock", "Региональные сервисы (geoblock)"),
        ("block", "Блокируемые сайты (block)"),
        ("youtube", "YouTube"),
        ("discord", "Discord"),
        ("telegram", "Telegram"),
        ("meta", "Meta (Instagram / Facebook)"),
        ("twitter", "Twitter / X"),
        ("tiktok", "TikTok"),
        ("hdrezka", "HDRezka"),
        ("google_ai", "Google AI"),
        ("google_play", "Google Play"),
        ("google_meet", "Google Meet"),
        ("roblox", "Roblox"),
        ("anime", "Аниме (anime)"),
        ("news", "Новости (news)"),
        ("hodca", "H.O.D.C.A"),
        ("porn", "Взрослые сайты (porn)"),
        ("cloudflare", "Cloudflare"),
        ("cloudfront", "CloudFront ASN"),
        ("hetzner", "Hetzner ASN"),
        ("ovh", "OVH ASN"),
        ("digitalocean", "DigitalOcean ASN"),
    ]
}

pub fn is_known_community_list(key: &str) -> bool {
    KNOWN_COMMUNITY_LISTS.contains(&key)
        || community_catalog().iter().any(|(id, _)| *id == key)
}

/// Strip `//` comments per line and split tokens by whitespace, comma or semicolon.
fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let body = line.split_once("//").map(|(before, _)| before).unwrap_or(line);
        for token in body.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let t = token.trim();
            if !t.is_empty() {
                out.push(t.to_owned());
            }
        }
    }
    out
}

fn valid_domain_name(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.len() > 253 || !value.is_ascii() {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Convert one user domain token into a Meow rule kind and value.
pub fn parse_domain_token(token: &str) -> Result<(RuleKind, String)> {
    if token.chars().any(|c| c.is_whitespace() || c == ',' || c.is_control()) {
        return Err(Error::Message(format!("Некорректный домен «{token}»: внутри не должно быть пробелов или запятых")));
    }
    if let Some(rest) = token.strip_prefix("regex:") {
        let _ = rest;
        return Err(Error::Message(format!("Домен «{token}»: префикс regex: не поддерживается в списках PurrWall. Используйте обычный домен, full: или keyword:")));
    }
    if let Some(keyword) = token.strip_prefix("keyword:") {
        let keyword = keyword.trim();
        if keyword.is_empty() || keyword.len() > 128 || keyword.chars().any(|c| c.is_whitespace() || c == ',') {
            return Err(Error::Message(format!("Некорректный keyword-паттерн «{token}»")));
        }
        return Ok((RuleKind::DomainKeyword, keyword.to_owned()));
    }
    if let Some(exact) = token.strip_prefix("full:") {
        let host = exact.trim().trim_end_matches('.');
        if !valid_domain_name(host) {
            return Err(Error::Message(format!("Некорректный домен после full: в «{token}» (вводите домен без http:// и путей)")));
        }
        return Ok((RuleKind::Domain, host.to_ascii_lowercase()));
    }
    let suffix = token.strip_prefix("*.").or_else(|| token.strip_prefix('.')).unwrap_or(token);
    if !valid_domain_name(suffix) {
        return Err(Error::Message(format!(
            "Некорректный домен «{token}». Укажите домен вида example.com (без http:// и /пути) или используйте full: и keyword:"
        )));
    }
    Ok((RuleKind::DomainSuffix, suffix.trim_end_matches('.').to_ascii_lowercase()))
}

/// Build the concrete Meow rules and providers for all enabled user lists.
pub fn build_user_list_artifacts(
    lists: &[UserList],
    valid_targets: &BTreeSet<String>,
) -> Result<(Vec<Rule>, Vec<(String, RuleProvider)>)> {
    let mut rules: Vec<Rule> = Vec::new();
    let mut providers: Vec<(String, RuleProvider)> = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for list in lists {
        if list.id.is_empty()
            || list.id.len() > 32
            || !list.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(Error::Message(format!(
                "Некорректный идентификатор списка «{}» (разрешены латиница, цифры, - и _, до 32 символов)",
                list.id
            )));
        }
        if !seen_ids.insert(list.id.clone()) {
            return Err(Error::Message(format!("Дублирующийся идентификатор списка «{}»", list.id)));
        }
        if list.name.trim().is_empty() || list.name.chars().any(char::is_control) {
            return Err(Error::Message("Название списка не должно быть пустым".to_owned()));
        }
        if !valid_targets.contains(list.target.as_str()) {
            return Err(Error::Message(format!(
                "Список «{}»: маршрут «{}» не найден среди групп/узлов или DIRECT/REJECT",
                list.name, list.target
            )));
        }
        validate_list_type(&list.domain_list_type, "списка доменов", &list.name)?;
        validate_list_type(&list.subnet_list_type, "списка подсетей", &list.name)?;
        if !list.enabled {
            continue;
        }

        let mut list_rules: Vec<Rule> = Vec::new();
        let mut list_providers: Vec<(String, RuleProvider)> = Vec::new();
        let mut seen_rules = BTreeSet::new();

        let mut seen_community = BTreeSet::new();
        for community in &list.community_lists {
            let community = community.trim();
            if !seen_community.insert(community.to_owned()) {
                continue;
            }
            if !is_known_community_list(community) {
                return Err(Error::Message(format!(
                    "Список «{}»: неизвестный готовый список «{community}» (выберите из меню)",
                    list.name
                )));
            }
            let domain_key = format!("{USER_LIST_PROVIDER_PREFIX}{}-d-{community}", list.id);
            let domain_provider = RuleProvider {
                kind: ProviderKind::Http,
                behavior: RuleBehavior::Domain,
                format: RuleProviderFormat::Mrs,
                url: format!("{ALLOW_DOMAINS_RELEASE}/{community}_domain.mrs"),
                path: format!("rule-providers/{domain_key}.mrs"),
                interval: 86_400,
            };
            list_providers.push((domain_key.clone(), domain_provider));
            list_rules.push(Rule {
                kind: RuleKind::RuleSet,
                value: Some(domain_key),
                target: list.target.clone(),
                no_resolve: false,
                list_id: Some(list.id.clone()),
            });
            if COMMUNITY_WITH_IPCIDR.contains(&community) {
                let ip_key = format!("{USER_LIST_PROVIDER_PREFIX}{}-i-{community}", list.id);
                let ip_provider = RuleProvider {
                    kind: ProviderKind::Http,
                    behavior: RuleBehavior::Ipcidr,
                    format: RuleProviderFormat::Mrs,
                    url: format!("{ALLOW_DOMAINS_RELEASE}/{community}_ipcidr.mrs"),
                    path: format!("rule-providers/{ip_key}.mrs"),
                    interval: 86_400,
                };
                list_providers.push((ip_key.clone(), ip_provider));
                list_rules.push(Rule {
                    kind: RuleKind::RuleSet,
                    value: Some(ip_key),
                    target: list.target.clone(),
                    no_resolve: true,
                    list_id: Some(list.id.clone()),
                });
            }
        }

        let domain_tokens = match list.domain_list_type.as_str() {
            "text" => tokens(&list.domains_text),
            "dynamic" => list.domains.iter().flat_map(|row| tokens(row)).collect(),
            _ => Vec::new(),
        };
        for token in domain_tokens {
            let (kind, value) = parse_domain_token(&token)
                .map_err(|error| Error::Message(format!("Список «{}»: {error}", list.name)))?;
            let signature = format!("{:?}|{value}", kind);
            if !seen_rules.insert(signature) {
                continue;
            }
            list_rules.push(Rule {
                kind,
                value: Some(value),
                target: list.target.clone(),
                no_resolve: false,
                list_id: Some(list.id.clone()),
            });
        }

        let subnet_tokens = match list.subnet_list_type.as_str() {
            "text" => tokens(&list.subnets_text),
            "dynamic" => list.subnets.iter().flat_map(|row| tokens(row)).collect(),
            _ => Vec::new(),
        };
        for token in subnet_tokens {
            let cidr = normalize_cidr(&token).ok_or_else(|| Error::Message(format!(
                "Список «{}»: «{token}» не является IP-адресом или подсетью CIDR (пример: 8.8.8.8 или 103.21.244.0/22)",
                list.name
            )))?;
            if !seen_rules.insert(format!("IP-CIDR|{cidr}")) {
                continue;
            }
            list_rules.push(Rule {
                kind: RuleKind::IpCidr,
                value: Some(cidr),
                target: list.target.clone(),
                no_resolve: list.no_resolve,
                list_id: Some(list.id.clone()),
            });
        }

        rules.extend(list_rules);
        providers.extend(list_providers);
    }

    Ok((rules, providers))
}

/// Rebuild generated rules and providers in `config` from `config.user_lists`.
/// Generated rules sit contiguously immediately before the final `MATCH`.
pub fn materialize_user_lists(config: &mut AppConfig) -> Result<()> {
    crate::amneziawg::ensure_vpn_group(config);
    let valid_targets: BTreeSet<String> = config
        .proxies
        .iter()
        .map(|proxy| proxy.name().to_owned())
        .chain(config.amneziawg.iter().map(|profile| profile.name.clone()))
        .chain(config.proxy_groups.iter().map(|group| group.name.clone()))
        .chain(["DIRECT".to_owned(), "REJECT".to_owned()])
        .collect();

    let (generated_rules, generated_providers) = build_user_list_artifacts(&config.user_lists, &valid_targets)?;

    config.rules.retain(|rule| rule.list_id.is_none());
    config.rule_providers.retain(|key, _| !key.starts_with(USER_LIST_PROVIDER_PREFIX));
    for (key, provider) in generated_providers {
        config.rule_providers.insert(key, provider);
    }

    let insert_at = config.rules.iter().position(|rule| rule.kind == RuleKind::Match).unwrap_or(config.rules.len());
    for (offset, rule) in generated_rules.into_iter().enumerate() {
        config.rules.insert(insert_at + offset, rule);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProxyGroup, GroupType};
    use crate::backend::meow::MeowBackend;
    use crate::backend::Backend;
    use crate::validate::validate;

    fn base_config() -> AppConfig {
        let mut config = AppConfig::example();
        config.user_lists = Vec::new();
        config.rule_providers.clear();
        if !config.proxy_groups.iter().any(|g| g.name == "Proxy") {
            config.proxy_groups.push(ProxyGroup {
                name: "Proxy".to_owned(),
                kind: GroupType::Select,
                proxies: vec!["DIRECT".to_owned()],
                use_providers: Vec::new(),
                url: None,
                interval: None,
                tolerance: None,
            });
        }
        config.rules = vec![Rule::catch_all("DIRECT")];
        config
    }

    #[test]
    fn materializes_menu_domains_and_subnets_before_match_idempotently() {
        let mut config = base_config();
        config.user_lists = vec![
            UserList {
                id: "u1".into(), name: "Видео и свои сайты".into(), enabled: true, target: "Proxy".into(),
                community_lists: vec!["youtube".into(), "telegram".into(), "youtube".into()],
                domain_list_type: "text".into(),
                domains: Vec::new(),
                domains_text: "example.com, full:exact.org // точный\nkeyword:tracker, *.cdn.example.net\nexample.com".into(),
                subnet_list_type: "text".into(),
                subnets: Vec::new(),
                subnets_text: "8.8.8.8, 103.21.244.0/22 // subnet\n8.8.8.8".into(),
                no_resolve: true,
            },
            UserList {
                id: "u2".into(), name: "Отключённый".into(), enabled: false, target: "REJECT".into(),
                community_lists: vec!["porn".into()],
                domain_list_type: "text".into(), domains: Vec::new(), domains_text: "ads.example".into(),
                subnet_list_type: "text".into(), subnets: Vec::new(), subnets_text: String::new(), no_resolve: true,
            },
        ];
        materialize_user_lists(&mut config).unwrap();
        validate(&config).unwrap();
        // 3 domain rules (example.com, exact.org, keyword, cdn suffix -> 4) + 1 cidr + RULE-SETs.
        let values: Vec<_> = config.rules.iter().filter_map(|r| r.value.clone()).collect();
        assert!(values.contains(&"example.com".to_owned()));
        assert!(values.contains(&"exact.org".to_owned()));
        assert!(values.contains(&"tracker".to_owned()));
        assert!(values.contains(&"cdn.example.net".to_owned()));
        assert!(values.contains(&"8.8.8.8/32".to_owned()));
        assert!(values.contains(&"103.21.244.0/22".to_owned()));
        assert!(!values.contains(&"ads.example".to_owned()), "disabled list must not emit rules");
        assert_eq!(config.rules.last().unwrap().kind, RuleKind::Match);
        assert_eq!(config.rules.iter().filter(|r| r.value.as_deref() == Some("example.com")).count(), 1, "dedup");

        // Telegram publishes ipcidr too; YouTube domain only.
        assert!(config.rule_providers.values().any(|p| p.behavior == RuleBehavior::Ipcidr));
        let snapshot = config.rules.iter().map(|r| format!("{:?}{:?}{}", r.kind, r.value, r.target)).collect::<Vec<_>>();
        materialize_user_lists(&mut config).unwrap();
        let snapshot2 = config.rules.iter().map(|r| format!("{:?}{:?}{}", r.kind, r.value, r.target)).collect::<Vec<_>>();
        assert_eq!(snapshot, snapshot2, "materialize must be idempotent");
    }

    #[test]
    fn rejects_bad_urls_regex_and_unknown_targets() {
        assert!(parse_domain_token("https://example.com/path").is_err());
        assert!(parse_domain_token("regex:^ads").is_err());
        assert!(parse_domain_token("full:ok.example").is_ok());
        let mut config = base_config();
        config.user_lists = vec![UserList {
            id: "bad".into(), name: "Bad".into(), enabled: true, target: "MissingGroup".into(),
            community_lists: Vec::new(),
            domain_list_type: "text".into(), domains: Vec::new(), domains_text: "example.com".into(),
            subnet_list_type: "text".into(), subnets: Vec::new(), subnets_text: String::new(), no_resolve: true,
        }];
        assert!(materialize_user_lists(&mut config).is_err());

        let mut config2 = base_config();
        config2.user_lists = vec![UserList {
            id: "bad2".into(), name: "Bad2".into(), enabled: true, target: "DIRECT".into(),
            community_lists: Vec::new(),
            domain_list_type: "text".into(), domains: Vec::new(), domains_text: String::new(),
            subnet_list_type: "text".into(), subnets: Vec::new(), subnets_text: "999.1.1.1".into(), no_resolve: true,
        }];
        assert!(materialize_user_lists(&mut config2).is_err());
    }

    #[test]
    fn awg_profiles_materialize_vpn_group_accepted_by_rules_and_lists() {
        let mut config = base_config();
        config.amneziawg.push(crate::amneziawg::parse_amneziawg_conf(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 37.235.244.224:1855\n",
            Some("EE"),
        ).unwrap());
        config.rules = vec![Rule::catch_all("VPN")];
        config.user_lists = vec![UserList {
            id: "vpnlist".into(), name: "Через регион".into(), enabled: true, target: "VPN".into(),
            community_lists: Vec::new(), domain_list_type: "text".into(), domains: Vec::new(),
            domains_text: "youtube.com".into(), subnet_list_type: "disabled".into(), subnets: Vec::new(),
            subnets_text: String::new(), no_resolve: true,
        }];
        materialize_user_lists(&mut config).unwrap();
        validate(&config).unwrap();
        let vpn = config.proxy_groups.iter().find(|g| g.name == "VPN").unwrap();
        assert_eq!(vpn.proxies, vec!["EE".to_owned(), "DIRECT".to_owned()]);
        let doc: serde_json::Value = serde_json::from_str(&MeowBackend.render(&config).unwrap()).unwrap();
        assert!(doc["proxy-groups"].as_array().unwrap().iter().any(|g| g["name"] == "VPN"));
    }

    #[test]
    fn domain_and_subnet_modes_select_dynamic_text_or_disabled_sources() {
        let mut config = base_config();
        config.user_lists = vec![UserList {
            id: "modes".into(), name: "Режимы".into(), enabled: true, target: "DIRECT".into(),
            community_lists: Vec::new(),
            domain_list_type: "dynamic".into(),
            domains: vec!["dyn.example, full:row.example".into(), " // только комментарий".into()],
            domains_text: "ignored-text.example".into(),
            subnet_list_type: "dynamic".into(),
            subnets: vec!["1.2.3.4 10.0.0.0/8 // сеть".into()],
            subnets_text: "9.9.9.9".into(),
            no_resolve: true,
        }];
        materialize_user_lists(&mut config).unwrap();
        let values: Vec<_> = config.rules.iter().filter_map(|r| r.value.as_deref()).collect();
        assert!(values.contains(&"dyn.example"));
        assert!(values.contains(&"row.example"));
        assert!(values.contains(&"1.2.3.4/32"));
        assert!(values.contains(&"10.0.0.0/8"));
        assert!(!values.contains(&"ignored-text.example"));
        assert!(!values.contains(&"9.9.9.9/32"));

        config.user_lists[0].domain_list_type = "disabled".into();
        config.user_lists[0].subnet_list_type = "disabled".into();
        materialize_user_lists(&mut config).unwrap();
        assert!(config.rules.iter().all(|r| r.list_id.is_none()), "disabled modes emit zero rules");

        config.user_lists[0].domain_list_type = "bogus".into();
        assert!(materialize_user_lists(&mut config).is_err());
    }
}
