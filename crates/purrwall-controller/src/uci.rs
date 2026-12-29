use std::collections::BTreeSet;

use purrwall_core::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub enabled: bool,
    pub config_path: String,
    pub state_dir: String,
    pub working_dir: String,
    pub meow_path: String,
    pub apply_timeout_secs: u64,
    #[serde(default = "default_true_uci")]
    pub auto_reconnect: bool,
    #[serde(default = "default_true_uci")]
    pub vpn_enabled: bool,
}

fn default_true_uci() -> bool { true }

impl Default for ServiceSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            config_path: "/etc/purrwall/config.json".to_owned(),
            state_dir: "/etc/purrwall/state".to_owned(),
            working_dir: "/var/lib/purrwall".to_owned(),
            meow_path: "/usr/bin/meow".to_owned(),
            apply_timeout_secs: 20,
            auto_reconnect: true,
            vpn_enabled: true,
        }
    }
}

impl ServiceSettings {
    pub fn parse(input: &str) -> Result<Self> {
        let mut settings = Self::default();
        let mut seen = BTreeSet::new();
        let mut in_main = false;
        let mut section_seen = false;
        for (index, raw) in input.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields = split_fields(line).map_err(|message| Error::Message(format!("UCI line {}: {message}", index + 1)))?;
            match fields.as_slice() {
                [keyword, kind, name] if keyword == "config" && kind == "service" && name == "main" => {
                    if section_seen {
                        return Err(Error::Message("UCI: duplicate service 'main' section".to_owned()));
                    }
                    section_seen = true;
                    in_main = true;
                }
                [keyword, ..] if keyword == "config" => in_main = false,
                [keyword, key, value] if keyword == "option" && in_main => {
                    if !seen.insert(key.clone()) {
                        return Err(Error::Message(format!("UCI: duplicate option '{key}'")));
                    }
                    match key.as_str() {
                        "enabled" => settings.enabled = parse_bool(key, value)?,
                        "config_path" => settings.config_path = value.clone(),
                        "state_dir" => settings.state_dir = value.clone(),
                        "working_dir" => settings.working_dir = value.clone(),
                        "meow_path" => settings.meow_path = value.clone(),
                        "apply_timeout_secs" => {
                            settings.apply_timeout_secs = value.parse().map_err(|_| Error::Message("UCI apply_timeout_secs must be an integer".to_owned()))?;
                        }
                        "auto_reconnect" => settings.auto_reconnect = parse_bool(key, value)?,
                        "vpn_enabled" => settings.vpn_enabled = parse_bool(key, value)?,
                        _ => return Err(Error::Message(format!("UCI: unknown option '{key}'"))),
                    }
                }
                [keyword, ..] if keyword == "option" || keyword == "list" => {}
                _ => return Err(Error::Message(format!("UCI line {}: unsupported or malformed directive", index + 1))),
            }
        }
        if !section_seen {
            return Err(Error::Message("UCI: missing config service 'main'".to_owned()));
        }
        settings.validate()?;
        Ok(settings)
    }

    pub fn render(&self) -> Result<String> {
        self.validate()?;
        Ok(format!(
            "config service 'main'\n\toption enabled '{}'\n\toption auto_reconnect '{}'\n\toption vpn_enabled '{}'\n\toption config_path '{}'\n\toption state_dir '{}'\n\toption working_dir '{}'\n\toption meow_path '{}'\n\toption apply_timeout_secs '{}'\n",
            u8::from(self.enabled), u8::from(self.auto_reconnect), u8::from(self.vpn_enabled), self.config_path, self.state_dir, self.working_dir, self.meow_path, self.apply_timeout_secs
        ))
    }

    pub fn validate(&self) -> Result<()> {
        for (name, value) in [
            ("config_path", &self.config_path),
            ("state_dir", &self.state_dir),
            ("working_dir", &self.working_dir),
            ("meow_path", &self.meow_path),
        ] {
            if !value.starts_with('/') || value.contains(['\'', '"', '\\', '\r', '\n', '\t', ' ']) || value.contains("..") {
                return Err(Error::Message(format!("UCI {name} must be a simple absolute path without whitespace, quotes or '..'")));
            }
        }
        if !(1..=300).contains(&self.apply_timeout_secs) {
            return Err(Error::Message("UCI apply_timeout_secs must be in 1..=300".to_owned()));
        }
        Ok(())
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool> {
    match value {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::Message(format!("UCI {key} must be a boolean"))),
    }
}

/// Parse the conservative UCI subset emitted by `render`. It deliberately does
/// not invoke a shell or support command substitution.
fn split_fields(line: &str) -> std::result::Result<Vec<String>, &'static str> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.peek().is_some_and(|value| value.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut field = String::new();
        let quote = chars.peek().copied().filter(|value| *value == '\'' || *value == '"');
        if quote.is_some() {
            chars.next();
        }
        let mut closed = quote.is_none();
        while let Some(value) = chars.next() {
            if Some(value) == quote {
                closed = true;
                break;
            }
            if quote.is_none() && value.is_whitespace() {
                break;
            }
            if value == '\\' || value == '`' || value == '$' {
                return Err("escapes, backticks and substitutions are not accepted");
            }
            field.push(value);
        }
        if !closed {
            return Err("unterminated quoted value");
        }
        if quote.is_some() && chars.peek().is_some_and(|value| !value.is_whitespace()) {
            return Err("quoted value must end before the next field");
        }
        if field.is_empty() {
            return Err("empty field");
        }
        fields.push(field);
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_enabled_and_round_trip() {
        let settings = ServiceSettings::default();
        assert!(settings.enabled);
        assert_eq!(ServiceSettings::parse(&settings.render().unwrap()).unwrap(), settings);
    }

    #[test]
    fn boolean_forms_are_supported() {
        let input = ServiceSettings::default().render().unwrap().replace("option enabled '0'", "option enabled 'yes'");
        assert!(ServiceSettings::parse(&input).unwrap().enabled);
    }

    #[test]
    fn duplicate_and_unknown_options_fail() {
        let duplicate = ServiceSettings::default().render().unwrap() + "\toption enabled '1'\n";
        assert!(ServiceSettings::parse(&duplicate).is_err());
        let unknown = ServiceSettings::default().render().unwrap() + "\toption shell 'rm -rf /'\n";
        assert!(ServiceSettings::parse(&unknown).is_err());
    }

    #[test]
    fn shell_syntax_is_neutralized() {
        let input = ServiceSettings::default().render().unwrap().replace("/usr/bin/meow", "/usr/bin/$(reboot)");
        assert!(ServiceSettings::parse(&input).is_err());
    }

    #[test]
    fn missing_main_section_fails() {
        assert!(ServiceSettings::parse("config service 'other'\n\toption enabled '1'\n").is_err());
    }
}
