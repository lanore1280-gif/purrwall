//! DNS-over-HTTPS server settings and iOS `.mobileconfig` profile generator.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct DohConfig {
    pub enabled: bool,
    pub http_port: u16,
    pub https_port: u16,
    /// Optional explicit DoH URL for clients (e.g. custom domain with a public cert).
    /// Empty string means automatic `https://<lan-ip>:<https_port>/cgi-bin/dns-query`.
    pub server_url: String,
    /// User-entered IP (or hostname) for client profiles; empty = router LAN IP.
    pub client_ip: String,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self { enabled: false, http_port: 8053, https_port: 8443, server_url: String::new(), client_ip: String::new() }
    }
}

impl DohConfig {
    pub fn effective_host(&self, lan_ip: &str) -> String {
        let h = self.client_ip.trim();
        if !h.is_empty() { h.to_owned() } else { lan_ip.trim().to_owned() }
    }

    /// Apple reference DoH URL uses a domain name (SNI + cert identity). The port is
    /// stated explicitly whenever it is not 443: uhttpd listens on every interface,
    /// so `https://<ip>.sslip.io:<port>/...` is reachable unchanged both from the LAN
    /// and from the internet. No NAT hairpin is needed (a LAN redirect to WAN-IP:443
    /// lands on LuCI and breaks DNS for the whole phone).
    pub fn effective_server_url(&self, lan_ip: &str) -> String {
        let custom = self.server_url.trim();
        if !custom.is_empty() { return custom.to_owned(); }
        let host = self.client_ip.trim();
        if host.is_empty() { return self.lan_server_url(lan_ip); }
        if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            return if self.https_port == 443 {
                format!("https://{}.sslip.io/cgi-bin/dns-query", v4)
            } else {
                format!("https://{}.sslip.io:{}/cgi-bin/dns-query", v4, self.https_port)
            };
        }
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            return format!("https://[{}]:{}/cgi-bin/dns-query", host, self.https_port);
        }
        if self.https_port == 443 {
            format!("https://{}/cgi-bin/dns-query", host)
        } else {
            format!("https://{}:{}/cgi-bin/dns-query", host, self.https_port)
        }
    }

    /// Direct IP addresses for Apple's `ServerAddresses` key (connect without bootstrap DNS).
    pub fn server_addresses(&self, lan_ip: &str) -> Vec<String> {
        let host = self.client_ip.trim();
        if host.parse::<std::net::IpAddr>().is_ok() { return vec![host.to_owned()]; }
        if host.is_empty() && lan_ip.trim().parse::<std::net::IpAddr>().is_ok() {
            return vec![lan_ip.trim().to_owned()];
        }
        Vec::new()
    }

    pub fn profile_download_url(&self, lan_ip: &str) -> String {
        // Download over router LAN HTTP regardless of custom target host so Safari can fetch it on LAN.
        format!("http://{}:{}/cgi-bin/profile", lan_ip.trim(), self.http_port)
    }

    pub fn lan_server_url(&self, _lan_ip: &str) -> String {
        // Domain name in ServerURL (present in cert SAN) + LAN IP in ServerAddresses.
        format!("https://purrwall.local:{}/cgi-bin/dns-query", self.https_port)
    }

    pub fn lan_server_addresses(&self, lan_ip: &str) -> Vec<String> {
        let ip = lan_ip.trim();
        if ip.parse::<std::net::IpAddr>().is_ok() { vec![ip.to_owned()] } else { Vec::new() }
    }

    pub fn lan_profile_download_url(&self, lan_ip: &str) -> String {
        format!("http://{}:{}/cgi-bin/profile?lan=1", lan_ip.trim(), self.http_port)
    }

    pub fn ca_download_url(&self, lan_ip: &str) -> String {
        format!("http://{}:{}/purrwall-doh-ca.crt", lan_ip.trim(), self.http_port)
    }
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode_base64(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_STD[((n >> 18) & 63) as usize] as char);
        out.push(B64_STD[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 { out.push(B64_STD[((n >> 6) & 63) as usize] as char); } else { out.push('='); }
        if chunk.len() > 2 { out.push(B64_STD[(n & 63) as usize] as char); } else { out.push('='); }
    }
    out
}

/// Accepts both standard and URL-safe base64, with or without `=` padding.
pub fn decode_base64_any(text: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    if clean.is_empty() || clean.len() % 4 == 1 { return Err("некорректная длина base64".to_owned()); }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in clean {
        let val = B64_STD.iter().position(|b| *b == byte)
            .or_else(|| B64_URL.iter().position(|b| *b == byte))
            .ok_or_else(|| "недопустимый символ base64".to_owned())?;
        acc = (acc << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

fn deterministic_uuid(seed: &str) -> String {
    let a = fnv1a64(seed.as_bytes());
    let b = fnv1a64(format!("purrwall:{seed}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&a.to_be_bytes());
    bytes[8..].copy_from_slice(&b.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4 layout
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    let hex = |s: &[u8]| -> String { s.iter().map(|b| format!("{b:02X}")).collect() };
    format!("{}-{}-{}-{}-{}", hex(&bytes[0..4]), hex(&bytes[4..6]), hex(&bytes[6..8]), hex(&bytes[8..10]), hex(&bytes[10..16]))
}

pub fn build_mobileconfig(server_url: &str, cert_der: &[u8]) -> String {
    build_mobileconfig_versioned(server_url, cert_der, 0)
}



/// Extracts the host literal (IPv4/IPv6/domain) from a `https://host:port/path` URL.
pub fn url_host(server_url: &str) -> String {
    let rest = server_url.trim().split_once("://").map(|x| x.1).unwrap_or(server_url.trim());
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if let Some(after_colon) = authority.strip_prefix('[') {
        if let Some(end) = after_colon.find(']') { return after_colon[..end].to_owned(); }
    }
    if authority.matches(':').count() == 1 {
        return authority.split(':').next().unwrap_or(authority).to_owned();
    }
    authority.to_owned()
}

/// Generates an iOS Configuration Profile containing a root certificate payload
/// and an HTTPS DNS settings payload. `stamp` varies UUIDs so iOS never reuses a
/// stale profile version after ServerURL changes.
pub fn build_mobileconfig_versioned(server_url: &str, cert_der: &[u8], stamp: i64) -> String {
    render_mobileconfig_inner(server_url, &[], cert_der, stamp)
}

pub fn build_mobileconfig_full(server_url: &str, server_addrs: &[String], cert_der: &[u8], stamp: i64) -> String {
    render_mobileconfig_inner(server_url, server_addrs, cert_der, stamp)
}

fn render_mobileconfig_inner(server_url: &str, server_addrs: &[String], cert_der: &[u8], stamp: i64) -> String {
    let cert_b64 = encode_base64(cert_der);
    let uuid_root = deterministic_uuid(&format!("ca:{}", encode_base64(cert_der)));
    let uuid_dns = deterministic_uuid(&format!("dns:{server_url}:{stamp}"));
    let uuid_top = deterministic_uuid(&format!("top:{server_url}:{stamp}:{}", cert_b64.len()));
    // Apple requires PayloadVersion to be 1 for current configuration profiles;
    // freshness across ServerURL changes is handled by fresh PayloadUUID values.
    let payload_version = 1;
    let host = url_host(server_url);
    let mut addrs: Vec<String> = server_addrs.iter().map(|s| s.trim().to_owned()).filter(|s| s.parse::<std::net::IpAddr>().is_ok()).collect();
    if addrs.is_empty() && host.parse::<std::net::IpAddr>().is_ok() { addrs.push(host.clone()); }
    addrs.sort(); addrs.dedup();
    let server_addr_xml = if !addrs.is_empty() {
        let items: String = addrs.iter().map(|a| format!("\n\t\t\t\t\t\t<string>{}</string>", xml_escape(a))).collect();
        format!("\n\t\t\t\t\t<key>ServerAddresses</key>\n\t\t\t\t\t<array>{items}\n\t\t\t\t\t</array>")
    } else { String::new() };
    let url_xml = xml_escape(server_url);
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadContent</key>
			<data>{cert_b64}</data>
			<key>PayloadDisplayName</key>
			<string>PurrWall DoH Root CA</string>
			<key>PayloadIdentifier</key>
			<string>org.purrwall.doh.cert</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>{uuid_root}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
		<dict>
			<key>DNSSettings</key>
			<dict>
				<key>DNSProtocol</key>
				<string>HTTPS</string>
				<key>ServerURL</key>
				<string>{url_xml}</string>{server_addr_xml}
			</dict>
			<key>OnDemandRules</key>
			<array>
				<dict>
					<key>Action</key>
					<string>Connect</string>
				</dict>
			</array>
			<key>PayloadDisplayName</key>
			<string>PurrWall DNS over HTTPS</string>
			<key>PayloadIdentifier</key>
			<string>org.purrwall.doh.settings</string>
			<key>PayloadScope</key>
			<string>System</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>{uuid_dns}</string>
			<key>PayloadVersion</key>
			<integer>{payload_version}</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Encrypted DNS over HTTPS via PurrWall</string>
	<key>PayloadDisplayName</key>
	<string>PurrWall DoH</string>
	<key>PayloadIdentifier</key>
	<string>org.purrwall.doh.profile</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadScope</key>
	<string>System</string>
	<key>PayloadUUID</key>
	<string>{uuid_top}</string>
	<key>PayloadVersion</key>
	<integer>{payload_version}</integer>
</dict>
</plist>
"#)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_defaults_to_disabled() {
        let c = DohConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.effective_server_url("192.168.1.1"), "https://purrwall.local:8443/cgi-bin/dns-query");
        assert_eq!(c.server_addresses("192.168.1.1"), vec!["192.168.1.1".to_owned()]);
        let c2 = DohConfig { client_ip: "203.0.113.7".into(), ..c };
        assert_eq!(c2.effective_server_url("192.168.1.1"), "https://203.0.113.7.sslip.io:8443/cgi-bin/dns-query");
        assert_eq!(c2.server_addresses("192.168.1.1"), vec!["203.0.113.7".to_owned()]);
        let c3 = DohConfig { https_port: 443, ..c2 };
        assert_eq!(c3.effective_server_url("192.168.1.1"), "https://203.0.113.7.sslip.io/cgi-bin/dns-query");
    }

    #[test]
    fn base64_roundtrip_and_urlsafe_work() {
        for sample in [b"".as_slice(), b"f", b"fo", b"foo", b"foobar", &[0u8, 255, 1, 2, 250][..]] {
            if sample.is_empty() { continue; }
            let enc = encode_base64(sample);
            assert_eq!(decode_base64_any(&enc).unwrap(), sample);
            let urlsafe = enc.replace('+', "-").replace('/', "_").replace('=', "");
            assert_eq!(decode_base64_any(&urlsafe).unwrap(), sample);
        }
    }

    #[test]
    fn mobileconfig_contains_trust_and_doh_payloads() {
        let xml = build_mobileconfig("https://router.local:8443/cgi-bin/dns-query?a=1&b=2", &[1, 2, 3]);
        assert!(xml.contains("com.apple.dnsSettings.managed"));
        assert!(xml.contains("com.apple.security.root"));
        assert!(xml.contains("<string>HTTPS</string>"));
        assert!(xml.contains("a=1&amp;b=2"));
        assert!(xml.contains("<data>AQID</data>"));
    }
}
