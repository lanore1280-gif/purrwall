//! Pure-Rust X.509 v3 certificate generation (ECDSA P-256 + SHA-256).
//!
//! Creates a real root CA (`BasicConstraints CA:TRUE`) and a leaf server
//! certificate signed by that CA with proper SubjectAlternativeName entries
//! (`IP` GeneralName carries raw 4/16 address bytes, `DNS` carries IA5String).
//! No C dependencies, so cross-compilation for OpenWrt musl works with rust-lld.

use sha2::{Digest, Sha256};

use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::{Signer, Verifier}};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub const ROOT_CA_CN: &str = "PurrWall DoH Root CA";

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 { bytes.push((n & 0xff) as u8); n >>= 8; }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend_from_slice(&bytes);
        out
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts { body.extend_from_slice(p); }
    tlv(0x30, &body)
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts { body.extend_from_slice(p); }
    tlv(0x31, &body)
}

fn oid(bytes: &[u8]) -> Vec<u8> { tlv(0x06, bytes) }

fn alg_ecdsa_sha256() -> Vec<u8> { seq(&[oid(OID_ECDSA_SHA256)]) }

fn name(cn: &str) -> Vec<u8> {
    // sanitize CN to ASCII printable so UTF8String stays clean
    let clean: String = cn.chars().filter(|c| c.is_ascii_alphanumeric() || " .-_".contains(*c)).collect();
    seq(&[set(&[seq(&[oid(OID_COMMON_NAME), tlv(0x0c, clean.as_bytes())])])])
}

fn utc_time(epoch: i64) -> Vec<u8> {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    if m <= 2 { y += 1; }
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    tlv(0x17, format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y.rem_euclid(100), m, d, hh, mm, ss).as_bytes())
}

fn validity(now: i64, days: i64) -> Vec<u8> {
    seq(&[utc_time(now - 3600), utc_time(now + days * 86_400)])
}

/// Root CA lifetime (not a TLS server certificate, so Apple's 825-day cap does not apply).
pub const ROOT_CA_VALIDITY_DAYS: i64 = 3650;
/// Leaf/server lifetime. Apple's trustd rejects ANY TLS server certificate with a
/// validity longer than 825 days ("Non-system-trusted leaf validity period longer
/// than 825 days"), including certificates from a user-installed private root CA.
/// Windows/Linux accept such certificates, so this only shows up as "no internet"
/// on iOS while every desktop test succeeds.
pub const LEAF_VALIDITY_DAYS: i64 = 397;

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(bytes.len() + 1);
    inner.push(0);
    inner.extend_from_slice(bytes);
    tlv(0x03, &inner)
}

fn spki(pub_point: &[u8]) -> Vec<u8> {
    seq(&[seq(&[oid(OID_EC_PUBLIC_KEY), oid(OID_PRIME256V1)]), bit_string(pub_point)])
}

fn sec1_private_key(secret_bytes: &[u8; 32], pub_point: &[u8]) -> Vec<u8> {
    seq(&[
        tlv(0x02, &[1]),
        tlv(0x04, secret_bytes),
        tlv(0xa0, &oid(OID_PRIME256V1)),
        tlv(0xa1, &bit_string(pub_point)),
    ])
}

fn extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid(oid_bytes)];
    if critical { parts.push(tlv(0x01, &[0xff])); }
    parts.push(tlv(0x04, value_der));
    seq(&parts)
}

fn ski_from_point(pub_point: &[u8]) -> Vec<u8> {
    Sha256::digest(pub_point)[..20].to_vec()
}

fn san_general_name(entry: &str) -> Option<Vec<u8>> {
    let e = entry.trim();
    if e.is_empty() { return None; }
    if let Ok(v4) = e.parse::<std::net::Ipv4Addr>() {
        return Some(tlv(0x87, &v4.octets()));
    }
    if let Ok(v6) = e.parse::<std::net::Ipv6Addr>() {
        return Some(tlv(0x87, &v6.octets()));
    }
    let clean: String = e.chars().filter(|c| c.is_ascii_alphanumeric() || " .-_*".contains(*c)).collect();
    if clean.is_empty() || clean.len() > 253 { return None; }
    Some(tlv(0x82, clean.to_lowercase().as_bytes()))
}

pub struct KeyMaterial {
    pub secret_bytes: [u8; 32],
    pub public_point: Vec<u8>,
}

pub fn key_from_secret(secret_bytes: [u8; 32]) -> Option<KeyMaterial> {
    let sk = SecretKey::from_slice(&secret_bytes).ok()?;
    let point = sk.public_key().to_encoded_point(false).as_bytes().to_vec();
    Some(KeyMaterial { secret_bytes, public_point: point })
}

fn signing_key_from(bytes: &[u8; 32]) -> SigningKey {
    SigningKey::from_slice(bytes).expect("validated secret key")
}

fn build_certificate(
    serial_seed: &[u8],
    issuer_cn: &str,
    subject_cn: &str,
    now: i64,
    subject_spki: Vec<u8>,
    issuer_key: &SigningKey,
    extensions: Vec<Vec<u8>>,
    validity_days: i64,
) -> Vec<u8> {
    let mut serial = Sha256::digest(serial_seed)[..16].to_vec();
    serial[0] &= 0x7f; // positive INTEGER without leading zero

    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])), // version v3
        tlv(0x02, &serial),
        alg_ecdsa_sha256(),
        name(issuer_cn),
        validity(now, validity_days),
        name(subject_cn),
        subject_spki,
        tlv(0xa3, &seq(&extensions)),
    ]);
    let sig: Signature = issuer_key.sign(&tbs);
    let sig_der = sig.to_der();
    seq(&[tbs, alg_ecdsa_sha256(), bit_string(sig_der.as_bytes())])
}

pub fn generate_root_ca(serial_seed: &[u8], now: i64, secret_bytes: [u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
    let km = key_from_secret(secret_bytes)?;
    let sk = signing_key_from(&km.secret_bytes);
    let ski = ski_from_point(&km.public_point);
    let exts = vec![
        extension(OID_BASIC_CONSTRAINTS, true, &seq(&[tlv(0x01, &[0xff])])),
        extension(OID_KEY_USAGE, true, &tlv(0x03, &[2, 0x84])),
        extension(OID_SKI, false, &tlv(0x04, &ski)),
    ];
    let cert = build_certificate(serial_seed, ROOT_CA_CN, ROOT_CA_CN, now, spki(&km.public_point), &sk, exts, ROOT_CA_VALIDITY_DAYS);
    let key_der = sec1_private_key(&km.secret_bytes, &km.public_point);
    Some((cert, key_der))
}

pub fn generate_server_cert(
    serial_seed: &[u8],
    now: i64,
    server_secret: [u8; 32],
    ca_secret: [u8; 32],
    extra_sans: &[String],
) -> Option<Vec<u8>> {
    let leaf = key_from_secret(server_secret)?;
    let ca = key_from_secret(ca_secret)?;
    let ca_sk = signing_key_from(&ca.secret_bytes);

    let mut sans: Vec<Vec<u8>> = Vec::new();
    for s in extra_sans {
        if let Some(gn) = san_general_name(s) {
            if !sans.contains(&gn) { sans.push(gn); }
        }
    }
    if sans.is_empty() { return None; }

    let ca_ski = ski_from_point(&ca.public_point);
    let exts = vec![
        extension(OID_BASIC_CONSTRAINTS, true, &seq(&[])),
        extension(OID_KEY_USAGE, true, &tlv(0x03, &[7, 0x80])),
        extension(OID_EXTENDED_KEY_USAGE, false, &seq(&[oid(OID_SERVER_AUTH)])),
        extension(OID_SKI, false, &tlv(0x04, &ski_from_point(&leaf.public_point))),
        extension(OID_AKI, false, &seq(&[tlv(0x80, &ca_ski)])),
        extension(OID_SUBJECT_ALT_NAME, false, &seq(&sans)),
    ];
    Some(build_certificate(serial_seed, ROOT_CA_CN, "PurrWall DoH Server", now, spki(&leaf.public_point), &ca_sk, exts, LEAF_VALIDITY_DAYS))
}

pub fn leaf_private_key_der(secret_bytes: [u8; 32]) -> Option<Vec<u8>> {
    let km = key_from_secret(secret_bytes)?;
    Some(sec1_private_key(&km.secret_bytes, &km.public_point))
}

pub fn verify_with_ca_pubkey(ca_public_point: &[u8], message: &[u8], sig_der: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_sec1_bytes(ca_public_point) else { return false };
    let Ok(sig) = Signature::from_der(sig_der) else { return false };
    vk.verify(message, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_server_certs_have_valid_ecdsa_signatures_and_san() {
        let now = 1_800_000_000i64;
        let ca_secret = [11u8; 32];
        let srv_secret = [22u8; 32];
        let (ca_cert, ca_key) = generate_root_ca(b"ca-seed", now, ca_secret).unwrap();
        assert!(ca_cert.len() > 300 && ca_key.len() >= 100);

        // Verify CA self-signature by extracting tbs/signature from certificate SEQUENCE.
        let (tbs, sig_der) = split_cert(&ca_cert);
        let ca_km = key_from_secret(ca_secret).unwrap();
        assert!(verify_with_ca_pubkey(&ca_km.public_point, &tbs, &sig_der));

        let sans = vec!["192.168.1.50".to_owned(), "10.0.0.1".to_owned(), "router.local".to_owned()];
        let leaf_cert = generate_server_cert(b"leaf-seed", now, srv_secret, ca_secret, &sans).unwrap();
        let (ltbs, lsig) = split_cert(&leaf_cert);
        assert!(verify_with_ca_pubkey(&ca_km.public_point, &ltbs, &lsig));
        assert!(!verify_with_ca_pubkey(&ca_km.public_point, b"tampered", &lsig));
        // IPv4 SAN 192.168.1.50 -> 87 04 C0 A8 01 32
        assert!(leaf_cert.windows(6).any(|w| w == [0x87, 0x04, 192, 168, 1, 50]));
        assert!(leaf_cert.windows(4).any(|w| w == [0x87, 0x04, 10, 0]));
        assert!(leaf_cert.windows(6).any(|w| w == [0x82, 12, b'r', b'o', b'u', b't']));
    }

    #[test]
    fn leaf_validity_is_within_apple_825_day_limit() {
        assert!(LEAF_VALIDITY_DAYS <= 825);
        let now = 1_800_000_000i64;
        let (ca_cert, _) = generate_root_ca(b"ca-seed", now, [11u8; 32]).unwrap();
        let leaf = generate_server_cert(b"leaf-seed", now, [22u8; 32], [11u8; 32], &["192.168.1.1".to_owned()]).unwrap();
        let leaf_not_after = utc_time(now + LEAF_VALIDITY_DAYS * 86_400);
        assert!(leaf.windows(leaf_not_after.len()).any(|w| w == leaf_not_after.as_slice()));
        let ten_years = utc_time(now + ROOT_CA_VALIDITY_DAYS * 86_400);
        assert!(!leaf.windows(ten_years.len()).any(|w| w == ten_years.as_slice()), "leaf must not live 10 years");
        assert!(ca_cert.windows(ten_years.len()).any(|w| w == ten_years.as_slice()), "root CA may live 10 years");
    }

    fn read_tlv<'a>(b: &'a [u8], pos: usize) -> (&'a [u8], usize, usize) {
        let first = b[pos + 1];
        let (len, hdr) = if first < 0x80 { (first as usize, 2) } else {
            let n = (first & 0x7f) as usize;
            let mut v = 0usize;
            for i in 0..n { v = (v << 8) | b[pos + 2 + i] as usize; }
            (v, 2 + n)
        };
        ( &b[pos..pos + hdr + len], pos + hdr + len, hdr )
    }

    fn split_cert(cert: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert_eq!(cert[0], 0x30);
        let (_, outer_end, _) = read_tlv(cert, 0);
        assert_eq!(outer_end, cert.len());
        let outer_hdr = if cert[1] < 0x80 { 2 } else { 2 + (cert[1] & 0x7f) as usize };
        let body = &cert[outer_hdr..];
        let (tbs_tlv, t1, _) = read_tlv(body, 0);
        let (_, t2, _) = read_tlv(body, t1);
        let (bs_tlv, _, bs_hdr) = read_tlv(body, t2);
        let sig_der = bs_tlv[bs_hdr + 1..].to_vec(); // skip unused-bits count byte
        (tbs_tlv.to_vec(), sig_der)
    }
}
