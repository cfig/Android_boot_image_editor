//! Android Verified Boot 1.0 (ASN.1 DER `AndroidVerifiedBootSignature`) parser,
//! verifier, and signer for legacy Android 7/8/9 `boot.img` / `recovery.img`.
//!
//! Structure (AOSP `system/extras/verity/BootSignature.java`):
//! ```text
//! AndroidVerifiedBootSignature ::= SEQUENCE {
//!     formatVersion           INTEGER,               -- 1
//!     certificate             Certificate,           -- X.509 DER
//!     algorithmIdentifier     AlgorithmIdentifier,   -- sha256WithRSAEncryption
//!     authenticatedAttributes SEQUENCE {
//!         target              UTF8String,            -- e.g. "/boot"
//!         length              INTEGER                -- authenticated payload length
//!     },
//!     signature               OCTET STRING           -- RSA PKCS#1 v1.5 SHA-256
//! }
//! ```

use std::fs;
use std::path::Path;

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;

use crate::error::{AmgError, Result};
use crate::format::avb_keys::{DEFAULT_VERITY_CERT_PEM, DEFAULT_VERITY_KEY_PEM};

// ASN.1 DER tags
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0C;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

/// DER-encoded `AlgorithmIdentifier` for `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`, NULL).
/// Used in X.509 certificates and PKCS#7 SignedData.
pub(crate) const ALG_SHA256_RSA_DER: &[u8] = &[
    0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
];

/// DER-encoded `AlgorithmIdentifier` for `sha256WithRSAEncryption` without NULL parameters,
/// matching AOSP `BootSignature.java` / `Utils.getSignatureAlgorithmIdentifier`.
const ALG_SHA256_RSA_NO_PARAMS_DER: &[u8] = &[
    0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
];

/// OID bytes for `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`).
const OID_SHA256_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];

fn default_vb1_format_version() -> u64 {
    1
}

fn default_vb1_algorithm() -> String {
    "sha256WithRSAEncryption".to_string()
}

/// Infer default AOSP VB 1.0 signing target from image filename
/// (`platform/build/core/Makefile`: `$(BOOT_SIGNER) /recovery` for recovery images, `/boot` otherwise).
/// Returns `(target, matched_name)`; `matched_name == false` means it fell back to `/boot` for a non-boot filename.
pub fn default_target_for_source(source_name: &str) -> (&'static str, bool) {
    let lower = source_name.to_ascii_lowercase();
    if lower.contains("recovery") {
        ("/recovery", true)
    } else if lower.contains("boot") {
        ("/boot", true)
    } else {
        ("/boot", false)
    }
}

/// Return true if the boot header declares a nonzero Android version <= 7.x
/// (Android 1.x–7.x), where VB 1.0 signing is selected by default when no
/// AVB or VB1 configuration was detected during unpack.
/// Missing or zero `os_version` returns `false`.
pub fn should_auto_sign_for_os_version(os_version: Option<&str>) -> bool {
    let Some(ver) = os_version else {
        return false;
    };
    let Some(major_str) = ver.split('.').next() else {
        return false;
    };
    matches!(major_str.parse::<u32>(), Ok(1..=7))
}

/// Serializable Verified Boot 1.0 configuration stored in `amg.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vb1Config {
    #[serde(default = "default_vb1_format_version")]
    pub format_version: u64,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub authenticated_length: u64,
    #[serde(default = "default_vb1_algorithm")]
    pub algorithm: String,
    #[serde(default)]
    pub cert_file: String,
    #[serde(default)]
    pub cert_sha1: String,
    #[serde(default)]
    pub original_size: u64,
}

impl Default for Vb1Config {
    fn default() -> Self {
        Self {
            format_version: default_vb1_format_version(),
            target: String::new(),
            authenticated_length: 0,
            algorithm: default_vb1_algorithm(),
            cert_file: String::new(),
            cert_sha1: String::new(),
            original_size: 0,
        }
    }
}

/// Read-only inspection summary for Verified Boot 1.0 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Vb1InspectInfo {
    pub format_version: u64,
    pub target: String,
    pub authenticated_length: u64,
    pub algorithm: String,
    pub cert_sha1: String,
    pub signature_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
}

struct ParsedVb1 {
    format_version: u64,
    cert_der: Vec<u8>,
    cert_sha1: String,
    algorithm: String,
    target: String,
    authenticated_length: u64,
    signature_len: usize,
    signature_valid: Option<bool>,
}

/// Inspect Verified Boot 1.0 signature at `image_data[payload_end..]`, if present.
pub fn inspect_vb1_signature(image_data: &[u8], payload_end: usize) -> Result<Option<Vb1InspectInfo>> {
    let Some(parsed) = parse_vb1_internal(image_data, payload_end)? else {
        return Ok(None);
    };
    Ok(Some(Vb1InspectInfo {
        format_version: parsed.format_version,
        target: parsed.target,
        authenticated_length: parsed.authenticated_length,
        algorithm: parsed.algorithm,
        cert_sha1: parsed.cert_sha1,
        signature_size: parsed.signature_len,
        signature_valid: parsed.signature_valid,
    }))
}

/// Extract Verified Boot 1.0 config + original X.509 certificate DER for `amg unpack`.
pub fn extract_vb1_config(
    image_data: &[u8],
    payload_end: usize,
) -> Result<Option<(Vb1Config, Vec<u8>)>> {
    let Some(parsed) = parse_vb1_internal(image_data, payload_end)? else {
        return Ok(None);
    };
    let cfg = Vb1Config {
        format_version: parsed.format_version,
        target: parsed.target,
        authenticated_length: parsed.authenticated_length,
        algorithm: parsed.algorithm,
        cert_file: "vb1_cert.der".to_string(),
        cert_sha1: parsed.cert_sha1,
        original_size: image_data.len() as u64,
    };
    Ok(Some((cfg, parsed.cert_der)))
}

/// Build and append a Verified Boot 1.0 ASN.1 DER signature to `boot_payload`.
/// Returns `(signed_image, used_matching_cert)`.
pub fn append_vb1_signature(
    boot_payload: &[u8],
    cfg: &Vb1Config,
    existing_cert_der: Option<&[u8]>,
    key_path: Option<&Path>,
) -> Result<(Vec<u8>, bool)> {
    let priv_key = load_rsa_private_key(key_path)?;
    let pub_key = priv_key.to_public_key();
    let pub_spki = pub_key
        .to_public_key_der()
        .map_err(|e| AmgError::Avb(format!("failed to encode RSA SPKI: {e}")))?;

    // Reuse original certificate DER (or PEM) if its embedded public key matches our signing key.
    // Otherwise, use the built-in AOSP verity X.509 certificate when signing with the AOSP verity
    // dev key, or generate a minimal self-signed X.509 certificate for custom keys.
    let existing_normalized = existing_cert_der.map(normalize_cert_to_der);
    let (cert_der, matched_cert) = match existing_normalized.as_deref() {
        Some(orig_cert)
            if extract_spki_from_x509(orig_cert).as_deref() == Some(pub_spki.as_bytes()) =>
        {
            (orig_cert.to_vec(), true)
        }
        _ => {
            let builtin_cert = decode_pem_block(DEFAULT_VERITY_CERT_PEM);
            if let Some(verity_cert) = builtin_cert.filter(|c| {
                extract_spki_from_x509(c).as_deref() == Some(pub_spki.as_bytes())
            }) {
                (verity_cert, false)
            } else {
                (
                    build_minimal_self_signed_x509(&priv_key, pub_spki.as_bytes())?,
                    false,
                )
            }
        }
    };

    // Build AuthenticatedAttributes ::= SEQUENCE { target PrintableString, length INTEGER }
    // Matches AOSP `BootSignature.java` (`new DERPrintableString(target)`).
    let target = if cfg.target.is_empty() {
        "/boot"
    } else {
        cfg.target.as_str()
    };
    let mut auth_attrs_body = Vec::new();
    auth_attrs_body.extend_from_slice(&der_tlv(TAG_PRINTABLE_STRING, target.as_bytes()));
    auth_attrs_body.extend_from_slice(&der_integer_u64(boot_payload.len() as u64));
    let auth_attrs_der = der_tlv(TAG_SEQUENCE, &auth_attrs_body);

    // Sign (boot_payload || auth_attrs_der) with RSA PKCS#1 v1.5 SHA-256.
    let mut sign_input = Vec::with_capacity(boot_payload.len() + auth_attrs_der.len());
    sign_input.extend_from_slice(boot_payload);
    sign_input.extend_from_slice(&auth_attrs_der);
    let sk = SigningKey::<Sha256>::new(priv_key);
    let sig_bytes = sk.sign(&sign_input).to_vec();

    // Assemble AndroidVerifiedBootSignature ::= SEQUENCE { version, cert, algId, authAttrs, sig }
    let mut seq_body = Vec::new();
    seq_body.extend_from_slice(&der_integer_u64(cfg.format_version.max(1)));
    seq_body.extend_from_slice(&cert_der);
    seq_body.extend_from_slice(ALG_SHA256_RSA_NO_PARAMS_DER);
    seq_body.extend_from_slice(&auth_attrs_der);
    seq_body.extend_from_slice(&der_tlv(TAG_OCTET_STRING, &sig_bytes));
    let sig_der = der_tlv(TAG_SEQUENCE, &seq_body);

    let mut out = Vec::with_capacity(
        (boot_payload.len() + sig_der.len()).max(cfg.original_size as usize),
    );
    out.extend_from_slice(boot_payload);
    out.extend_from_slice(&sig_der);
    if out.len() < cfg.original_size as usize {
        out.resize(cfg.original_size as usize, 0);
    }

    Ok((out, matched_cert))
}

fn parse_vb1_internal(image_data: &[u8], payload_end: usize) -> Result<Option<ParsedVb1>> {
    if payload_end >= image_data.len() {
        return Ok(None);
    }
    let tail = &image_data[payload_end..];
    if tail.first().copied() != Some(TAG_SEQUENCE) {
        return Ok(None);
    }

    let Ok((top_tag, top_body, _)) = read_der_tlv(tail) else {
        return Ok(None);
    };
    if top_tag != TAG_SEQUENCE {
        return Ok(None);
    }

    // 1. formatVersion INTEGER (must be 1)
    let Ok((ver_tag, ver_bytes, rest)) = read_der_tlv(top_body) else {
        return Ok(None);
    };
    if ver_tag != TAG_INTEGER {
        return Ok(None);
    }
    let format_version = parse_der_u64(ver_bytes)?;
    if format_version != 1 {
        return Ok(None);
    }

    // 2. certificate Certificate (SEQUENCE)
    let Ok((cert_tag, _, rest_after_cert)) = read_der_tlv(rest) else {
        return Ok(None);
    };
    if cert_tag != TAG_SEQUENCE {
        return Ok(None);
    }
    let cert_len = rest.len() - rest_after_cert.len();
    let cert_der = rest[..cert_len].to_vec();
    let cert_sha1 = hex::encode(Sha1::digest(&cert_der));

    // 3. algorithmIdentifier AlgorithmIdentifier (SEQUENCE)
    let Ok((alg_tag, alg_body, rest_after_alg)) = read_der_tlv(rest_after_cert) else {
        return Ok(None);
    };
    if alg_tag != TAG_SEQUENCE {
        return Ok(None);
    }
    let algorithm = match read_der_tlv(alg_body) {
        Ok((TAG_OID, oid, _)) if oid == OID_SHA256_RSA => "sha256WithRSAEncryption".to_string(),
        Ok((TAG_OID, oid, _)) => format!("oid:{}", hex::encode(oid)),
        _ => "unknown".to_string(),
    };

    // 4. authenticatedAttributes SEQUENCE { target UTF8String, length INTEGER }
    let Ok((attr_tag, attr_body, rest_after_attr)) = read_der_tlv(rest_after_alg) else {
        return Ok(None);
    };
    if attr_tag != TAG_SEQUENCE {
        return Ok(None);
    }
    let attr_len = rest_after_alg.len() - rest_after_attr.len();
    let attr_der = &rest_after_alg[..attr_len];

    let (tgt_tag, tgt_bytes, attr_rest) = read_der_tlv(attr_body)?;
    if tgt_tag != TAG_UTF8_STRING && tgt_tag != TAG_PRINTABLE_STRING {
        return Ok(None);
    }
    let target = String::from_utf8_lossy(tgt_bytes).into_owned();

    let (len_tag, len_bytes, _) = read_der_tlv(attr_rest)?;
    if len_tag != TAG_INTEGER {
        return Ok(None);
    }
    let authenticated_length = parse_der_u64(len_bytes)?;

    // 5. signature OCTET STRING
    let (sig_tag, sig_bytes, _) = read_der_tlv(rest_after_attr)?;
    if sig_tag != TAG_OCTET_STRING {
        return Ok(None);
    }

    // Verify RSA PKCS#1 v1.5 SHA-256 signature using the certificate's SPKI.
    let signature_valid = if (authenticated_length as usize) <= image_data.len() {
        extract_spki_from_x509(&cert_der).and_then(|spki| {
            let pub_key = RsaPublicKey::from_public_key_der(&spki).ok()?;
            let vk = VerifyingKey::<Sha256>::new(pub_key);
            let sig = Signature::try_from(sig_bytes).ok()?;
            let mut msg = Vec::with_capacity(authenticated_length as usize + attr_der.len());
            msg.extend_from_slice(&image_data[..authenticated_length as usize]);
            msg.extend_from_slice(attr_der);
            Some(vk.verify(&msg, &sig).is_ok())
        })
    } else {
        Some(false)
    };

    Ok(Some(ParsedVb1 {
        format_version,
        cert_der,
        cert_sha1,
        algorithm,
        target,
        authenticated_length,
        signature_len: sig_bytes.len(),
        signature_valid,
    }))
}

/// Extract the raw `SubjectPublicKeyInfo` DER SEQUENCE from an X.509 certificate DER.
fn extract_spki_from_x509(cert_der: &[u8]) -> Option<Vec<u8>> {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, ... }
    let (TAG_SEQUENCE, cert_body, _) = read_der_tlv(cert_der).ok()? else {
        return None;
    };
    let (TAG_SEQUENCE, mut tbs, _) = read_der_tlv(cert_body).ok()? else {
        return None;
    };

    // Optional [0] EXPLICIT version (tag 0xA0)
    if tbs.first().copied() == Some(0xA0) {
        let (_, _, rest) = read_der_tlv(tbs).ok()?;
        tbs = rest;
    }
    // Skip: serialNumber, signature algId, issuer, validity, subject (5 elements)
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs).ok()?;
        tbs = rest;
    }
    // Next element is SubjectPublicKeyInfo (SEQUENCE)
    let (TAG_SEQUENCE, _, rest_after_spki) = read_der_tlv(tbs).ok()? else {
        return None;
    };
    let spki_len = tbs.len() - rest_after_spki.len();
    Some(tbs[..spki_len].to_vec())
}

/// Build a minimal valid self-signed X.509 v3 DER certificate embedding `spki_der`.
pub(crate) fn build_minimal_self_signed_x509(
    priv_key: &RsaPrivateKey,
    spki_der: &[u8],
) -> Result<Vec<u8>> {
    // DN: CN=Android
    let cn_oid = der_tlv(TAG_OID, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(TAG_UTF8_STRING, b"Android");
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&cn_val);
    let rdn = der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &atv));
    let name = der_tlv(TAG_SEQUENCE, &rdn);

    // Validity: 2020-01-01 to 2049-12-31
    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&der_tlv(TAG_UTC_TIME, b"200101000000Z"));
    validity_body.extend_from_slice(&der_tlv(TAG_UTC_TIME, b"491231235959Z"));
    let validity = der_tlv(TAG_SEQUENCE, &validity_body);

    // TBSCertificate
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xA0, &der_integer_u64(2))); // v3 (2)
    tbs_body.extend_from_slice(&der_integer_u64(1)); // serialNumber
    tbs_body.extend_from_slice(ALG_SHA256_RSA_DER); // signature
    tbs_body.extend_from_slice(&name); // issuer
    tbs_body.extend_from_slice(&validity); // validity
    tbs_body.extend_from_slice(&name); // subject
    tbs_body.extend_from_slice(spki_der); // subjectPublicKeyInfo
    let tbs_der = der_tlv(TAG_SEQUENCE, &tbs_body);

    let sk = SigningKey::<Sha256>::new(priv_key.clone());
    let sig = sk.sign(&tbs_der).to_vec();
    let mut bit_str = Vec::with_capacity(sig.len() + 1);
    bit_str.push(0); // 0 unused bits
    bit_str.extend_from_slice(&sig);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(ALG_SHA256_RSA_DER);
    cert_body.extend_from_slice(&der_tlv(TAG_BIT_STRING, &bit_str));
    Ok(der_tlv(TAG_SEQUENCE, &cert_body))
}

fn load_rsa_private_key(key_path: Option<&Path>) -> Result<RsaPrivateKey> {
    let raw = match key_path {
        Some(p) => fs::read(p)?,
        None => {
            return RsaPrivateKey::from_pkcs8_pem(DEFAULT_VERITY_KEY_PEM)
                .map_err(|e| AmgError::Avb(format!("failed to parse built-in verity key: {e}")));
        }
    };
    if let Ok(pem) = std::str::from_utf8(&raw) {
        if let Ok(key) = RsaPrivateKey::from_pkcs8_pem(pem).or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem)) {
            return Ok(key);
        }
    }
    RsaPrivateKey::from_pkcs8_der(&raw)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(&raw))
        .map_err(|e| {
            AmgError::Avb(format!(
                "failed to parse RSA private key (PEM or PKCS#8/PKCS#1 DER): {e}"
            ))
        })
}

/// If `cert_bytes` is a PEM-encoded X.509 certificate, decode it to raw DER; otherwise return as-is.
fn normalize_cert_to_der(cert_bytes: &[u8]) -> Vec<u8> {
    if let Ok(text) = std::str::from_utf8(cert_bytes) {
        if let Some(der) = decode_pem_block(text) {
            return der;
        }
    }
    cert_bytes.to_vec()
}

/// Minimal PEM base64 decoder for `-----BEGIN ...-----` / `-----END ...-----` blocks.
fn decode_pem_block(pem: &str) -> Option<Vec<u8>> {
    let mut in_body = false;
    let mut b64 = Vec::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if in_body {
            b64.extend_from_slice(trimmed.as_bytes());
        }
    }
    if b64.is_empty() {
        return None;
    }
    decode_base64(&b64)
}

fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn read_der_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return Err(AmgError::InvalidImage("truncated DER TLV".to_string()));
    }
    let tag = data[0];
    let len_byte = data[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return Err(AmgError::InvalidImage("invalid DER length".to_string()));
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    let end = hdr_len
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| AmgError::InvalidImage("DER length out of bounds".to_string()))?;
    Ok((tag, &data[hdr_len..end], &data[end..]))
}

fn parse_der_u64(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() || bytes.len() > 9 {
        return Err(AmgError::InvalidImage("invalid DER integer".to_string()));
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

pub(crate) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

pub(crate) fn der_integer_u64(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let slice = &be[first_nz..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if (slice[0] & 0x80) != 0 {
        body.push(0);
    }
    body.extend_from_slice(slice);
    der_tlv(TAG_INTEGER, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vb1_sign_inspect_verify_and_zero_diff_resign() {
        let payload = vec![0xA5u8; 4096];
        let cfg = Vb1Config {
            format_version: 1,
            target: "/boot".to_string(),
            authenticated_length: payload.len() as u64,
            algorithm: "sha256WithRSAEncryption".to_string(),
            cert_file: "vb1_cert.der".to_string(),
            cert_sha1: String::new(),
            original_size: 8192,
        };

        let (signed, matched) = append_vb1_signature(&payload, &cfg, None, None).unwrap();
        assert!(!matched);
        assert_eq!(signed.len(), 8192);

        let info = inspect_vb1_signature(&signed, payload.len())
            .unwrap()
            .expect("should parse VB 1.0 signature");
        assert_eq!(info.format_version, 1);
        assert_eq!(info.target, "/boot");
        assert_eq!(info.authenticated_length, payload.len() as u64);
        assert_eq!(info.algorithm, "sha256WithRSAEncryption");
        assert_eq!(info.signature_valid, Some(true));

        // Extract config + cert DER, then re-sign with same key -> 0-byte diff!
        let (extracted_cfg, cert_der) = extract_vb1_config(&signed, payload.len())
            .unwrap()
            .unwrap();
        let (resigned, matched2) =
            append_vb1_signature(&payload, &extracted_cfg, Some(&cert_der), None).unwrap();
        assert!(matched2);
        assert_eq!(resigned, signed);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/182:
    /// Verify VB 1.0 signing uses the built-in AOSP verity key & X.509 certificate,
    /// encodes `target` as ASN.1 PrintableString (0x13) and `algorithmIdentifier` without
    /// NULL parameters (matching AOSP `BootSignature.java`), and supports PKCS#8 DER (.pk8) keys.
    #[test]
    fn issue_182_vb1_matches_aosp_boot_signer_encoding_and_verity_key() {
        use rsa::pkcs8::EncodePrivateKey;

        let payload = vec![0x5Au8; 4096];
        // Minimal `{}` manifest config defaults format_version=1 and resolves target by source name.
        let cfg: Vb1Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.format_version, 1);
        assert_eq!(default_target_for_source("boot.img"), ("/boot", true));
        assert_eq!(default_target_for_source("recovery.img"), ("/recovery", true));
        assert_eq!(default_target_for_source("twrp.img"), ("/boot", false));

        let (signed, _) = append_vb1_signature(&payload, &cfg, None, None).unwrap();
        let tail = &signed[payload.len()..];

        // Walk top-level AndroidVerifiedBootSignature SEQUENCE and verify exact ASN.1 tags.
        let (TAG_SEQUENCE, top_body, trailing) = read_der_tlv(tail).unwrap() else {
            panic!("expected top-level SEQUENCE");
        };
        assert!(trailing.is_empty());
        let (TAG_INTEGER, ver_bytes, rest) = read_der_tlv(top_body).unwrap() else {
            panic!("expected formatVersion INTEGER");
        };
        assert_eq!(parse_der_u64(ver_bytes).unwrap(), 1);

        // Certificate must be the built-in AOSP verity.x509.pem DER.
        let (TAG_SEQUENCE, _, rest_after_cert) = read_der_tlv(rest).unwrap() else {
            panic!("expected certificate SEQUENCE");
        };
        let cert_der = &rest[..rest.len() - rest_after_cert.len()];
        let expected_verity_cert = decode_pem_block(DEFAULT_VERITY_CERT_PEM).unwrap();
        assert_eq!(cert_der, expected_verity_cert.as_slice());

        // AlgorithmIdentifier must omit NULL parameter (13 bytes, matching AOSP BootSignature.java).
        let (TAG_SEQUENCE, _, rest_after_alg) = read_der_tlv(rest_after_cert).unwrap() else {
            panic!("expected algorithmIdentifier SEQUENCE");
        };
        let alg_der = &rest_after_cert[..rest_after_cert.len() - rest_after_alg.len()];
        assert_eq!(alg_der, ALG_SHA256_RSA_NO_PARAMS_DER);

        // AuthenticatedAttributes.target must be PrintableString (0x13), not UTF8String (0x0C).
        let (TAG_SEQUENCE, attr_body, _) = read_der_tlv(rest_after_alg).unwrap() else {
            panic!("expected authenticatedAttributes SEQUENCE");
        };
        let (tgt_tag, tgt_bytes, _) = read_der_tlv(attr_body).unwrap();
        assert_eq!(tgt_tag, TAG_PRINTABLE_STRING);
        assert_eq!(tgt_bytes, b"/boot");

        // Passing the same key as raw PKCS#8 DER (.pk8) via --key must produce identical output.
        let tmp = tempfile::tempdir().unwrap();
        let pk8_path = tmp.path().join("verity.pk8");
        let priv_key = RsaPrivateKey::from_pkcs8_pem(DEFAULT_VERITY_KEY_PEM).unwrap();
        fs::write(&pk8_path, priv_key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
        let (signed_pk8, _) =
            append_vb1_signature(&payload, &cfg, None, Some(&pk8_path)).unwrap();
        assert_eq!(signed_pk8, signed);

        let info = inspect_vb1_signature(&signed, payload.len())
            .unwrap()
            .unwrap();
        assert_eq!(info.signature_valid, Some(true));
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/183:
    /// Auto VB 1.0 signing applies only to nonzero Android versions <= 7.x.
    #[test]
    fn issue_183_should_auto_sign_for_os_version_rules() {
        assert!(!should_auto_sign_for_os_version(None));
        assert!(!should_auto_sign_for_os_version(Some("0.0.0")));
        assert!(should_auto_sign_for_os_version(Some("5.0.0")));
        assert!(should_auto_sign_for_os_version(Some("6.0.1")));
        assert!(should_auto_sign_for_os_version(Some("7.0.0")));
        assert!(should_auto_sign_for_os_version(Some("7.1.1")));
        assert!(!should_auto_sign_for_os_version(Some("8.0.0")));
        assert!(!should_auto_sign_for_os_version(Some("14.0.0")));
    }
}
