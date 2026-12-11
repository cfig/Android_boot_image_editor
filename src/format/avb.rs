use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::{PublicKeyParts, SignatureScheme};
use rsa::{BigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::error::{AmgError, Result};
use crate::format::avb_keys::{DEFAULT_TESTKEY_RSA2048_PEM, DEFAULT_TESTKEY_RSA4096_PEM};

pub const AVB_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";
pub const AVB_VBMETA_HEADER_SIZE: usize = 256;
pub const AVB_FOOTER_SIZE: usize = 64;
pub const AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED: u32 = 1 << 0;
pub const AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED: u32 = 1 << 1;

const AVB_DESCRIPTOR_TAG_PROPERTY: u64 = 0;
const AVB_DESCRIPTOR_TAG_HASHTREE: u64 = 1;
const AVB_DESCRIPTOR_TAG_HASH: u64 = 2;
const AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE: u64 = 3;
const AVB_DESCRIPTOR_TAG_CHAIN_PARTITION: u64 = 4;

const AVB_RELEASE_STRING: &str = "amg 0.2.0";

/// AVB 2.0 signature algorithm types (`AvbAlgorithmType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AvbAlgorithmType {
    None,
    Sha256Rsa2048,
    Sha256Rsa4096,
    Sha256Rsa8192,
    Sha512Rsa2048,
    Sha512Rsa4096,
    Sha512Rsa8192,
}

impl AvbAlgorithmType {
    pub fn from_u32(v: u32) -> Result<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Sha256Rsa2048),
            2 => Ok(Self::Sha256Rsa4096),
            3 => Ok(Self::Sha256Rsa8192),
            4 => Ok(Self::Sha512Rsa2048),
            5 => Ok(Self::Sha512Rsa4096),
            6 => Ok(Self::Sha512Rsa8192),
            other => Err(AmgError::Avb(format!(
                "unsupported AVB algorithm type: {other}"
            ))),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Sha256Rsa2048 => 1,
            Self::Sha256Rsa4096 => 2,
            Self::Sha256Rsa8192 => 3,
            Self::Sha512Rsa2048 => 4,
            Self::Sha512Rsa4096 => 5,
            Self::Sha512Rsa8192 => 6,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Sha256Rsa2048 => "SHA256_RSA2048",
            Self::Sha256Rsa4096 => "SHA256_RSA4096",
            Self::Sha256Rsa8192 => "SHA256_RSA8192",
            Self::Sha512Rsa2048 => "SHA512_RSA2048",
            Self::Sha512Rsa4096 => "SHA512_RSA4096",
            Self::Sha512Rsa8192 => "SHA512_RSA8192",
        }
    }

    pub fn is_sha512(self) -> bool {
        matches!(
            self,
            Self::Sha512Rsa2048 | Self::Sha512Rsa4096 | Self::Sha512Rsa8192
        )
    }

    pub fn key_bits(self) -> usize {
        match self {
            Self::None => 0,
            Self::Sha256Rsa2048 | Self::Sha512Rsa2048 => 2048,
            Self::Sha256Rsa4096 | Self::Sha512Rsa4096 => 4096,
            Self::Sha256Rsa8192 | Self::Sha512Rsa8192 => 8192,
        }
    }

    pub fn with_key_bits(self, bits: usize) -> Result<Self> {
        let sha512 = self.is_sha512();
        match (sha512, bits) {
            (false, 2048) => Ok(Self::Sha256Rsa2048),
            (false, 4096) => Ok(Self::Sha256Rsa4096),
            (false, 8192) => Ok(Self::Sha256Rsa8192),
            (true, 2048) => Ok(Self::Sha512Rsa2048),
            (true, 4096) => Ok(Self::Sha512Rsa4096),
            (true, 8192) => Ok(Self::Sha512Rsa8192),
            _ => Err(AmgError::Avb(format!(
                "unsupported RSA key size for AVB: {bits} bits (expected 2048, 4096, or 8192)"
            ))),
        }
    }
}

/// 64-byte `AvbFooter` located at the very end of signed partition images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbFooter {
    pub version_major: u32,
    pub version_minor: u32,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

impl AvbFooter {
    /// Detect and parse an `AvbFooter` from the trailing 64 bytes of `image_data`.
    pub fn parse_from_image(image_data: &[u8]) -> Option<Result<Self>> {
        if image_data.len() < AVB_FOOTER_SIZE {
            return None;
        }
        let footer = &image_data[image_data.len() - AVB_FOOTER_SIZE..];
        if &footer[0..4] != AVB_FOOTER_MAGIC {
            return None;
        }

        let version_major = read_u32_be(footer, 4);
        let version_minor = read_u32_be(footer, 8);
        let original_image_size = read_u64_be(footer, 12);
        let vbmeta_offset = read_u64_be(footer, 20);
        let vbmeta_size = read_u64_be(footer, 28);

        let end = match vbmeta_offset.checked_add(vbmeta_size) {
            Some(e) => e as usize,
            None => return Some(Err(AmgError::Avb("AVB footer vbmeta offset overflow".into()))),
        };
        if end > image_data.len() - AVB_FOOTER_SIZE {
            return Some(Err(AmgError::Avb(format!(
                "AVB footer vbmeta range ({vbmeta_offset}..{end}) out of bounds"
            ))));
        }

        Some(Ok(Self {
            version_major,
            version_minor,
            original_image_size,
            vbmeta_offset,
            vbmeta_size,
        }))
    }

    pub fn to_bytes(&self) -> [u8; AVB_FOOTER_SIZE] {
        let mut buf = [0u8; AVB_FOOTER_SIZE];
        buf[0..4].copy_from_slice(AVB_FOOTER_MAGIC);
        write_u32_be(&mut buf, 4, self.version_major);
        write_u32_be(&mut buf, 8, self.version_minor);
        write_u64_be(&mut buf, 12, self.original_image_size);
        write_u64_be(&mut buf, 20, self.vbmeta_offset);
        write_u64_be(&mut buf, 28, self.vbmeta_size);
        buf
    }
}

/// Parsed `AvbHashDescriptor` (tag = 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbHashDescriptor {
    pub image_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
    pub flags: u32,
}

impl AvbHashDescriptor {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let alg_bytes = self.hash_algorithm.as_bytes();
        if alg_bytes.len() > 32 {
            return Err(AmgError::Avb(format!(
                "hash_algorithm '{}' exceeds 32 bytes",
                self.hash_algorithm
            )));
        }
        let part_bytes = self.partition_name.as_bytes();
        let body_len = 116 + part_bytes.len() + self.salt.len() + self.digest.len();
        let num_bytes_following = align8(body_len);
        let mut out = vec![0u8; 16 + num_bytes_following];

        write_u64_be(&mut out, 0, AVB_DESCRIPTOR_TAG_HASH);
        write_u64_be(&mut out, 8, num_bytes_following as u64);
        write_u64_be(&mut out, 16, self.image_size);
        out[24..24 + alg_bytes.len()].copy_from_slice(alg_bytes);
        write_u32_be(&mut out, 56, part_bytes.len() as u32);
        write_u32_be(&mut out, 60, self.salt.len() as u32);
        write_u32_be(&mut out, 64, self.digest.len() as u32);
        write_u32_be(&mut out, 68, self.flags);
        // bytes 72..132 reserved zeroes

        let mut pos = 132;
        out[pos..pos + part_bytes.len()].copy_from_slice(part_bytes);
        pos += part_bytes.len();
        out[pos..pos + self.salt.len()].copy_from_slice(&self.salt);
        pos += self.salt.len();
        out[pos..pos + self.digest.len()].copy_from_slice(&self.digest);

        Ok(out)
    }
}

/// AVB 2.0 descriptor entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvbDescriptor {
    Hash(AvbHashDescriptor),
    Property {
        key: String,
        value: String,
        raw: Vec<u8>,
    },
    Hashtree {
        partition_name: String,
        hash_algorithm: String,
        image_size: u64,
        root_digest: Vec<u8>,
        raw: Vec<u8>,
    },
    KernelCmdline {
        flags: u32,
        cmdline: String,
        raw: Vec<u8>,
    },
    ChainPartition {
        rollback_index_location: u32,
        partition_name: String,
        raw: Vec<u8>,
    },
    Unknown {
        tag: u64,
        raw: Vec<u8>,
    },
}

impl AvbDescriptor {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::Hash(h) => h.to_bytes(),
            Self::Property { raw, .. }
            | Self::Hashtree { raw, .. }
            | Self::KernelCmdline { raw, .. }
            | Self::ChainPartition { raw, .. }
            | Self::Unknown { raw, .. } => Ok(raw.clone()),
        }
    }
}

/// Parsed AVB 2.0 VBMeta image (standalone `vbmeta.img` or embedded in a footer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VbmetaImage {
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub algorithm: AvbAlgorithmType,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: String,
    pub descriptors: Vec<AvbDescriptor>,
    pub public_key: Vec<u8>,
    pub public_key_metadata: Vec<u8>,
    pub hash: Vec<u8>,
    pub signature: Vec<u8>,
    pub signature_valid: Option<bool>,
    pub original_size: u64,
}

const KNOWN_KEYS_JSON: &str = include_str!("../../assets/known_keys.json");

#[derive(Debug, Clone, Deserialize)]
struct KnownKeyEntry {
    device: String,
    manufacturer: String,
    #[allow(dead_code)]
    algorithm: String,
    sha1: String,
}

fn known_keys_db() -> &'static [KnownKeyEntry] {
    static DB: OnceLock<Vec<KnownKeyEntry>> = OnceLock::new();
    DB.get_or_init(|| serde_json::from_str(KNOWN_KEYS_JSON).unwrap_or_default())
}

fn builtin_key_sha1s() -> &'static [(String, &'static str)] {
    static BUILTINS: OnceLock<Vec<(String, &'static str)>> = OnceLock::new();
    BUILTINS.get_or_init(|| {
        let mut out = Vec::new();
        for (pem, name) in [
            (DEFAULT_TESTKEY_RSA2048_PEM, "AOSP testkey_rsa2048"),
            (DEFAULT_TESTKEY_RSA4096_PEM, "AOSP testkey_rsa4096"),
        ] {
            if let Ok(key) = load_private_key_pem(pem) {
                if let Ok(pk) = encode_avb_public_key(&key.to_public_key()) {
                    out.push((hex::encode(Sha1::digest(&pk)), name));
                }
            }
        }
        out
    })
}

/// Identified signing key classification for an AVB VBMeta block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeyInfo {
    /// Human-readable description (e.g. `AOSP testkey_rsa4096 (built-in dev key)`,
    /// `known release key: 'Pixel 7' by Google`, `unknown private release key`, or `unsigned (NONE)`).
    pub label: String,
    /// SHA-1 hex of the AVB-encoded public key (`None` if unsigned).
    pub sha1: Option<String>,
    /// `true` if this key is one of our built-in AOSP test keys (we have the private key!).
    pub is_builtin: bool,
    /// `true` if this key matched either a built-in test key or an entry in `assets/known_keys.json`.
    pub is_known: bool,
}

impl SigningKeyInfo {
    pub fn display_summary(&self) -> String {
        match &self.sha1 {
            Some(sha1) => format!("{} (sha1: {})", self.label, &sha1[..sha1.len().min(12)]),
            None => self.label.clone(),
        }
    }
}

/// Identify the signing key of an AVB VBMeta block against built-in AOSP test keys
/// and the embedded `assets/known_keys.json` database.
pub fn identify_signing_key(algorithm: AvbAlgorithmType, public_key: &[u8]) -> SigningKeyInfo {
    if algorithm == AvbAlgorithmType::None || public_key.is_empty() {
        return SigningKeyInfo {
            label: "unsigned (NONE)".to_string(),
            sha1: None,
            is_builtin: false,
            is_known: true,
        };
    }

    let sha1 = hex::encode(Sha1::digest(public_key));

    for (builtin_sha1, name) in builtin_key_sha1s() {
        if builtin_sha1 == &sha1 {
            return SigningKeyInfo {
                label: format!("{name} (built-in dev key)"),
                sha1: Some(sha1),
                is_builtin: true,
                is_known: true,
            };
        }
    }

    if let Some(entry) = known_keys_db()
        .iter()
        .find(|k| k.sha1.eq_ignore_ascii_case(&sha1))
    {
        return SigningKeyInfo {
            label: format!(
                "known release key: '{}' by {}",
                entry.device, entry.manufacturer
            ),
            sha1: Some(sha1),
            is_builtin: false,
            is_known: true,
        };
    }

    SigningKeyInfo {
        label: "unknown private release key".to_string(),
        sha1: Some(sha1),
        is_builtin: false,
        is_known: false,
    }
}

/// Describe the effective signing key that `build_and_sign` will use, and return
/// whether its public key SHA-1 matches `original_pubkey_sha1`.
pub fn describe_signing_key_match(
    algorithm: AvbAlgorithmType,
    original_pubkey_sha1: Option<&str>,
    key_path: Option<&Path>,
) -> Result<(String, bool)> {
    let (effective_alg, priv_key_opt) = resolve_signing_key(algorithm, key_path)?;
    let Some(priv_key) = priv_key_opt else {
        return Ok(("unsigned (NONE)".to_string(), true));
    };

    let pk = encode_avb_public_key(&priv_key.to_public_key())?;
    let new_sha1 = hex::encode(Sha1::digest(&pk));
    let new_label = match key_path {
        Some(p) => format!("custom key '{}' ({})", p.display(), effective_alg.as_str()),
        None => identify_signing_key(effective_alg, &pk).display_summary(),
    };

    let matches_original =
        original_pubkey_sha1.is_none_or(|orig_sha1| orig_sha1.eq_ignore_ascii_case(&new_sha1));

    Ok((new_label, matches_original))
}

/// Describe the effective signing key for an `AvbFooterConfig`.
pub fn describe_pack_signing_key(
    cfg: &AvbFooterConfig,
    key_path: Option<&Path>,
) -> Result<(String, bool)> {
    describe_signing_key_match(
        cfg.algorithm,
        cfg.original
            .as_ref()
            .and_then(|o| o.public_key_sha1.as_deref()),
        key_path,
    )
}

/// Serializable descriptor entry stored inside `VbmetaManifest` (`amg.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VbmetaDescriptorManifest {
    Hash {
        partition_name: String,
        image_size: u64,
        hash_algorithm: String,
        salt_hex: String,
        digest_hex: String,
        #[serde(default)]
        flags: u32,
    },
    Property {
        key: String,
        value: String,
    },
    Hashtree {
        partition_name: String,
        image_size: u64,
        hash_algorithm: String,
        root_digest_hex: String,
        raw_hex: String,
    },
    ChainPartition {
        partition_name: String,
        rollback_index_location: u32,
        raw_hex: String,
    },
    KernelCmdline {
        flags: u32,
        cmdline: String,
        raw_hex: String,
    },
    Unknown {
        tag: u64,
        raw_hex: String,
    },
}

/// Serializable standalone `vbmeta.img` manifest stored in `amg.json` during `amg unpack`,
/// allowing `amg pack` to rebuild and re-sign `vbmeta.img` cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VbmetaManifest {
    pub source_name: String,
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub algorithm: AvbAlgorithmType,
    pub rollback_index: u64,
    #[serde(default)]
    pub rollback_index_location: u32,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_string: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key_metadata_hex: String,
    pub descriptors: Vec<VbmetaDescriptorManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_signing_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_public_key_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_signature_valid: Option<bool>,
    pub original_size: u64,
}

/// Read-only diagnostic snapshot of the original image's AVB footer/signature
/// (preserved in `amg.json` for inspection; recomputed fresh during `amg pack`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvbOriginalDiagnostics {
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    pub public_key_size: usize,
    pub signature_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<String>,
}

/// Serialize/deserialize `Vec<(String, String)>` as a JSON object while preserving
/// the exact original AVB property descriptor order.
mod ordered_props {
    use serde::de::{MapAccess, Visitor};
    use serde::ser::SerializeMap;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(props: &[(String, String)], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(props.len()))?;
        for (k, v) in props {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<(String, String)>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PropsVisitor;

        impl<'de> Visitor<'de> for PropsVisitor {
            type Value = Vec<(String, String)>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a map of AVB property key/value strings")
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut out = Vec::with_capacity(access.size_hint().unwrap_or(0));
                while let Some((k, v)) = access.next_entry()? {
                    out.push((k, v));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(PropsVisitor)
    }
}

/// Serializable AVB footer configuration stored in `amg.json` during `amg unpack`
/// so `amg pack` automatically re-signs with matching AVB parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvbFooterConfig {
    pub partition_name: String,
    pub partition_size: u64,
    pub algorithm: AvbAlgorithmType,
    pub hash_algorithm: String,
    pub salt_hex: String,
    pub rollback_index: u64,
    #[serde(default)]
    pub rollback_index_location: u32,
    pub flags: u32,
    #[serde(default)]
    pub hash_flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_string: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "ordered_props")]
    pub props: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_extra_descriptors_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original: Option<AvbOriginalDiagnostics>,
}

/// Read-only AVB footer summary embedded inside `boot` / `vendor_boot` inspect output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AvbFooterInspectInfo {
    pub algorithm: &'static str,
    pub partition_name: Option<String>,
    pub hash_algorithm: Option<String>,
    pub original_image_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    pub signing_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_sha1: Option<String>,
}

/// Read-only descriptor summary for `amg inspect vbmeta.img`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AvbDescriptorInspectInfo {
    Hash {
        partition_name: String,
        image_size: u64,
        hash_algorithm: String,
        salt: String,
        digest: String,
        flags: u32,
    },
    Hashtree {
        partition_name: String,
        image_size: u64,
        hash_algorithm: String,
        root_digest: String,
    },
    ChainPartition {
        partition_name: String,
        rollback_index_location: u32,
    },
    Property {
        key: String,
        value: String,
    },
    KernelCmdline {
        flags: u32,
        cmdline: String,
    },
    Unknown {
        tag: u64,
        size: usize,
    },
}

/// Read-only inspection report for `amg inspect vbmeta.img [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VbmetaInspectInfo {
    pub image_type: &'static str,
    pub avb_version: String,
    pub file_size: u64,
    pub algorithm: &'static str,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub flags: u32,
    pub verification_disabled: bool,
    pub hashtree_disabled: bool,
    pub release_string: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_valid: Option<bool>,
    pub signing_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_sha1: Option<String>,
    pub descriptors: Vec<AvbDescriptorInspectInfo>,
}

/// Return the exact serialized byte length (`256 + auth_block_size + aux_block_size`)
/// of an `AVB0` VBMeta blob at the start of `data`, if valid and in bounds.
pub fn vbmeta_total_len(data: &[u8]) -> Option<usize> {
    if data.len() < AVB_VBMETA_HEADER_SIZE || &data[0..4] != AVB_MAGIC {
        return None;
    }
    let auth_block_size = read_u64_be(data, 12) as usize;
    let aux_block_size = read_u64_be(data, 20) as usize;
    let total = AVB_VBMETA_HEADER_SIZE
        .checked_add(auth_block_size)?
        .checked_add(aux_block_size)?;
    (total <= data.len()).then_some(total)
}

impl VbmetaImage {
    /// Parse an AVB 2.0 VBMeta blob (`AVB0`).
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < AVB_VBMETA_HEADER_SIZE || &data[0..4] != AVB_MAGIC {
            return Err(AmgError::Avb("missing AVB0 vbmeta magic".to_string()));
        }

        let required_libavb_version_major = read_u32_be(data, 4);
        let required_libavb_version_minor = read_u32_be(data, 8);
        let auth_block_size = read_u64_be(data, 12) as usize;
        let aux_block_size = read_u64_be(data, 20) as usize;
        let algorithm = AvbAlgorithmType::from_u32(read_u32_be(data, 28))?;

        let hash_offset = read_u64_be(data, 32) as usize;
        let hash_size = read_u64_be(data, 40) as usize;
        let sig_offset = read_u64_be(data, 48) as usize;
        let sig_size = read_u64_be(data, 56) as usize;

        let pk_offset = read_u64_be(data, 64) as usize;
        let pk_size = read_u64_be(data, 72) as usize;
        let pk_meta_offset = read_u64_be(data, 80) as usize;
        let pk_meta_size = read_u64_be(data, 88) as usize;
        let desc_offset = read_u64_be(data, 96) as usize;
        let desc_size = read_u64_be(data, 104) as usize;

        let rollback_index = read_u64_be(data, 112);
        let flags = read_u32_be(data, 120);
        let rollback_index_location = read_u32_be(data, 124);
        let release_string = read_cstr(&data[128..176]);

        let auth_start = AVB_VBMETA_HEADER_SIZE;
        let aux_start = auth_start
            .checked_add(auth_block_size)
            .ok_or_else(|| AmgError::Avb("auth_block_size overflow".into()))?;
        let total_vbmeta = aux_start
            .checked_add(aux_block_size)
            .ok_or_else(|| AmgError::Avb("aux_block_size overflow".into()))?;
        if total_vbmeta > data.len() {
            return Err(AmgError::Avb(format!(
                "truncated vbmeta: need {total_vbmeta} bytes, got {}",
                data.len()
            )));
        }

        let auth_block = &data[auth_start..aux_start];
        let aux_block = &data[aux_start..total_vbmeta];

        let hash = slice_checked(auth_block, hash_offset, hash_size, "hash")?.to_vec();
        let signature = slice_checked(auth_block, sig_offset, sig_size, "signature")?.to_vec();
        let public_key = slice_checked(aux_block, pk_offset, pk_size, "public_key")?.to_vec();
        let public_key_metadata =
            slice_checked(aux_block, pk_meta_offset, pk_meta_size, "public_key_metadata")?.to_vec();
        let desc_bytes = slice_checked(aux_block, desc_offset, desc_size, "descriptors")?;
        let descriptors = parse_descriptors(desc_bytes)?;

        let signature_valid = verify_vbmeta_signature(
            algorithm,
            &data[0..AVB_VBMETA_HEADER_SIZE],
            aux_block,
            &hash,
            &signature,
            &public_key,
        );

        Ok(Self {
            required_libavb_version_major,
            required_libavb_version_minor,
            algorithm,
            rollback_index,
            flags,
            rollback_index_location,
            release_string,
            descriptors,
            public_key,
            public_key_metadata,
            hash,
            signature,
            signature_valid,
            original_size: data.len() as u64,
        })
    }

    /// Build and sign this VBMeta image into valid AVB 2.0 binary format.
    pub fn build_and_sign(&self, key_path: Option<&Path>) -> Result<Vec<u8>> {
        let mut desc_bytes = Vec::new();
        for d in &self.descriptors {
            desc_bytes.extend_from_slice(&d.to_bytes()?);
        }

        let (effective_alg, priv_key_opt) = resolve_signing_key(self.algorithm, key_path)?;

        let (public_key_bytes, hash_size, sig_size) = match (&priv_key_opt, effective_alg) {
            (Some(key), alg) => {
                let pk = encode_avb_public_key(&key.to_public_key())?;
                let h_len = if alg.is_sha512() { 64 } else { 32 };
                let s_len = alg.key_bits() / 8;
                (pk, h_len, s_len)
            }
            (None, _) => (Vec::new(), 0usize, 0usize),
        };

        let descriptors_offset = 0usize;
        let descriptors_size = desc_bytes.len();
        let public_key_offset = descriptors_size;
        let public_key_size = public_key_bytes.len();
        let public_key_metadata_offset = public_key_offset + public_key_size;
        let public_key_metadata_size = self.public_key_metadata.len();

        let aux_raw_len = public_key_metadata_offset + public_key_metadata_size;
        let aux_block_size = align64(aux_raw_len);
        let mut aux_block = vec![0u8; aux_block_size];
        aux_block[descriptors_offset..descriptors_offset + descriptors_size]
            .copy_from_slice(&desc_bytes);
        aux_block[public_key_offset..public_key_offset + public_key_size]
            .copy_from_slice(&public_key_bytes);
        aux_block[public_key_metadata_offset
            ..public_key_metadata_offset + public_key_metadata_size]
            .copy_from_slice(&self.public_key_metadata);

        let hash_offset = 0usize;
        let signature_offset = hash_size;
        let auth_block_size = align64(hash_size + sig_size);

        let mut header = [0u8; AVB_VBMETA_HEADER_SIZE];
        header[0..4].copy_from_slice(AVB_MAGIC);
        write_u32_be(&mut header, 4, self.required_libavb_version_major.max(1));
        write_u32_be(&mut header, 8, self.required_libavb_version_minor);
        write_u64_be(&mut header, 12, auth_block_size as u64);
        write_u64_be(&mut header, 20, aux_block_size as u64);
        write_u32_be(&mut header, 28, effective_alg.to_u32());
        write_u64_be(&mut header, 32, hash_offset as u64);
        write_u64_be(&mut header, 40, hash_size as u64);
        write_u64_be(&mut header, 48, signature_offset as u64);
        write_u64_be(&mut header, 56, sig_size as u64);
        write_u64_be(&mut header, 64, public_key_offset as u64);
        write_u64_be(&mut header, 72, public_key_size as u64);
        write_u64_be(&mut header, 80, public_key_metadata_offset as u64);
        write_u64_be(&mut header, 88, public_key_metadata_size as u64);
        write_u64_be(&mut header, 96, descriptors_offset as u64);
        write_u64_be(&mut header, 104, descriptors_size as u64);
        write_u64_be(&mut header, 112, self.rollback_index);
        write_u32_be(&mut header, 120, self.flags);
        write_u32_be(&mut header, 124, self.rollback_index_location);

        let rel = if self.release_string.is_empty() {
            AVB_RELEASE_STRING
        } else {
            &self.release_string
        };
        let rel_bytes = rel.as_bytes();
        let rel_len = rel_bytes.len().min(47);
        header[128..128 + rel_len].copy_from_slice(&rel_bytes[..rel_len]);

        let mut auth_block = vec![0u8; auth_block_size];
        if let Some(key) = priv_key_opt {
            let (digest, sig) = if effective_alg.is_sha512() {
                let mut h = Sha512::new();
                h.update(header);
                h.update(&aux_block);
                let d = h.finalize().to_vec();
                let s = key
                    .sign(Pkcs1v15Sign::new::<Sha512>(), &d)
                    .map_err(|e| AmgError::Avb(format!("RSA-SHA512 sign failed: {e}")))?;
                (d, s)
            } else {
                let mut h = Sha256::new();
                h.update(header);
                h.update(&aux_block);
                let d = h.finalize().to_vec();
                let s = key
                    .sign(Pkcs1v15Sign::new::<Sha256>(), &d)
                    .map_err(|e| AmgError::Avb(format!("RSA-SHA256 sign failed: {e}")))?;
                (d, s)
            };
            auth_block[hash_offset..hash_offset + digest.len()].copy_from_slice(&digest);
            auth_block[signature_offset..signature_offset + sig.len()].copy_from_slice(&sig);
        }

        let mut out = Vec::with_capacity(AVB_VBMETA_HEADER_SIZE + auth_block_size + aux_block_size);
        out.extend_from_slice(&header);
        out.extend_from_slice(&auth_block);
        out.extend_from_slice(&aux_block);
        Ok(out)
    }

    /// Build a read-only inspection summary for `amg inspect vbmeta.img`.
    pub fn inspect_info(&self) -> VbmetaInspectInfo {
        let descriptors = self
            .descriptors
            .iter()
            .map(|d| match d {
                AvbDescriptor::Hash(h) => AvbDescriptorInspectInfo::Hash {
                    partition_name: h.partition_name.clone(),
                    image_size: h.image_size,
                    hash_algorithm: h.hash_algorithm.clone(),
                    salt: hex::encode(&h.salt),
                    digest: hex::encode(&h.digest),
                    flags: h.flags,
                },
                AvbDescriptor::Hashtree {
                    partition_name,
                    hash_algorithm,
                    image_size,
                    root_digest,
                    ..
                } => AvbDescriptorInspectInfo::Hashtree {
                    partition_name: partition_name.clone(),
                    image_size: *image_size,
                    hash_algorithm: hash_algorithm.clone(),
                    root_digest: hex::encode(root_digest),
                },
                AvbDescriptor::ChainPartition {
                    rollback_index_location,
                    partition_name,
                    ..
                } => AvbDescriptorInspectInfo::ChainPartition {
                    partition_name: partition_name.clone(),
                    rollback_index_location: *rollback_index_location,
                },
                AvbDescriptor::Property { key, value, .. } => AvbDescriptorInspectInfo::Property {
                    key: key.clone(),
                    value: value.clone(),
                },
                AvbDescriptor::KernelCmdline { flags, cmdline, .. } => {
                    AvbDescriptorInspectInfo::KernelCmdline {
                        flags: *flags,
                        cmdline: cmdline.clone(),
                    }
                }
                AvbDescriptor::Unknown { tag, raw } => AvbDescriptorInspectInfo::Unknown {
                    tag: *tag,
                    size: raw.len(),
                },
            })
            .collect();

        let key_info = identify_signing_key(self.algorithm, &self.public_key);

        VbmetaInspectInfo {
            image_type: "vbmeta",
            avb_version: format!(
                "{}.{}",
                self.required_libavb_version_major, self.required_libavb_version_minor
            ),
            file_size: self.original_size,
            algorithm: self.algorithm.as_str(),
            rollback_index: self.rollback_index,
            rollback_index_location: self.rollback_index_location,
            flags: self.flags,
            verification_disabled: (self.flags & AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED) != 0,
            hashtree_disabled: (self.flags & AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED) != 0,
            release_string: self.release_string.clone(),
            signature_valid: self.signature_valid,
            signing_key: key_info.label,
            public_key_sha1: key_info.sha1,
            descriptors,
        }
    }

    /// Convert this parsed `VbmetaImage` into a serializable `VbmetaManifest` for `amg.json`.
    pub fn to_manifest(&self, source_name: &str) -> Result<VbmetaManifest> {
        let mut descriptors = Vec::with_capacity(self.descriptors.len());
        for d in &self.descriptors {
            let entry = match d {
                AvbDescriptor::Hash(h) => VbmetaDescriptorManifest::Hash {
                    partition_name: h.partition_name.clone(),
                    image_size: h.image_size,
                    hash_algorithm: h.hash_algorithm.clone(),
                    salt_hex: hex::encode(&h.salt),
                    digest_hex: hex::encode(&h.digest),
                    flags: h.flags,
                },
                AvbDescriptor::Property { key, value, .. } => VbmetaDescriptorManifest::Property {
                    key: key.clone(),
                    value: value.clone(),
                },
                AvbDescriptor::Hashtree {
                    partition_name,
                    hash_algorithm,
                    image_size,
                    root_digest,
                    raw,
                } => VbmetaDescriptorManifest::Hashtree {
                    partition_name: partition_name.clone(),
                    image_size: *image_size,
                    hash_algorithm: hash_algorithm.clone(),
                    root_digest_hex: hex::encode(root_digest),
                    raw_hex: hex::encode(raw),
                },
                AvbDescriptor::ChainPartition {
                    rollback_index_location,
                    partition_name,
                    raw,
                } => VbmetaDescriptorManifest::ChainPartition {
                    partition_name: partition_name.clone(),
                    rollback_index_location: *rollback_index_location,
                    raw_hex: hex::encode(raw),
                },
                AvbDescriptor::KernelCmdline {
                    flags,
                    cmdline,
                    raw,
                } => VbmetaDescriptorManifest::KernelCmdline {
                    flags: *flags,
                    cmdline: cmdline.clone(),
                    raw_hex: hex::encode(raw),
                },
                AvbDescriptor::Unknown { tag, raw } => VbmetaDescriptorManifest::Unknown {
                    tag: *tag,
                    raw_hex: hex::encode(raw),
                },
            };
            descriptors.push(entry);
        }

        let key_info = identify_signing_key(self.algorithm, &self.public_key);
        Ok(VbmetaManifest {
            source_name: source_name.to_string(),
            required_libavb_version_major: self.required_libavb_version_major,
            required_libavb_version_minor: self.required_libavb_version_minor,
            algorithm: self.algorithm,
            rollback_index: self.rollback_index,
            rollback_index_location: self.rollback_index_location,
            flags: self.flags,
            release_string: self.release_string.clone(),
            public_key_metadata_hex: hex::encode(&self.public_key_metadata),
            descriptors,
            original_signing_key: Some(key_info.label),
            original_public_key_sha1: key_info.sha1,
            original_signature_valid: self.signature_valid,
            original_size: self.original_size,
        })
    }

    /// Reconstruct a `VbmetaImage` from an unpacked `VbmetaManifest` (`amg.json`).
    pub fn from_manifest(m: &VbmetaManifest) -> Result<Self> {
        let mut descriptors = Vec::with_capacity(m.descriptors.len());
        for d in &m.descriptors {
            match d {
                VbmetaDescriptorManifest::Hash {
                    partition_name,
                    image_size,
                    hash_algorithm,
                    salt_hex,
                    digest_hex,
                    flags,
                } => {
                    let salt = hex::decode(salt_hex)
                        .map_err(|e| AmgError::Avb(format!("invalid hash salt_hex: {e}")))?;
                    let digest = hex::decode(digest_hex)
                        .map_err(|e| AmgError::Avb(format!("invalid hash digest_hex: {e}")))?;
                    descriptors.push(AvbDescriptor::Hash(AvbHashDescriptor {
                        image_size: *image_size,
                        hash_algorithm: hash_algorithm.clone(),
                        partition_name: partition_name.clone(),
                        salt,
                        digest,
                        flags: *flags,
                    }));
                }
                VbmetaDescriptorManifest::Property { key, value } => {
                    let raw = encode_property_descriptor(key, value)?;
                    descriptors.push(AvbDescriptor::Property {
                        key: key.clone(),
                        value: value.clone(),
                        raw,
                    });
                }
                VbmetaDescriptorManifest::Hashtree { raw_hex, .. }
                | VbmetaDescriptorManifest::ChainPartition { raw_hex, .. }
                | VbmetaDescriptorManifest::KernelCmdline { raw_hex, .. }
                | VbmetaDescriptorManifest::Unknown { raw_hex, .. } => {
                    let raw = hex::decode(raw_hex)
                        .map_err(|e| AmgError::Avb(format!("invalid descriptor raw_hex: {e}")))?;
                    descriptors.extend(parse_descriptors(&raw)?);
                }
            }
        }

        let public_key_metadata = if m.public_key_metadata_hex.is_empty() {
            Vec::new()
        } else {
            hex::decode(&m.public_key_metadata_hex)
                .map_err(|e| AmgError::Avb(format!("invalid public_key_metadata_hex: {e}")))?
        };

        Ok(Self {
            required_libavb_version_major: m.required_libavb_version_major,
            required_libavb_version_minor: m.required_libavb_version_minor,
            algorithm: m.algorithm,
            rollback_index: m.rollback_index,
            flags: m.flags,
            rollback_index_location: m.rollback_index_location,
            release_string: m.release_string.clone(),
            descriptors,
            public_key: Vec::new(),
            public_key_metadata,
            hash: Vec::new(),
            signature: Vec::new(),
            signature_valid: None,
            original_size: m.original_size,
        })
    }
}

/// Inspect an optional AVB footer attached to a `boot`/`init_boot`/`vendor_boot` image.
pub fn inspect_avb_footer(image_data: &[u8]) -> Result<Option<AvbFooterInspectInfo>> {
    let Some(footer_res) = AvbFooter::parse_from_image(image_data) else {
        return Ok(None);
    };
    let footer = footer_res?;
    let vb_start = footer.vbmeta_offset as usize;
    let vb_end = vb_start + footer.vbmeta_size as usize;
    let vb = VbmetaImage::parse(&image_data[vb_start..vb_end])?;

    let (partition_name, hash_algorithm) = vb
        .descriptors
        .iter()
        .find_map(|d| match d {
            AvbDescriptor::Hash(h) => Some((
                Some(h.partition_name.clone()),
                Some(h.hash_algorithm.clone()),
            )),
            _ => None,
        })
        .unwrap_or((None, None));

    let key_info = identify_signing_key(vb.algorithm, &vb.public_key);

    Ok(Some(AvbFooterInspectInfo {
        algorithm: vb.algorithm.as_str(),
        partition_name,
        hash_algorithm,
        original_image_size: footer.original_image_size,
        vbmeta_offset: footer.vbmeta_offset,
        vbmeta_size: footer.vbmeta_size,
        rollback_index: vb.rollback_index,
        flags: vb.flags,
        signature_valid: vb.signature_valid,
        signing_key: key_info.label,
        public_key_sha1: key_info.sha1,
    }))
}

/// Encode an `AvbPropertyDescriptor` (tag = 0) in AOSP big-endian format.
pub fn encode_property_descriptor(key: &str, value: &str) -> Result<Vec<u8>> {
    let key_bytes = key.as_bytes();
    let val_bytes = value.as_bytes();
    let body_len = 16usize
        .checked_add(key_bytes.len())
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(val_bytes.len()))
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| AmgError::Avb("property descriptor length overflow".into()))?;
    let num_bytes_following = align8(body_len);
    let mut out = vec![0u8; 16 + num_bytes_following];

    write_u64_be(&mut out, 0, AVB_DESCRIPTOR_TAG_PROPERTY);
    write_u64_be(&mut out, 8, num_bytes_following as u64);
    write_u64_be(&mut out, 16, key_bytes.len() as u64);
    write_u64_be(&mut out, 24, val_bytes.len() as u64);

    let mut pos = 32;
    out[pos..pos + key_bytes.len()].copy_from_slice(key_bytes);
    pos += key_bytes.len() + 1; // NUL terminator
    out[pos..pos + val_bytes.len()].copy_from_slice(val_bytes);
    // trailing NUL + 8-byte alignment zero padding already zeroed
    Ok(out)
}

/// Extract an `AvbFooterConfig` from a signed image so `amg pack` can automatically re-sign it.
pub fn extract_avb_footer_config(image_data: &[u8]) -> Result<Option<AvbFooterConfig>> {
    let Some(footer_res) = AvbFooter::parse_from_image(image_data) else {
        return Ok(None);
    };
    let footer = footer_res?;
    let vb_start = footer.vbmeta_offset as usize;
    let vb_end = vb_start + footer.vbmeta_size as usize;
    let vb = VbmetaImage::parse(&image_data[vb_start..vb_end])?;

    let mut hash_desc: Option<&AvbHashDescriptor> = None;
    let mut props = Vec::new();
    let mut extra_descs = Vec::new();
    for d in &vb.descriptors {
        match d {
            AvbDescriptor::Hash(h) if hash_desc.is_none() => hash_desc = Some(h),
            AvbDescriptor::Property { key, value, .. } => {
                props.push((key.clone(), value.clone()));
            }
            other => extra_descs.push(hex::encode(other.to_bytes()?)),
        }
    }

    let Some(h) = hash_desc else {
        return Ok(None);
    };

    let release_string = (!vb.release_string.is_empty()).then(|| vb.release_string.clone());
    let key_info = identify_signing_key(vb.algorithm, &vb.public_key);
    let original = Some(AvbOriginalDiagnostics {
        original_image_size: footer.original_image_size,
        vbmeta_offset: footer.vbmeta_offset,
        vbmeta_size: footer.vbmeta_size,
        digest_hex: hex::encode(&h.digest),
        signature_valid: vb.signature_valid,
        public_key_size: vb.public_key.len(),
        signature_size: vb.signature.len(),
        public_key_sha1: key_info.sha1,
        signing_key: Some(key_info.label),
    });

    Ok(Some(AvbFooterConfig {
        partition_name: h.partition_name.clone(),
        partition_size: image_data.len() as u64,
        algorithm: vb.algorithm,
        hash_algorithm: h.hash_algorithm.clone(),
        salt_hex: hex::encode(&h.salt),
        rollback_index: vb.rollback_index,
        rollback_index_location: vb.rollback_index_location,
        flags: vb.flags,
        hash_flags: h.flags,
        release_string,
        props,
        raw_extra_descriptors_hex: extra_descs,
        original,
    }))
}

/// Append a freshly computed & signed AVB 2.0 Hash Footer to `image_data`.
pub fn append_hash_footer(
    image_data: &[u8],
    cfg: &AvbFooterConfig,
    key_path: Option<&Path>,
) -> Result<Vec<u8>> {
    let salt = hex::decode(&cfg.salt_hex)
        .map_err(|e| AmgError::Avb(format!("invalid AVB salt hex in amg.json: {e}")))?;
    let digest = compute_hash(&cfg.hash_algorithm, &salt, image_data)?;

    let mut descriptors = vec![AvbDescriptor::Hash(AvbHashDescriptor {
        image_size: image_data.len() as u64,
        hash_algorithm: cfg.hash_algorithm.clone(),
        partition_name: cfg.partition_name.clone(),
        salt,
        digest,
        flags: cfg.hash_flags,
    })];

    for (k, v) in &cfg.props {
        let raw = encode_property_descriptor(k, v)?;
        descriptors.push(AvbDescriptor::Property {
            key: k.clone(),
            value: v.clone(),
            raw,
        });
    }

    for raw_hex in &cfg.raw_extra_descriptors_hex {
        let raw = hex::decode(raw_hex)
            .map_err(|e| AmgError::Avb(format!("invalid extra descriptor hex: {e}")))?;
        descriptors.extend(parse_descriptors(&raw)?);
    }

    let release_string = cfg
        .release_string
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(AVB_RELEASE_STRING)
        .to_string();

    let vbmeta = VbmetaImage {
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        algorithm: cfg.algorithm,
        rollback_index: cfg.rollback_index,
        flags: cfg.flags,
        rollback_index_location: cfg.rollback_index_location,
        release_string,
        descriptors,
        public_key: Vec::new(),
        public_key_metadata: Vec::new(),
        hash: Vec::new(),
        signature: Vec::new(),
        signature_valid: None,
        original_size: 0,
    };

    let vbmeta_bytes = vbmeta.build_and_sign(key_path)?;
    let vbmeta_offset = align4096(image_data.len());
    let min_total = align4096(vbmeta_offset + vbmeta_bytes.len() + AVB_FOOTER_SIZE);
    let total_size = (cfg.partition_size as usize).max(min_total);

    let footer = AvbFooter {
        version_major: 1,
        version_minor: 0,
        original_image_size: image_data.len() as u64,
        vbmeta_offset: vbmeta_offset as u64,
        vbmeta_size: vbmeta_bytes.len() as u64,
    };

    let mut out = vec![0u8; total_size];
    out[..image_data.len()].copy_from_slice(image_data);
    out[vbmeta_offset..vbmeta_offset + vbmeta_bytes.len()].copy_from_slice(&vbmeta_bytes);
    out[total_size - AVB_FOOTER_SIZE..].copy_from_slice(&footer.to_bytes());
    Ok(out)
}

/// Set `AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED` (flags = 2) on `vbmeta.img` and re-sign.
pub fn disable_verity(vbmeta_bytes: &[u8], key_path: Option<&Path>) -> Result<Vec<u8>> {
    let mut vb = VbmetaImage::parse(vbmeta_bytes)?;
    vb.flags |= AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED;
    let mut signed = vb.build_and_sign(key_path)?;
    if signed.len() < vbmeta_bytes.len() {
        signed.resize(vbmeta_bytes.len(), 0);
    }
    Ok(signed)
}

/// Update `AvbHashDescriptor` entries in `vbmeta.img` from modified partition images and re-sign.
pub fn update_vbmeta_hashes(
    vbmeta_bytes: &[u8],
    updates: &[(String, Vec<u8>)],
    key_path: Option<&Path>,
) -> Result<Vec<u8>> {
    let mut vb = VbmetaImage::parse(vbmeta_bytes)?;

    for (part_name, img_bytes) in updates {
        // If the partition image itself has an AVB footer, hash only the original payload.
        let payload: &[u8] = match AvbFooter::parse_from_image(img_bytes) {
            Some(Ok(footer)) if (footer.original_image_size as usize) <= img_bytes.len() => {
                &img_bytes[..footer.original_image_size as usize]
            }
            _ => img_bytes.as_slice(),
        };

        let mut matched = false;
        for desc in &mut vb.descriptors {
            if let AvbDescriptor::Hash(h) = desc {
                if &h.partition_name == part_name {
                    h.image_size = payload.len() as u64;
                    h.digest = compute_hash(&h.hash_algorithm, &h.salt, payload)?;
                    matched = true;
                }
            }
        }
        if !matched {
            return Err(AmgError::Avb(format!(
                "partition '{part_name}' not found in vbmeta hash descriptors"
            )));
        }
    }

    let mut signed = vb.build_and_sign(key_path)?;
    if signed.len() < vbmeta_bytes.len() {
        signed.resize(vbmeta_bytes.len(), 0);
    }
    Ok(signed)
}

/// Compute `HASH(salt || payload)` for `sha1`, `sha256`, or `sha512`.
pub fn compute_hash(hash_algorithm: &str, salt: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    match hash_algorithm.to_ascii_lowercase().as_str() {
        "sha1" => {
            let mut h = Sha1::new();
            h.update(salt);
            h.update(payload);
            Ok(h.finalize().to_vec())
        }
        "sha256" => {
            let mut h = Sha256::new();
            h.update(salt);
            h.update(payload);
            Ok(h.finalize().to_vec())
        }
        "sha512" => {
            let mut h = Sha512::new();
            h.update(salt);
            h.update(payload);
            Ok(h.finalize().to_vec())
        }
        other => Err(AmgError::Avb(format!(
            "unsupported AVB hash algorithm: '{other}'"
        ))),
    }
}

fn load_private_key_pem(pem: &str) -> Result<RsaPrivateKey> {
    RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| AmgError::Avb(format!("failed to parse RSA PEM private key: {e}")))
}

fn resolve_signing_key(
    requested_alg: AvbAlgorithmType,
    key_path: Option<&Path>,
) -> Result<(AvbAlgorithmType, Option<RsaPrivateKey>)> {
    if let Some(path) = key_path {
        let pem = fs::read_to_string(path).map_err(|e| {
            AmgError::InvalidArgument(format!("failed to read PEM key {}: {e}", path.display()))
        })?;
        let key = load_private_key_pem(&pem)?;
        let bits = key.size() * 8;
        let base_alg = if requested_alg == AvbAlgorithmType::None {
            AvbAlgorithmType::Sha256Rsa2048
        } else {
            requested_alg
        };
        let effective = base_alg.with_key_bits(bits)?;
        return Ok((effective, Some(key)));
    }

    match requested_alg {
        AvbAlgorithmType::None => Ok((AvbAlgorithmType::None, None)),
        AvbAlgorithmType::Sha256Rsa2048 | AvbAlgorithmType::Sha512Rsa2048 => {
            let key = load_private_key_pem(DEFAULT_TESTKEY_RSA2048_PEM)?;
            Ok((requested_alg, Some(key)))
        }
        AvbAlgorithmType::Sha256Rsa4096 | AvbAlgorithmType::Sha512Rsa4096 => {
            let key = load_private_key_pem(DEFAULT_TESTKEY_RSA4096_PEM)?;
            Ok((requested_alg, Some(key)))
        }
        AvbAlgorithmType::Sha256Rsa8192 | AvbAlgorithmType::Sha512Rsa8192 => {
            // Fall back to built-in RSA4096 when no 8192-bit --key is supplied.
            let key = load_private_key_pem(DEFAULT_TESTKEY_RSA4096_PEM)?;
            let effective = requested_alg.with_key_bits(4096)?;
            Ok((effective, Some(key)))
        }
    }
}

/// Encode an `RsaPublicKey` into AOSP `AvbRSAPublicKeyHeader` binary format.
fn encode_avb_public_key(pub_key: &RsaPublicKey) -> Result<Vec<u8>> {
    let key_bytes = pub_key.size();
    let key_bits = (key_bytes * 8) as u32;
    let n = pub_key.n();

    let n_be = n.to_bytes_be();
    if n_be.len() > key_bytes {
        return Err(AmgError::Avb("RSA modulus exceeds key size".into()));
    }
    let mut modulus = vec![0u8; key_bytes];
    modulus[key_bytes - n_be.len()..].copy_from_slice(&n_be);

    // n0inv = -n^{-1} mod 2^32
    let n_low32 = u32::from_be_bytes(modulus[key_bytes - 4..].try_into().unwrap());
    let n0inv = compute_n0inv(n_low32);

    // rr = R^2 mod n, where R = 2^key_bits
    let r2 = BigUint::from(1u32) << (2 * key_bits as usize);
    let rr_val = r2 % n;
    let rr_be = rr_val.to_bytes_be();
    let mut rr = vec![0u8; key_bytes];
    rr[key_bytes - rr_be.len()..].copy_from_slice(&rr_be);

    let mut out = Vec::with_capacity(8 + 2 * key_bytes);
    out.extend_from_slice(&key_bits.to_be_bytes());
    out.extend_from_slice(&n0inv.to_be_bytes());
    out.extend_from_slice(&modulus);
    out.extend_from_slice(&rr);
    Ok(out)
}

/// Compute `(-n^{-1}) mod 2^32` via Newton-Raphson (requires odd `n`).
fn compute_n0inv(n_low32: u32) -> u32 {
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n_low32.wrapping_mul(inv)));
    }
    0u32.wrapping_sub(inv)
}

fn decode_avb_public_key(pk_bytes: &[u8]) -> Option<RsaPublicKey> {
    if pk_bytes.len() < 8 {
        return None;
    }
    let key_bits = read_u32_be(pk_bytes, 0) as usize;
    let key_bytes = key_bits / 8;
    if key_bytes == 0 || pk_bytes.len() < 8 + key_bytes {
        return None;
    }
    let n = BigUint::from_bytes_be(&pk_bytes[8..8 + key_bytes]);
    let e = BigUint::from(65537u32);
    RsaPublicKey::new(n, e).ok()
}

fn verify_vbmeta_signature(
    algorithm: AvbAlgorithmType,
    header: &[u8],
    aux_block: &[u8],
    expected_hash: &[u8],
    signature: &[u8],
    public_key_bytes: &[u8],
) -> Option<bool> {
    if algorithm == AvbAlgorithmType::None {
        return None;
    }
    let pub_key = decode_avb_public_key(public_key_bytes)?;
    let (computed_hash, scheme_ok) = if algorithm.is_sha512() {
        let mut h = Sha512::new();
        h.update(header);
        h.update(aux_block);
        let d = h.finalize().to_vec();
        let ok = Pkcs1v15Sign::new::<Sha512>()
            .verify(&pub_key, &d, signature)
            .is_ok();
        (d, ok)
    } else {
        let mut h = Sha256::new();
        h.update(header);
        h.update(aux_block);
        let d = h.finalize().to_vec();
        let ok = Pkcs1v15Sign::new::<Sha256>()
            .verify(&pub_key, &d, signature)
            .is_ok();
        (d, ok)
    };
    Some(computed_hash == expected_hash && scheme_ok)
}

fn parse_descriptors(data: &[u8]) -> Result<Vec<AvbDescriptor>> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        if pos + 16 > data.len() {
            return Err(AmgError::Avb(format!(
                "truncated AVB descriptor header at offset {pos}"
            )));
        }
        let tag = read_u64_be(data, pos);
        let num_bytes_following = read_u64_be(data, pos + 8) as usize;
        let total = 16usize
            .checked_add(num_bytes_following)
            .ok_or_else(|| AmgError::Avb("descriptor length overflow".into()))?;
        if pos + total > data.len() {
            return Err(AmgError::Avb(format!(
                "truncated AVB descriptor (tag={tag}, len={total}) at offset {pos}"
            )));
        }
        let raw = &data[pos..pos + total];
        pos += total;

        let desc = match tag {
            AVB_DESCRIPTOR_TAG_HASH => parse_hash_descriptor(raw)?,
            AVB_DESCRIPTOR_TAG_PROPERTY => parse_property_descriptor(raw),
            AVB_DESCRIPTOR_TAG_HASHTREE => parse_hashtree_descriptor(raw),
            AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE => parse_cmdline_descriptor(raw),
            AVB_DESCRIPTOR_TAG_CHAIN_PARTITION => parse_chain_descriptor(raw),
            _ => AvbDescriptor::Unknown {
                tag,
                raw: raw.to_vec(),
            },
        };
        out.push(desc);
    }

    Ok(out)
}

fn parse_hash_descriptor(raw: &[u8]) -> Result<AvbDescriptor> {
    if raw.len() < 132 {
        return Err(AmgError::Avb(format!(
            "truncated AvbHashDescriptor ({} < 132)",
            raw.len()
        )));
    }
    let image_size = read_u64_be(raw, 16);
    let hash_algorithm = read_cstr(&raw[24..56]);
    let part_len = read_u32_be(raw, 56) as usize;
    let salt_len = read_u32_be(raw, 60) as usize;
    let digest_len = read_u32_be(raw, 64) as usize;
    let flags = read_u32_be(raw, 68);

    let mut p = 132;
    let part_bytes = slice_checked(raw, p, part_len, "hash.partition_name")?;
    p += part_len;
    let salt = slice_checked(raw, p, salt_len, "hash.salt")?.to_vec();
    p += salt_len;
    let digest = slice_checked(raw, p, digest_len, "hash.digest")?.to_vec();

    Ok(AvbDescriptor::Hash(AvbHashDescriptor {
        image_size,
        hash_algorithm,
        partition_name: String::from_utf8_lossy(part_bytes).into_owned(),
        salt,
        digest,
        flags,
    }))
}

fn parse_property_descriptor(raw: &[u8]) -> AvbDescriptor {
    if raw.len() < 32 {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_PROPERTY,
            raw: raw.to_vec(),
        };
    }
    let key_len = read_u64_be(raw, 16) as usize;
    let val_len = read_u64_be(raw, 24) as usize;
    let key = raw
        .get(32..32 + key_len)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let val_start = 32 + key_len + 1; // +1 for NUL
    let value = raw
        .get(val_start..val_start + val_len)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    AvbDescriptor::Property {
        key,
        value,
        raw: raw.to_vec(),
    }
}

fn parse_hashtree_descriptor(raw: &[u8]) -> AvbDescriptor {
    if raw.len() < 180 {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_HASHTREE,
            raw: raw.to_vec(),
        };
    }
    let image_size = read_u64_be(raw, 24);
    let hash_algorithm = read_cstr(&raw[68..100]);
    let part_len = read_u32_be(raw, 100) as usize;
    let salt_len = read_u32_be(raw, 104) as usize;
    let root_digest_len = read_u32_be(raw, 108) as usize;

    let part_start = 180;
    let partition_name = raw
        .get(part_start..part_start + part_len)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let digest_start = part_start + part_len + salt_len;
    let root_digest = raw
        .get(digest_start..digest_start + root_digest_len)
        .map(|b| b.to_vec())
        .unwrap_or_default();

    AvbDescriptor::Hashtree {
        partition_name,
        hash_algorithm,
        image_size,
        root_digest,
        raw: raw.to_vec(),
    }
}

fn parse_cmdline_descriptor(raw: &[u8]) -> AvbDescriptor {
    if raw.len() < 24 {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE,
            raw: raw.to_vec(),
        };
    }
    let flags = read_u32_be(raw, 16);
    let len = read_u32_be(raw, 20) as usize;
    let cmdline = raw
        .get(24..24 + len)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    AvbDescriptor::KernelCmdline {
        flags,
        cmdline,
        raw: raw.to_vec(),
    }
}

fn parse_chain_descriptor(raw: &[u8]) -> AvbDescriptor {
    if raw.len() < 92 {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_CHAIN_PARTITION,
            raw: raw.to_vec(),
        };
    }
    let rollback_index_location = read_u32_be(raw, 16);
    let part_len = read_u32_be(raw, 20) as usize;
    let partition_name = raw
        .get(92..92 + part_len)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    AvbDescriptor::ChainPartition {
        rollback_index_location,
        partition_name,
        raw: raw.to_vec(),
    }
}

#[inline]
fn align8(v: usize) -> usize {
    (v + 7) & !7
}

#[inline]
fn align64(v: usize) -> usize {
    (v + 63) & !63
}

#[inline]
fn align4096(v: usize) -> usize {
    (v + 4095) & !4095
}

#[inline]
fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn read_u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(buf[off..off + 8].try_into().unwrap())
}

#[inline]
fn write_u32_be(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
}

#[inline]
fn write_u64_be(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_be_bytes());
}

fn read_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn slice_checked<'a>(buf: &'a [u8], off: usize, len: usize, field: &str) -> Result<&'a [u8]> {
    let end = off
        .checked_add(len)
        .ok_or_else(|| AmgError::Avb(format!("AVB field {field} offset overflow")))?;
    if end > buf.len() {
        return Err(AmgError::Avb(format!(
            "AVB field {field} out of bounds ({off}..{end} > {})",
            buf.len()
        )));
    }
    Ok(&buf[off..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vbmeta_sign_and_verify_rsa2048_and_rsa4096() {
        let salt = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let payload = b"FAKE_BOOT_IMAGE_BYTES";
        let digest = compute_hash("sha256", &salt, payload).unwrap();

        for alg in [
            AvbAlgorithmType::Sha256Rsa2048,
            AvbAlgorithmType::Sha256Rsa4096,
            AvbAlgorithmType::Sha512Rsa2048,
            AvbAlgorithmType::Sha512Rsa4096,
        ] {
            let vb = VbmetaImage {
                required_libavb_version_major: 1,
                required_libavb_version_minor: 0,
                algorithm: alg,
                rollback_index: 42,
                flags: 0,
                rollback_index_location: 0,
                release_string: "amg test".to_string(),
                descriptors: vec![AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: payload.len() as u64,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: "boot".to_string(),
                    salt: salt.clone(),
                    digest: digest.clone(),
                    flags: 0,
                })],
                public_key: Vec::new(),
                public_key_metadata: Vec::new(),
                hash: Vec::new(),
                signature: Vec::new(),
                signature_valid: None,
                original_size: 0,
            };

            let bytes = vb.build_and_sign(None).unwrap();
            let parsed = VbmetaImage::parse(&bytes).unwrap();
            assert_eq!(parsed.algorithm, alg);
            assert_eq!(parsed.rollback_index, 42);
            assert_eq!(parsed.signature_valid, Some(true), "signature invalid for {alg:?}");
            assert_eq!(parsed.descriptors.len(), 1);
        }
    }

    #[test]
    fn avb_footer_attach_extract_and_verify() {
        let raw_img = vec![0x42u8; 8192];
        // Intentionally non-alphabetical order (os_version before fingerprint) to verify exact order preservation.
        let props = vec![
            ("com.android.build.boot.os_version".to_string(), "14".to_string()),
            ("com.android.build.boot.fingerprint".to_string(), "vendor/device:14".to_string()),
            (
                "com.android.build.boot.security_patch".to_string(),
                "2024-06-05".to_string(),
            ),
        ];

        let cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 65536,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            hash_algorithm: "sha256".to_string(),
            salt_hex: "0102030405060708".to_string(),
            rollback_index: 5,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: Some("avbtool 1.2.0".to_string()),
            props: props.clone(),
            raw_extra_descriptors_hex: Vec::new(),
            original: None,
        };

        let signed_img = append_hash_footer(&raw_img, &cfg, None).unwrap();
        assert_eq!(signed_img.len(), 65536);

        let info = inspect_avb_footer(&signed_img).unwrap().unwrap();
        assert_eq!(info.algorithm, "SHA256_RSA2048");
        assert_eq!(info.partition_name.as_deref(), Some("boot"));
        assert_eq!(info.original_image_size, 8192);
        assert_eq!(info.signature_valid, Some(true));

        let extracted_cfg = extract_avb_footer_config(&signed_img).unwrap().unwrap();
        assert_eq!(extracted_cfg.partition_name, "boot");
        assert_eq!(extracted_cfg.partition_size, 65536);
        assert_eq!(extracted_cfg.salt_hex, "0102030405060708");
        assert_eq!(extracted_cfg.release_string.as_deref(), Some("avbtool 1.2.0"));
        assert_eq!(extracted_cfg.props, props);
        assert!(extracted_cfg.raw_extra_descriptors_hex.is_empty());

        // Verify JSON serialization + deserialization keeps the exact non-alphabetical order.
        let json = serde_json::to_string_pretty(&extracted_cfg).unwrap();
        let reloaded: AvbFooterConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(reloaded.props, props);

        let repacked = append_hash_footer(&raw_img, &reloaded, None).unwrap();
        assert_eq!(repacked, signed_img);

        let orig = extracted_cfg.original.expect("expected original diagnostics");
        assert_eq!(orig.original_image_size, 8192);
        assert_eq!(orig.signature_valid, Some(true));
        assert_eq!(orig.public_key_size, 520);
        assert_eq!(orig.signature_size, 256);
    }

    #[test]
    fn avb_disable_verity_and_update_hashes() {
        let boot_v1 = b"BOOT_IMAGE_VERSION_1";
        let vb_v1 = b"VENDOR_BOOT_VERSION_1";
        let salt_b = vec![0x11, 0x22];
        let salt_vb = vec![0x33, 0x44];

        let vbmeta = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa4096,
            rollback_index: 1,
            flags: 0,
            rollback_index_location: 0,
            release_string: "test".to_string(),
            descriptors: vec![
                AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: boot_v1.len() as u64,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: "boot".to_string(),
                    salt: salt_b.clone(),
                    digest: compute_hash("sha256", &salt_b, boot_v1).unwrap(),
                    flags: 0,
                }),
                AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: vb_v1.len() as u64,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: "vendor_boot".to_string(),
                    salt: salt_vb.clone(),
                    digest: compute_hash("sha256", &salt_vb, vb_v1).unwrap(),
                    flags: 0,
                }),
            ],
            public_key: Vec::new(),
            public_key_metadata: Vec::new(),
            hash: Vec::new(),
            signature: Vec::new(),
            signature_valid: None,
            original_size: 0,
        };

        let mut vb_bytes = vbmeta.build_and_sign(None).unwrap();
        vb_bytes.resize(4096, 0);

        // 1. disable-verity
        let disabled = disable_verity(&vb_bytes, None).unwrap();
        assert_eq!(disabled.len(), 4096);
        let parsed_disabled = VbmetaImage::parse(&disabled).unwrap();
        assert_eq!(parsed_disabled.flags, AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED);
        assert_eq!(parsed_disabled.signature_valid, Some(true));

        // 2. update hash descriptor for boot
        let boot_v2 = b"BOOT_IMAGE_PATCHED_V2_LONGER";
        let updated = update_vbmeta_hashes(
            &vb_bytes,
            &[("boot".to_string(), boot_v2.to_vec())],
            None,
        )
        .unwrap();
        let parsed_updated = VbmetaImage::parse(&updated).unwrap();
        assert_eq!(parsed_updated.signature_valid, Some(true));

        let expected_digest = compute_hash("sha256", &salt_b, boot_v2).unwrap();
        match &parsed_updated.descriptors[0] {
            AvbDescriptor::Hash(h) => {
                assert_eq!(h.partition_name, "boot");
                assert_eq!(h.image_size, boot_v2.len() as u64);
                assert_eq!(h.digest, expected_digest);
            }
            _ => panic!("expected hash descriptor"),
        }
    }

    #[test]
    fn signing_key_identification_and_mismatch_detection() {
        // Embedded known_keys.json must load cleanly with all entries having valid SHA-1.
        let db = known_keys_db();
        assert!(db.len() >= 40);
        assert!(db.iter().all(|k| k.sha1.len() == 40));

        // Built-in AOSP testkey_rsa2048 must be recognized as built-in & known.
        let key2048 = load_private_key_pem(DEFAULT_TESTKEY_RSA2048_PEM).unwrap();
        let pk2048 = encode_avb_public_key(&key2048.to_public_key()).unwrap();
        let info2048 = identify_signing_key(AvbAlgorithmType::Sha256Rsa2048, &pk2048);
        assert!(info2048.is_builtin);
        assert!(info2048.is_known);
        assert!(info2048.label.contains("AOSP testkey_rsa2048"));

        // Unknown public key bytes must be classified as unknown private release key.
        let unknown = identify_signing_key(AvbAlgorithmType::Sha256Rsa4096, b"FAKE_UNKNOWN_PUBKEY");
        assert!(!unknown.is_builtin);
        assert!(!unknown.is_known);
        assert_eq!(unknown.label, "unknown private release key");

        // Mismatch detection: original signed with a Pixel 7 release key -> pack without --key must report mismatch!
        let cfg_vendor = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 65536,
            algorithm: AvbAlgorithmType::Sha256Rsa4096,
            hash_algorithm: "sha256".to_string(),
            salt_hex: "0102".to_string(),
            rollback_index: 0,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: None,
            props: Vec::new(),
            raw_extra_descriptors_hex: Vec::new(),
            original: Some(AvbOriginalDiagnostics {
                original_image_size: 8192,
                vbmeta_offset: 8192,
                vbmeta_size: 2048,
                digest_hex: "00".to_string(),
                signature_valid: Some(true),
                public_key_size: 1032,
                signature_size: 512,
                public_key_sha1: Some("572d31e590179862f896f8d71b93a39e93403d5f".to_string()),
                signing_key: Some("known release key: 'Pixel 7' by Google".to_string()),
            }),
        };
        let (desc, matches) = describe_pack_signing_key(&cfg_vendor, None).unwrap();
        assert!(!matches);
        assert!(desc.contains("AOSP testkey_rsa4096"));
    }
}
