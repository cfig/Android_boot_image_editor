use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::{PublicKeyParts, SignatureScheme};
use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::error::{AmgError, Result};
use crate::format::avb_keys::{
    DEFAULT_TESTKEY_MLDSA65_PEM, DEFAULT_TESTKEY_MLDSA87_PEM, DEFAULT_TESTKEY_RSA2048_PEM,
    DEFAULT_TESTKEY_RSA4096_PEM, DEFAULT_TESTKEY_RSA8192_PEM,
};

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

const AVB_RELEASE_STRING: &str = concat!("amg ", env!("CARGO_PKG_VERSION"));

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
    #[serde(rename = "MLDSA65")]
    MlDsa65,
    #[serde(rename = "MLDSA87")]
    MlDsa87,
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
            7 => Ok(Self::MlDsa65),
            8 => Ok(Self::MlDsa87),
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
            Self::MlDsa65 => 7,
            Self::MlDsa87 => 8,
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
            Self::MlDsa65 => "MLDSA65",
            Self::MlDsa87 => "MLDSA87",
        }
    }

    pub fn is_sha512(self) -> bool {
        matches!(
            self,
            Self::Sha512Rsa2048 | Self::Sha512Rsa4096 | Self::Sha512Rsa8192
        )
    }

    fn mldsa_key_size(self) -> Option<usize> {
        match self {
            Self::MlDsa65 => Some(1952),
            Self::MlDsa87 => Some(2592),
            _ => None,
        }
    }

    /// RSA modulus size, or zero for non-RSA algorithms.
    pub fn key_bits(self) -> usize {
        match self {
            Self::None | Self::MlDsa65 | Self::MlDsa87 => 0,
            Self::Sha256Rsa2048 | Self::Sha512Rsa2048 => 2048,
            Self::Sha256Rsa4096 | Self::Sha512Rsa4096 => 4096,
            Self::Sha256Rsa8192 | Self::Sha512Rsa8192 => 8192,
        }
    }

    pub fn with_key_bits(self, bits: usize) -> Result<Self> {
        if self.mldsa_key_size().is_some() {
            return Err(AmgError::Avb("cannot change ML-DSA to an RSA key size".into()));
        }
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
        let footer: &[u8; AVB_FOOTER_SIZE] =
            image_data[image_data.len() - AVB_FOOTER_SIZE..].try_into().ok()?;
        Self::parse_from_tail_bytes(footer, image_data.len() as u64)
    }

    /// Detect and parse an `AvbFooter` from a 64-byte tail buffer and total `image_size`.
    pub fn parse_from_tail_bytes(
        footer: &[u8; AVB_FOOTER_SIZE],
        image_size: u64,
    ) -> Option<Result<Self>> {
        if image_size < AVB_FOOTER_SIZE as u64 || &footer[0..4] != AVB_FOOTER_MAGIC {
            return None;
        }

        let version_major = read_u32_be(footer, 4);
        let version_minor = read_u32_be(footer, 8);
        let original_image_size = read_u64_be(footer, 12);
        let vbmeta_offset = read_u64_be(footer, 20);
        let vbmeta_size = read_u64_be(footer, 28);

        let end = match vbmeta_offset.checked_add(vbmeta_size) {
            Some(e) => e,
            None => return Some(Err(AmgError::Avb("AVB footer vbmeta offset overflow".into()))),
        };
        if end > image_size - AVB_FOOTER_SIZE as u64 {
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

/// Parsed `AvbHashtreeDescriptor` (tag = 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbHashtreeDescriptor {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub root_digest: Vec<u8>,
    pub flags: u32,
}

impl AvbHashtreeDescriptor {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let alg_bytes = self.hash_algorithm.as_bytes();
        if alg_bytes.len() > 32 {
            return Err(AmgError::Avb(format!(
                "hashtree hash_algorithm '{}' exceeds 32 bytes",
                self.hash_algorithm
            )));
        }
        let part_bytes = self.partition_name.as_bytes();
        let body_len = 164 + part_bytes.len() + self.salt.len() + self.root_digest.len();
        let num_bytes_following = align8(body_len);
        let mut out = vec![0u8; 16 + num_bytes_following];

        write_u64_be(&mut out, 0, AVB_DESCRIPTOR_TAG_HASHTREE);
        write_u64_be(&mut out, 8, num_bytes_following as u64);
        write_u32_be(&mut out, 16, self.dm_verity_version);
        write_u64_be(&mut out, 20, self.image_size);
        write_u64_be(&mut out, 28, self.tree_offset);
        write_u64_be(&mut out, 36, self.tree_size);
        write_u32_be(&mut out, 44, self.data_block_size);
        write_u32_be(&mut out, 48, self.hash_block_size);
        write_u32_be(&mut out, 52, self.fec_num_roots);
        write_u64_be(&mut out, 56, self.fec_offset);
        write_u64_be(&mut out, 64, self.fec_size);
        out[72..72 + alg_bytes.len()].copy_from_slice(alg_bytes);
        write_u32_be(&mut out, 104, part_bytes.len() as u32);
        write_u32_be(&mut out, 108, self.salt.len() as u32);
        write_u32_be(&mut out, 112, self.root_digest.len() as u32);
        write_u32_be(&mut out, 116, self.flags);
        // bytes 120..180 reserved zeroes

        let mut pos = 180;
        out[pos..pos + part_bytes.len()].copy_from_slice(part_bytes);
        pos += part_bytes.len();
        out[pos..pos + self.salt.len()].copy_from_slice(&self.salt);
        pos += self.salt.len();
        out[pos..pos + self.root_digest.len()].copy_from_slice(&self.root_digest);

        Ok(out)
    }
}

/// Parsed `AvbKernelCmdlineDescriptor` (tag = 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbKernelCmdlineDescriptor {
    pub flags: u32,
    pub cmdline: String,
}

impl AvbKernelCmdlineDescriptor {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let cmd_bytes = self.cmdline.as_bytes();
        let body_len = 8 + cmd_bytes.len();
        let num_bytes_following = align8(body_len);
        let mut out = vec![0u8; 16 + num_bytes_following];

        write_u64_be(&mut out, 0, AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE);
        write_u64_be(&mut out, 8, num_bytes_following as u64);
        write_u32_be(&mut out, 16, self.flags);
        write_u32_be(&mut out, 20, cmd_bytes.len() as u32);
        out[24..24 + cmd_bytes.len()].copy_from_slice(cmd_bytes);

        Ok(out)
    }
}

/// Parsed `AvbChainPartitionDescriptor` (tag = 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvbChainPartitionDescriptor {
    pub rollback_index_location: u32,
    pub partition_name: String,
    pub public_key: Vec<u8>,
    pub flags: u32,
}

impl AvbChainPartitionDescriptor {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let part_bytes = self.partition_name.as_bytes();
        let body_len = 76 + part_bytes.len() + self.public_key.len();
        let num_bytes_following = align8(body_len);
        let mut out = vec![0u8; 16 + num_bytes_following];

        write_u64_be(&mut out, 0, AVB_DESCRIPTOR_TAG_CHAIN_PARTITION);
        write_u64_be(&mut out, 8, num_bytes_following as u64);
        write_u32_be(&mut out, 16, self.rollback_index_location);
        write_u32_be(&mut out, 20, part_bytes.len() as u32);
        write_u32_be(&mut out, 24, self.public_key.len() as u32);
        write_u32_be(&mut out, 28, self.flags);
        // bytes 32..92 reserved zeroes

        let mut pos = 92;
        out[pos..pos + part_bytes.len()].copy_from_slice(part_bytes);
        pos += part_bytes.len();
        out[pos..pos + self.public_key.len()].copy_from_slice(&self.public_key);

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
    Hashtree(AvbHashtreeDescriptor),
    KernelCmdline(AvbKernelCmdlineDescriptor),
    ChainPartition(AvbChainPartitionDescriptor),
    Unknown {
        tag: u64,
        raw: Vec<u8>,
    },
}

impl AvbDescriptor {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::Hash(h) => h.to_bytes(),
            Self::Hashtree(ht) => ht.to_bytes(),
            Self::KernelCmdline(kc) => kc.to_bytes(),
            Self::ChainPartition(cp) => cp.to_bytes(),
            Self::Property { raw, .. } | Self::Unknown { raw, .. } => Ok(raw.clone()),
        }
    }
}

/// Verified association stored in a partition workspace. All files are local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedVbmeta {
    pub partition_name: String,
    pub descriptor_type: String,
    pub descriptor_index: usize,
    pub vbmeta_sha256: String,
    pub image_sha256: String,
    pub baseline_sha256: String,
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
    algorithm: String,
    sha1: String,
    #[serde(default)]
    sha256: Option<String>,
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
            (DEFAULT_TESTKEY_RSA8192_PEM, "AOSP testkey_rsa8192"),
        ] {
            if let Ok(key) = load_private_key_pem(pem) {
                if let Ok(pk) = encode_avb_public_key(&key.to_public_key()) {
                    out.push((hex::encode(Sha1::digest(&pk)), name));
                }
            }
        }
        for (alg, name) in [
            (AvbAlgorithmType::MlDsa65, "AOSP testkey_mldsa65"),
            (AvbAlgorithmType::MlDsa87, "AOSP testkey_mldsa87"),
        ] {
            if let Ok((_, Some(key))) = resolve_signing_key(alg, None) {
                if let Ok(pk) = key.public_blob() {
                    out.push((hex::encode(Sha1::digest(pk)), name));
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

    if let Some(entry) = known_keys_db().iter().find(|k| {
        k.sha1.eq_ignore_ascii_case(&sha1)
            && k.sha256.as_ref().is_none_or(|hash| {
                k.algorithm == algorithm.as_str()
                    && hash.eq_ignore_ascii_case(&hex::encode(Sha256::digest(public_key)))
            })
    }) {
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

    let pk = priv_key.public_blob()?;
    let new_sha1 = hex::encode(Sha1::digest(&pk));
    let new_label = match key_path {
        Some(p) => format!("custom key '{}' ({})", p.display(), effective_alg.as_str()),
        None => identify_signing_key(effective_alg, &pk).display_summary(),
    };

    let matches_original = algorithm != AvbAlgorithmType::None
        && original_pubkey_sha1.is_none_or(|orig_sha1| orig_sha1.eq_ignore_ascii_case(&new_sha1));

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
        #[serde(default)]
        dm_verity_version: u32,
        image_size: u64,
        #[serde(default)]
        tree_offset: u64,
        #[serde(default)]
        tree_size: u64,
        #[serde(default)]
        data_block_size: u32,
        #[serde(default)]
        hash_block_size: u32,
        #[serde(default)]
        fec_num_roots: u32,
        #[serde(default)]
        fec_offset: u64,
        #[serde(default)]
        fec_size: u64,
        hash_algorithm: String,
        #[serde(default)]
        salt_hex: String,
        root_digest_hex: String,
        #[serde(default)]
        flags: u32,
    },
    ChainPartition {
        partition_name: String,
        rollback_index_location: u32,
        #[serde(default)]
        flags: u32,
        #[serde(default)]
        public_key_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        public_key_file: Option<String>,
    },
    KernelCmdline {
        #[serde(default)]
        flags: u32,
        cmdline: String,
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

fn default_required_libavb_version_major() -> u32 {
    1
}

/// Serializable AVB footer configuration stored in `amg.json` during `amg unpack`
/// so `amg pack` automatically re-signs with matching AVB parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvbFooterConfig {
    pub partition_name: String,
    pub partition_size: u64,
    #[serde(default = "default_required_libavb_version_major")]
    pub required_libavb_version_major: u32,
    #[serde(default)]
    pub required_libavb_version_minor: u32,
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
                let pk = key.public_blob()?;
                let (h_len, s_len) = match alg {
                    AvbAlgorithmType::MlDsa65 => (0, 3309),
                    AvbAlgorithmType::MlDsa87 => (0, 4627),
                    _ => (if alg.is_sha512() { 64 } else { 32 }, alg.key_bits() / 8),
                };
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
            let (digest, sig) = sign_blocks(effective_alg, &key, &header, &aux_block)?;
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
                AvbDescriptor::Hashtree(ht) => AvbDescriptorInspectInfo::Hashtree {
                    partition_name: ht.partition_name.clone(),
                    image_size: ht.image_size,
                    hash_algorithm: ht.hash_algorithm.clone(),
                    root_digest: hex::encode(&ht.root_digest),
                },
                AvbDescriptor::ChainPartition(cp) => AvbDescriptorInspectInfo::ChainPartition {
                    partition_name: cp.partition_name.clone(),
                    rollback_index_location: cp.rollback_index_location,
                },
                AvbDescriptor::Property { key, value, .. } => AvbDescriptorInspectInfo::Property {
                    key: key.clone(),
                    value: value.clone(),
                },
                AvbDescriptor::KernelCmdline(kc) => AvbDescriptorInspectInfo::KernelCmdline {
                    flags: kc.flags,
                    cmdline: kc.cmdline.clone(),
                },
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
                AvbDescriptor::Hashtree(ht) => VbmetaDescriptorManifest::Hashtree {
                    partition_name: ht.partition_name.clone(),
                    dm_verity_version: ht.dm_verity_version,
                    image_size: ht.image_size,
                    tree_offset: ht.tree_offset,
                    tree_size: ht.tree_size,
                    data_block_size: ht.data_block_size,
                    hash_block_size: ht.hash_block_size,
                    fec_num_roots: ht.fec_num_roots,
                    fec_offset: ht.fec_offset,
                    fec_size: ht.fec_size,
                    hash_algorithm: ht.hash_algorithm.clone(),
                    salt_hex: hex::encode(&ht.salt),
                    root_digest_hex: hex::encode(&ht.root_digest),
                    flags: ht.flags,
                },
                AvbDescriptor::ChainPartition(cp) => VbmetaDescriptorManifest::ChainPartition {
                    partition_name: cp.partition_name.clone(),
                    rollback_index_location: cp.rollback_index_location,
                    flags: cp.flags,
                    public_key_hex: hex::encode(&cp.public_key),
                    public_key_file: None,
                },
                AvbDescriptor::KernelCmdline(kc) => VbmetaDescriptorManifest::KernelCmdline {
                    flags: kc.flags,
                    cmdline: kc.cmdline.clone(),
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
        Self::from_manifest_in_dir(m, None)
    }

    /// Reconstruct a `VbmetaImage` from an unpacked `VbmetaManifest` (`amg.json`),
    /// resolving any `public_key_file` paths relative to `base_dir`.
    pub fn from_manifest_in_dir(m: &VbmetaManifest, base_dir: Option<&Path>) -> Result<Self> {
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
                VbmetaDescriptorManifest::Hashtree {
                    partition_name,
                    dm_verity_version,
                    image_size,
                    tree_offset,
                    tree_size,
                    data_block_size,
                    hash_block_size,
                    fec_num_roots,
                    fec_offset,
                    fec_size,
                    hash_algorithm,
                    salt_hex,
                    root_digest_hex,
                    flags,
                } => {
                    let salt = hex::decode(salt_hex)
                        .map_err(|e| AmgError::Avb(format!("invalid hashtree salt_hex: {e}")))?;
                    let root_digest = hex::decode(root_digest_hex).map_err(|e| {
                        AmgError::Avb(format!("invalid hashtree root_digest_hex: {e}"))
                    })?;
                    descriptors.push(AvbDescriptor::Hashtree(AvbHashtreeDescriptor {
                        dm_verity_version: *dm_verity_version,
                        image_size: *image_size,
                        tree_offset: *tree_offset,
                        tree_size: *tree_size,
                        data_block_size: *data_block_size,
                        hash_block_size: *hash_block_size,
                        fec_num_roots: *fec_num_roots,
                        fec_offset: *fec_offset,
                        fec_size: *fec_size,
                        hash_algorithm: hash_algorithm.clone(),
                        partition_name: partition_name.clone(),
                        salt,
                        root_digest,
                        flags: *flags,
                    }));
                }
                VbmetaDescriptorManifest::ChainPartition {
                    partition_name,
                    rollback_index_location,
                    flags,
                    public_key_hex,
                    public_key_file,
                } => {
                    let public_key = if let Some(pk_file) = public_key_file {
                        let resolved = match base_dir {
                            Some(dir) if !Path::new(pk_file).is_absolute() => dir.join(pk_file),
                            _ => Path::new(pk_file).to_path_buf(),
                        };
                        load_avb_public_key_from_path(&resolved)?
                    } else {
                        hex::decode(public_key_hex).map_err(|e| {
                            AmgError::Avb(format!("invalid chain public_key_hex: {e}"))
                        })?
                    };
                    descriptors.push(AvbDescriptor::ChainPartition(AvbChainPartitionDescriptor {
                        rollback_index_location: *rollback_index_location,
                        partition_name: partition_name.clone(),
                        public_key,
                        flags: *flags,
                    }));
                }
                VbmetaDescriptorManifest::KernelCmdline { flags, cmdline } => {
                    descriptors.push(AvbDescriptor::KernelCmdline(AvbKernelCmdlineDescriptor {
                        flags: *flags,
                        cmdline: cmdline.clone(),
                    }));
                }
                VbmetaDescriptorManifest::Unknown { raw_hex, .. } => {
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

/// Build an `AvbFooterInspectInfo` from an already-parsed `AvbFooter` and `VbmetaImage`.
pub(crate) fn inspect_avb_footer_from_vbmeta(
    footer: &AvbFooter,
    vb: &VbmetaImage,
) -> AvbFooterInspectInfo {
    let (partition_name, hash_algorithm) = vb
        .descriptors
        .iter()
        .find_map(|d| match d {
            AvbDescriptor::Hash(h) => Some((
                Some(h.partition_name.clone()),
                Some(h.hash_algorithm.clone()),
            )),
            AvbDescriptor::Hashtree(ht) => Some((
                Some(ht.partition_name.clone()),
                Some(ht.hash_algorithm.clone()),
            )),
            _ => None,
        })
        .unwrap_or((None, None));

    let key_info = identify_signing_key(vb.algorithm, &vb.public_key);

    AvbFooterInspectInfo {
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
    Ok(Some(inspect_avb_footer_from_vbmeta(&footer, &vb)))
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
        required_libavb_version_major: vb.required_libavb_version_major,
        required_libavb_version_minor: vb.required_libavb_version_minor,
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
        required_libavb_version_major: cfg.required_libavb_version_major,
        required_libavb_version_minor: cfg.required_libavb_version_minor,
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
    let min_end = vbmeta_offset
        .checked_add(vbmeta_bytes.len())
        .and_then(|v| v.checked_add(AVB_FOOTER_SIZE))
        .ok_or_else(|| AmgError::Avb("AVB image size calculation overflowed".to_string()))?;
    let min_total = align4096(min_end) as u64;
    if min_total > cfg.partition_size {
        let excess = min_total - cfg.partition_size;
        return Err(AmgError::Avb(format!(
            "AVB image exceeds partition '{}' capacity: partition_size={} bytes, required={} bytes (payload={} bytes, vbmeta={} bytes, footer={} bytes), exceeds by {} bytes",
            cfg.partition_name,
            cfg.partition_size,
            min_total,
            image_data.len(),
            vbmeta_bytes.len(),
            AVB_FOOTER_SIZE,
            excess
        )));
    }
    let total_size = cfg.partition_size as usize;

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

impl VbmetaImage {
    /// Update matching `AvbHashDescriptor` and `AvbChainPartitionDescriptor` entries in-place
    /// from modified partition images.
    pub fn apply_partition_updates(&mut self, updates: &[(String, Vec<u8>)]) -> Result<()> {
        for (part_name, img_bytes) in updates {
            // If the partition image itself has an AVB footer, hash only the original payload.
            let footer_opt = match AvbFooter::parse_from_image(img_bytes) {
                Some(Ok(f)) if (f.original_image_size as usize) <= img_bytes.len() => Some(f),
                _ => None,
            };
            let payload: &[u8] = match &footer_opt {
                Some(footer) => &img_bytes[..footer.original_image_size as usize],
                None => img_bytes.as_slice(),
            };

            let mut matched = false;
            for desc in &mut self.descriptors {
                match desc {
                    AvbDescriptor::Hash(h) if &h.partition_name == part_name => {
                        h.image_size = payload.len() as u64;
                        h.digest = compute_hash(&h.hash_algorithm, &h.salt, payload)?;
                        matched = true;
                    }
                    AvbDescriptor::ChainPartition(cp) if &cp.partition_name == part_name => {
                        let chained_pk = extract_public_key_from_bytes(img_bytes)?;
                        cp.public_key = chained_pk;
                        matched = true;
                    }
                    _ => {}
                }
            }
            if !matched {
                return Err(AmgError::Avb(format!(
                    "partition '{part_name}' not found in vbmeta hash or chain descriptors"
                )));
            }
        }
        Ok(())
    }
}

/// Infer the AVB partition name strictly from the image's `AvbFooter` descriptor
/// (`Hash` or `Hashtree` descriptor `partition_name`). Returns `None` if the image has
/// no valid AVB footer or no partition descriptor.
pub fn infer_partition_name_from_avb_footer(img_bytes: &[u8]) -> Option<String> {
    let footer = AvbFooter::parse_from_image(img_bytes)?.ok()?;
    let start = footer.vbmeta_offset as usize;
    let end = start.saturating_add(footer.vbmeta_size as usize);
    if end > img_bytes.len() {
        return None;
    }
    let vb = VbmetaImage::parse(&img_bytes[start..end]).ok()?;
    for desc in vb.descriptors {
        match desc {
            AvbDescriptor::Hash(h) if !h.partition_name.is_empty() => {
                return Some(h.partition_name);
            }
            AvbDescriptor::Hashtree(ht) if !ht.partition_name.is_empty() => {
                return Some(ht.partition_name);
            }
            _ => {}
        }
    }
    None
}

/// Update `AvbHashDescriptor` and `AvbChainPartitionDescriptor` entries in `vbmeta.img`
/// from modified partition images and re-sign.
pub fn update_vbmeta_hashes(
    vbmeta_bytes: &[u8],
    updates: &[(String, Vec<u8>)],
    key_path: Option<&Path>,
) -> Result<Vec<u8>> {
    let mut vb = VbmetaImage::parse(vbmeta_bytes)?;
    vb.apply_partition_updates(updates)?;

    let mut signed = vb.build_and_sign(key_path)?;
    if signed.len() < vbmeta_bytes.len() {
        signed.resize(vbmeta_bytes.len(), 0);
    }
    Ok(signed)
}

/// Extract an AVB public key blob from raw bytes representing:
/// - a PKCS#8 ML-DSA private key or a PEM RSA private key (PKCS#8 or PKCS#1),
/// - a PEM RSA public key (SPKI or PKCS#1),
/// - a standalone `vbmeta.img`,
/// - a partition image with an `AvbFooter`, or
/// - an already-encoded `.avbpubkey` binary.
pub fn extract_public_key_from_bytes(data: &[u8]) -> Result<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(data) {
        if text.contains("-----BEGIN") {
            if let Some((_, key)) = parse_mldsa_pem(text)? {
                return key.public_blob();
            }
            if let Ok(priv_key) = load_private_key_pem(text) {
                return encode_avb_public_key(&priv_key.to_public_key());
            }
            if let Ok(pub_key) = PublicKey::from_public_key_pem(text)
                .or_else(|_| PublicKey::from_pkcs1_pem(text))
            {
                return encode_avb_public_key(&pub_key);
            }
            return Err(AmgError::Avb(
                "failed to parse RSA PEM private or public key".to_string(),
            ));
        }
    }

    if data.len() >= 4 && &data[0..4] == AVB_MAGIC {
        let vb = VbmetaImage::parse(data)?;
        if vb.public_key.is_empty() {
            return Err(AmgError::Avb(
                "vbmeta image is unsigned and contains no public key".to_string(),
            ));
        }
        return Ok(vb.public_key);
    }

    if let Some(footer_res) = AvbFooter::parse_from_image(data) {
        let footer = footer_res?;
        let start = footer.vbmeta_offset as usize;
        let end = start + footer.vbmeta_size as usize;
        let vb = VbmetaImage::parse(&data[start..end])?;
        if vb.public_key.is_empty() {
            return Err(AmgError::Avb(
                "image AVB footer vbmeta is unsigned and contains no public key".to_string(),
            ));
        }
        return Ok(vb.public_key);
    }

    if [AvbAlgorithmType::MlDsa65, AvbAlgorithmType::MlDsa87]
        .iter()
        .any(|alg| mldsa_public_key(*alg, data).is_some())
        || decode_avb_public_key(data).is_some()
    {
        return Ok(data.to_vec());
    }

    Err(AmgError::Avb(
        "input is not a valid RSA PEM key, vbmeta.img, AVB-signed image, or .avbpubkey".to_string(),
    ))
}

/// Load an AVB public key blob from `path`.
pub fn load_avb_public_key_from_path(path: &Path) -> Result<Vec<u8>> {
    let bytes = fs::read(path).map_err(|e| {
        AmgError::InvalidArgument(format!("failed to read key file {}: {e}", path.display()))
    })?;
    extract_public_key_from_bytes(&bytes)
}

/// Strip the trailing AVB footer and vbmeta padding from a partition image, returning
/// only the original payload (`0..footer.original_image_size`).
pub fn erase_avb_footer(image_data: &[u8]) -> Result<Vec<u8>> {
    let Some(footer_res) = AvbFooter::parse_from_image(image_data) else {
        return Err(AmgError::Avb(
            "image does not contain an AVB footer".to_string(),
        ));
    };
    let footer = footer_res?;
    let orig_len = footer.original_image_size as usize;
    if orig_len > image_data.len() {
        return Err(AmgError::Avb(format!(
            "AVB footer original_image_size ({orig_len}) exceeds file size ({})",
            image_data.len()
        )));
    }
    Ok(image_data[..orig_len].to_vec())
}

/// Per-partition verification result reported by `amg avb verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AvbVerifyPartitionResult {
    pub partition_name: String,
    pub descriptor_type: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Structured report produced by `amg avb verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AvbVerifyReport {
    pub target: String,
    pub mode: &'static str,
    pub algorithm: &'static str,
    pub signing_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_sha1: Option<String>,
    /// True only for a verified signature. Unsigned (NONE) images return false.
    pub signature_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_key_matched: Option<bool>,
    pub partitions: Vec<AvbVerifyPartitionResult>,
    pub verified: bool,
    pub errors: Vec<String>,
}

/// Verify an AVB 2.0 `vbmeta.img` or a partition image with an `AvbFooter`.
///
/// - Checks RSA signature integrity against the embedded public key (and against `expected_key_path`
///   if supplied).
/// - For footer-signed partition images, checks Hash and Hashtree descriptors.
/// - For standalone `vbmeta.img`, verifies any partition images supplied in `partition_images`
///   (or auto-discovered in `image_path`'s parent directory when `follow_chain` is true) against
///   `Hash`, `Hashtree`, and `ChainPartition` descriptors.
pub fn verify_avb_image(
    image_path: &Path,
    expected_key_path: Option<&Path>,
    partition_images: &[(String, std::path::PathBuf)],
    follow_chain: bool,
) -> Result<AvbVerifyReport> {
    let data = fs::read(image_path)?;
    let expected_pk = match expected_key_path {
        Some(p) => Some(load_avb_public_key_from_path(p)?),
        None => None,
    };

    if data.len() >= 4 && &data[0..4] == AVB_MAGIC {
        let vb = VbmetaImage::parse(&data)?;
        verify_standalone_vbmeta(
            image_path,
            &vb,
            expected_pk.as_deref(),
            partition_images,
            follow_chain,
        )
    } else if let Some(footer_res) = AvbFooter::parse_from_image(&data) {
        let footer = footer_res?;
        verify_footer_image(image_path, &data, &footer, expected_pk.as_deref())
    } else {
        Err(AmgError::Avb(format!(
            "{} is neither a standalone vbmeta.img nor an image with an AVB footer",
            image_path.display()
        )))
    }
}

fn check_vbmeta_integrity(vb: &VbmetaImage, errors: &mut Vec<String>) -> bool {
    if vb.descriptors.iter().any(|d| {
        matches!(
            d,
            AvbDescriptor::Unknown {
                tag: AVB_DESCRIPTOR_TAG_HASHTREE,
                ..
            }
        )
    }) {
        errors.push("malformed Hashtree descriptor".into());
    }
    if vb.algorithm != AvbAlgorithmType::None && vb.signature_valid != Some(true) {
        errors.push("VBMeta signature verification failed".into());
    }
    vb.signature_valid == Some(true)
}

fn verify_hashtree(h: &AvbHashtreeDescriptor, data: &[u8]) -> Result<()> {
    let block = h.data_block_size as usize;
    if h.dm_verity_version != 1
        || h.data_block_size != h.hash_block_size
        || !block.is_power_of_two()
        || block < 512
        || h.image_size == 0
        || !h.image_size.is_multiple_of(block as u64)
        || h.image_size > data.len() as u64
    {
        return Err(AmgError::Avb(
            "unsupported or invalid Hashtree geometry".into(),
        ));
    }
    if h.root_digest.is_empty() {
        return Err(AmgError::Avb("Hashtree root digest unavailable".into()));
    }
    let digest_len = compute_hash(&h.hash_algorithm, &[], &[])?.len();
    let stride = digest_len.next_power_of_two();
    let mut source = &data[..h.image_size as usize];
    let mut tree = if h.tree_size == 0 {
        &[][..]
    } else {
        if h.tree_offset < h.image_size
            || h.tree_offset > data.len() as u64
            || h.tree_size > data.len() as u64 - h.tree_offset
        {
            return Err(AmgError::Avb("invalid Hashtree range".into()));
        }
        &data[h.tree_offset as usize..][..h.tree_size as usize]
    };

    // AVB stores the root level first. Walk backwards, using each verified
    // level as input to the next one without allocating a second tree.
    while source.len() > block {
        let count = source.len() / block;
        let level_size = count.div_ceil(block / stride) * block;
        let start = tree
            .len()
            .checked_sub(level_size)
            .ok_or_else(|| AmgError::Avb("truncated or missing Hashtree".into()))?;
        let (upper, level) = tree.split_at(start);
        for (chunk, slot) in source.chunks_exact(block).zip(level.chunks_exact(stride)) {
            let digest = compute_hash(&h.hash_algorithm, &h.salt, chunk)?;
            if slot[..digest_len] != digest || slot[digest_len..].iter().any(|&b| b != 0) {
                return Err(AmgError::Avb("Hashtree mismatch".into()));
            }
        }
        if level[count * stride..].iter().any(|&b| b != 0) {
            return Err(AmgError::Avb("Hashtree padding mismatch".into()));
        }
        source = level;
        tree = upper;
    }
    if !tree.is_empty() || compute_hash(&h.hash_algorithm, &h.salt, source)? != h.root_digest {
        return Err(AmgError::Avb(
            "Hashtree size or root digest mismatch".into(),
        ));
    }
    Ok(())
}

fn check_hashtree(
    h: &AvbHashtreeDescriptor,
    data: &[u8],
    errors: &mut Vec<String>,
) -> AvbVerifyPartitionResult {
    let result = verify_hashtree(h, data);
    AvbVerifyPartitionResult {
        partition_name: h.partition_name.clone(),
        descriptor_type: "hashtree",
        ok: result.is_ok(),
        detail: match result {
            Ok(()) => format!(
                "{} Hashtree matched ({} bytes)",
                h.hash_algorithm, h.image_size
            ),
            Err(e) => {
                errors.push(format!("partition '{}': {e}", h.partition_name));
                e.to_string()
            }
        },
    }
}

fn verify_footer_image(
    image_path: &Path,
    data: &[u8],
    footer: &AvbFooter,
    expected_pk: Option<&[u8]>,
) -> Result<AvbVerifyReport> {
    let start = footer.vbmeta_offset as usize;
    let end = start + footer.vbmeta_size as usize;
    let vb = VbmetaImage::parse(&data[start..end])?;

    let mut errors = Vec::new();
    let key_info = identify_signing_key(vb.algorithm, &vb.public_key);
    let signature_ok = check_vbmeta_integrity(&vb, &mut errors);

    let expected_key_matched = expected_pk.map(|exp| {
        let m = vb.public_key.as_slice() == exp;
        if !m {
            errors.push("embedded public key does not match --key".to_string());
        }
        m
    });

    let orig_len = footer.original_image_size as usize;
    let mut partitions = Vec::new();
    if orig_len > data.len() {
        errors.push(format!(
            "AVB footer original_image_size ({orig_len}) exceeds file size ({})",
            data.len()
        ));
    } else {
        let payload = &data[..orig_len];
        for desc in &vb.descriptors {
            if let AvbDescriptor::Hashtree(h) = desc {
                partitions.push(check_hashtree(h, &data[..start], &mut errors));
                continue;
            }
            if let AvbDescriptor::Hash(h) = desc {
                let mut ok = true;
                let mut details = Vec::new();
                if h.image_size != footer.original_image_size {
                    ok = false;
                    details.push(format!(
                        "size mismatch: descriptor={} footer={}",
                        h.image_size, footer.original_image_size
                    ));
                }
                match compute_hash(&h.hash_algorithm, &h.salt, payload) {
                    Ok(actual) if actual == h.digest => {
                        details.push(format!(
                            "{} digest matched ({} bytes)",
                            h.hash_algorithm,
                            payload.len()
                        ));
                    }
                    Ok(actual) => {
                        ok = false;
                        details.push(format!(
                            "{} digest mismatch: expected {}, got {}",
                            h.hash_algorithm,
                            hex::encode(&h.digest),
                            hex::encode(&actual)
                        ));
                    }
                    Err(e) => {
                        ok = false;
                        details.push(format!("hash error: {e}"));
                    }
                }
                if !ok {
                    errors.push(format!(
                        "partition '{}': {}",
                        h.partition_name,
                        details.join("; ")
                    ));
                }
                partitions.push(AvbVerifyPartitionResult {
                    partition_name: h.partition_name.clone(),
                    descriptor_type: "hash",
                    ok,
                    detail: details.join("; "),
                });
            }
        }
    }

    if partitions.is_empty() {
        errors.push("no supported partition integrity descriptor in footer".into());
    }
    let verified = errors.is_empty();
    Ok(AvbVerifyReport {
        target: image_path.display().to_string(),
        mode: "footer",
        algorithm: vb.algorithm.as_str(),
        signing_key: key_info.label,
        public_key_sha1: key_info.sha1,
        signature_ok,
        expected_key_matched,
        partitions,
        verified,
        errors,
    })
}

fn verify_standalone_vbmeta(
    image_path: &Path,
    vb: &VbmetaImage,
    expected_pk: Option<&[u8]>,
    partition_images: &[(String, std::path::PathBuf)],
    follow_chain: bool,
) -> Result<AvbVerifyReport> {
    let mut errors = Vec::new();
    let key_info = identify_signing_key(vb.algorithm, &vb.public_key);
    let signature_ok = check_vbmeta_integrity(&vb, &mut errors);

    let expected_key_matched = expected_pk.map(|exp| {
        let m = vb.public_key.as_slice() == exp;
        if !m {
            errors.push("VBMeta public key does not match --key".to_string());
        }
        m
    });

    let parent_dir = image_path.parent().filter(|p| !p.as_os_str().is_empty());
    let resolve_part_path = |part_name: &str| -> Option<std::path::PathBuf> {
        if let Some((_, p)) = partition_images.iter().find(|(n, _)| n == part_name) {
            return Some(p.clone());
        }
        if follow_chain {
            let candidate = match parent_dir {
                Some(d) => d.join(format!("{part_name}.img")),
                None => std::path::PathBuf::from(format!("{part_name}.img")),
            };
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    };

    let mut partitions = Vec::new();

    for desc in &vb.descriptors {
        match desc {
            AvbDescriptor::Hashtree(h) => {
                if let Some(path) = resolve_part_path(&h.partition_name) {
                    partitions.push(check_hashtree(h, &fs::read(path)?, &mut errors));
                }
            }
            AvbDescriptor::Hash(h) => {
                let Some(part_path) = resolve_part_path(&h.partition_name) else {
                    continue;
                };
                let part_bytes = fs::read(&part_path)?;
                let payload: &[u8] = match AvbFooter::parse_from_image(&part_bytes) {
                    Some(Ok(f)) if (f.original_image_size as usize) <= part_bytes.len() => {
                        &part_bytes[..f.original_image_size as usize]
                    }
                    _ => part_bytes.as_slice(),
                };
                let mut ok = true;
                let mut details = Vec::new();
                if payload.len() as u64 != h.image_size {
                    ok = false;
                    details.push(format!(
                        "size mismatch: descriptor={} actual={}",
                        h.image_size,
                        payload.len()
                    ));
                }
                match compute_hash(&h.hash_algorithm, &h.salt, payload) {
                    Ok(actual) if actual == h.digest => {
                        details.push(format!(
                            "{} digest matched ({})",
                            h.hash_algorithm,
                            part_path.display()
                        ));
                    }
                    Ok(actual) => {
                        ok = false;
                        details.push(format!(
                            "{} digest mismatch: expected {}, got {}",
                            h.hash_algorithm,
                            hex::encode(&h.digest),
                            hex::encode(&actual)
                        ));
                    }
                    Err(e) => {
                        ok = false;
                        details.push(format!("hash error: {e}"));
                    }
                }
                if !ok {
                    errors.push(format!(
                        "partition '{}': {}",
                        h.partition_name,
                        details.join("; ")
                    ));
                }
                partitions.push(AvbVerifyPartitionResult {
                    partition_name: h.partition_name.clone(),
                    descriptor_type: "hash",
                    ok,
                    detail: details.join("; "),
                });
            }
            AvbDescriptor::ChainPartition(cp) => {
                let Some(part_path) = resolve_part_path(&cp.partition_name) else {
                    continue;
                };
                let chain_bytes = fs::read(&part_path)?;
                let mut ok = true;
                let mut details = Vec::new();

                let chained_vb = if chain_bytes.len() >= 4 && &chain_bytes[0..4] == AVB_MAGIC {
                    VbmetaImage::parse(&chain_bytes)
                } else if let Some(footer_res) = AvbFooter::parse_from_image(&chain_bytes) {
                    let footer = footer_res?;
                    let start = footer.vbmeta_offset as usize;
                    let end = start + footer.vbmeta_size as usize;
                    // Also verify the footer's own payload hash
                    let sub_report =
                        verify_footer_image(&part_path, &chain_bytes, &footer, Some(&cp.public_key))?;
                    if !sub_report.verified {
                        ok = false;
                        details.extend(sub_report.errors);
                    }
                    VbmetaImage::parse(&chain_bytes[start..end])
                } else {
                    Err(AmgError::Avb(format!(
                        "{} has neither vbmeta header nor AVB footer",
                        part_path.display()
                    )))
                };

                match chained_vb {
                    Ok(cvb) => {
                        if cvb.public_key != cp.public_key {
                            ok = false;
                            details.push("chained partition public key mismatch".to_string());
                        }
                        if cvb.signature_valid == Some(false) {
                            ok = false;
                            details.push("chained partition signature invalid".to_string());
                        }
                        if ok {
                            details.push(format!(
                                "chain key & signature verified ({})",
                                part_path.display()
                            ));
                        }
                    }
                    Err(e) => {
                        ok = false;
                        details.push(format!("failed to parse chained vbmeta: {e}"));
                    }
                }
                if !ok {
                    errors.push(format!(
                        "chain partition '{}': {}",
                        cp.partition_name,
                        details.join("; ")
                    ));
                }
                partitions.push(AvbVerifyPartitionResult {
                    partition_name: cp.partition_name.clone(),
                    descriptor_type: "chain_partition",
                    ok,
                    detail: details.join("; "),
                });
            }
            _ => {}
        }
    }

    // Warn/error if user explicitly passed --image <part>=<path> for a partition not present in vbmeta.
    for (part_name, _) in partition_images {
        if !partitions.iter().any(|p| &p.partition_name == part_name) {
            errors.push(format!(
                "partition '{part_name}' specified via --image was not found in vbmeta descriptors"
            ));
        }
    }

    let verified = errors.is_empty();
    Ok(AvbVerifyReport {
        target: image_path.display().to_string(),
        mode: "vbmeta",
        algorithm: vb.algorithm.as_str(),
        signing_key: key_info.label,
        public_key_sha1: key_info.sha1,
        signature_ok,
        expected_key_matched,
        partitions,
        verified,
        errors,
    })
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

fn load_private_key_pem(pem: &str) -> Result<PrivateKey> {
    PrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| PrivateKey::from_pkcs1_pem(pem))
        .map_err(|e| AmgError::Avb(format!("failed to parse RSA PEM private key: {e}")))
}

enum SigningKey {
    Rsa(Box<PrivateKey>),
    MlDsa65(ml_dsa::SigningKey<ml_dsa::MlDsa65>),
    MlDsa87(ml_dsa::SigningKey<ml_dsa::MlDsa87>),
}

impl SigningKey {
    fn public_blob(&self) -> Result<Vec<u8>> {
        use ml_dsa::Keypair;
        let public = match self {
            Self::Rsa(k) => return encode_avb_public_key(&k.to_public_key()),
            Self::MlDsa65(k) => k.verifying_key().encode().to_vec(),
            Self::MlDsa87(k) => k.verifying_key().encode().to_vec(),
        };
        let mut blob = (public.len() as u32).to_be_bytes().to_vec();
        blob.extend_from_slice(&public);
        Ok(blob)
    }
}

// AOSP uses PKCS#8 with both the seed and expanded key. Also accept the
// seed-only form used by other RFC 9881 implementations.
fn parse_mldsa_pem(pem: &str) -> Result<Option<(AvbAlgorithmType, SigningKey)>> {
    use rsa::pkcs8::{
        der::{asn1::OctetStringRef, Reader, SliceReader},
        PrivateKeyInfoRef, SecretDocument,
    };
    let Ok(("PRIVATE KEY", doc)) = SecretDocument::from_pem(pem) else {
        return Ok(None);
    };
    let Ok(info) = doc.decode_msg::<PrivateKeyInfoRef>() else {
        return Ok(None);
    };
    let alg = match info.algorithm.oid.to_string().as_str() {
        "2.16.840.1.101.3.4.3.18" => AvbAlgorithmType::MlDsa65,
        "2.16.840.1.101.3.4.3.19" => AvbAlgorithmType::MlDsa87,
        _ => return Ok(None),
    };
    let invalid = || AmgError::Avb(format!("invalid {} PKCS#8 key", alg.as_str()));
    if info.algorithm.parameters.is_some() {
        return Err(invalid());
    }
    let (seed, expanded) = match info.private_key.as_bytes() {
        [0x80, 32, seed @ ..] => (seed, None),
        bytes => {
            let mut reader = SliceReader::new(bytes).map_err(|_| invalid())?;
            let (s, e) = reader
                .sequence(|r| {
                    let s = r.decode::<&OctetStringRef>()?.as_bytes();
                    let e = r.decode::<&OctetStringRef>()?.as_bytes();
                    Ok((s, e))
                })
                .map_err(|_: rsa::pkcs8::der::Error| invalid())?;
            if !reader.is_finished() {
                return Err(invalid());
            }
            (s, Some(e))
        }
    };
    let seed = ml_dsa::Seed::try_from(seed).map_err(|_| invalid())?;
    fn from_seed<P: ml_dsa::MlDsaParams>(
        seed: &ml_dsa::Seed,
        expanded: Option<&[u8]>,
    ) -> Result<ml_dsa::SigningKey<P>> {
        let key = ml_dsa::SigningKey::<P>::from_seed(seed);
        // Only for checking the redundant OpenSSL expanded encoding.
        #[allow(deprecated)]
        if expanded.is_some_and(|bytes| key.expanded_key().to_expanded().as_slice() != bytes) {
            return Err(AmgError::Avb(
                "ML-DSA seed and expanded key disagree".into(),
            ));
        }
        Ok(key)
    }
    let key = match alg {
        AvbAlgorithmType::MlDsa65 => SigningKey::MlDsa65(from_seed(&seed, expanded)?),
        AvbAlgorithmType::MlDsa87 => SigningKey::MlDsa87(from_seed(&seed, expanded)?),
        _ => unreachable!(),
    };
    Ok(Some((alg, key)))
}

fn resolve_signing_key(
    requested_alg: AvbAlgorithmType,
    key_path: Option<&Path>,
) -> Result<(AvbAlgorithmType, Option<SigningKey>)> {
    use std::borrow::Cow;
    use AvbAlgorithmType::*;
    let pem = if let Some(path) = key_path {
        Cow::Owned(fs::read_to_string(path).map_err(|e| {
            AmgError::InvalidArgument(format!("failed to read PEM key {}: {e}", path.display()))
        })?)
    } else {
        Cow::Borrowed(match requested_alg {
            None => return Ok((requested_alg, Option::None)),
            MlDsa65 => DEFAULT_TESTKEY_MLDSA65_PEM,
            MlDsa87 => DEFAULT_TESTKEY_MLDSA87_PEM,
            Sha256Rsa2048 | Sha512Rsa2048 => DEFAULT_TESTKEY_RSA2048_PEM,
            Sha256Rsa4096 | Sha512Rsa4096 => DEFAULT_TESTKEY_RSA4096_PEM,
            Sha256Rsa8192 | Sha512Rsa8192 => DEFAULT_TESTKEY_RSA8192_PEM,
        })
    };
    if let Some((alg, key)) = parse_mldsa_pem(&pem)? {
        if requested_alg != None && requested_alg != alg {
            return Err(AmgError::Avb(format!(
                "{} key cannot sign {}",
                alg.as_str(),
                requested_alg.as_str()
            )));
        }
        return Ok((alg, Some(key)));
    }
    if requested_alg.mldsa_key_size().is_some() {
        return Err(AmgError::Avb(format!(
            "expected {} private key",
            requested_alg.as_str()
        )));
    }
    let key = load_private_key_pem(&pem)?;
    let base = if requested_alg == None {
        Sha256Rsa2048
    } else {
        requested_alg
    };
    Ok((
        base.with_key_bits(key.size() * 8)?,
        Some(SigningKey::Rsa(Box::new(key))),
    ))
}

/// Encode a `PublicKey` into AOSP `AvbRSAPublicKeyHeader` binary format.
fn encode_avb_public_key(pub_key: &PublicKey) -> Result<Vec<u8>> {
    let key_bytes = pub_key.size();
    let key_bits = (key_bytes * 8) as u32;
    let n = pub_key.n();

    let n_be = n.to_be_bytes();
    let n_be_trimmed = n_be
        .iter()
        .position(|&b| b != 0)
        .map_or(&n_be[..0], |i| &n_be[i..]);
    if n_be_trimmed.len() > key_bytes {
        return Err(AmgError::Avb("RSA modulus exceeds key size".into()));
    }
    let mut modulus = vec![0u8; key_bytes];
    modulus[key_bytes - n_be_trimmed.len()..].copy_from_slice(n_be_trimmed);

    // n0inv = -n^{-1} mod 2^32
    let n_low32 = u32::from_be_bytes(modulus[key_bytes - 4..].try_into().unwrap());
    let n0inv = compute_n0inv(n_low32);

    // rr = R^2 mod n, where R = 2^key_bits
    let wide_bits = 2 * key_bits + 64;
    let r2 = BoxedUint::one_with_precision(wide_bits)
        .shl_vartime(2 * key_bits)
        .ok_or_else(|| AmgError::Avb("RSA RR shift overflow".into()))?;
    let n_wide = BoxedUint::from_be_slice(&modulus, wide_bits)
        .map_err(|e| AmgError::Avb(format!("RSA modulus resize failed: {e}")))?;
    let n_nz = n_wide
        .to_nz()
        .into_option()
        .ok_or_else(|| AmgError::Avb("RSA modulus is zero".into()))?;
    let rr_val = r2.rem_vartime(&n_nz);
    let rr_be = rr_val.to_be_bytes();
    let rr_trimmed = rr_be
        .iter()
        .position(|&b| b != 0)
        .map_or(&rr_be[..0], |i| &rr_be[i..]);
    let mut rr = vec![0u8; key_bytes];
    rr[key_bytes - rr_trimmed.len()..].copy_from_slice(rr_trimmed);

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

fn decode_avb_public_key(pk_bytes: &[u8]) -> Option<PublicKey> {
    if pk_bytes.len() < 8 {
        return None;
    }
    let key_bits = read_u32_be(pk_bytes, 0) as usize;
    let key_bytes = key_bits / 8;
    // RSA AVB blobs contain the modulus and RR, both exactly key_bytes long.
    // Do not reinterpret a truncated ML-DSA length header as an RSA bit count.
    if !matches!(key_bits, 2048 | 4096 | 8192) || pk_bytes.len() != 8 + 2 * key_bytes {
        return None;
    }
    let n = BoxedUint::from_be_slice(&pk_bytes[8..8 + key_bytes], key_bits as u32).ok()?;
    let e = BoxedUint::from(65537u32);
    PublicKey::new_with_size_limits(n, e, 2048..=8192).ok()
}

// AvbMLDSAPublicKeyHeader holds a big-endian byte count, not RSA modulus bits.
fn mldsa_public_key(alg: AvbAlgorithmType, blob: &[u8]) -> Option<&[u8]> {
    let size = alg.mldsa_key_size()?;
    (blob.len() == size + 4 && read_u32_be(blob, 0) as usize == size).then(|| &blob[4..])
}

fn verify_mldsa<P: ml_dsa::MlDsaParams>(key: &[u8], sig: &[u8], parts: &[&[u8]]) -> bool {
    use ml_dsa::{signature::MultipartVerifier, KeyInit, Signature, VerifyingKey};
    let Ok(key) = VerifyingKey::<P>::new_from_slice(key) else {
        return false;
    };
    let Ok(signature) = Signature::<P>::try_from(sig) else {
        return false;
    };
    key.multipart_verify(parts, &signature).is_ok()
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
    if algorithm.mldsa_key_size().is_some() {
        let Some(key) = mldsa_public_key(algorithm, public_key_bytes) else {
            return Some(false);
        };
        let parts = [header, aux_block];
        return Some(
            expected_hash.is_empty()
                && match algorithm {
                    AvbAlgorithmType::MlDsa65 => {
                        verify_mldsa::<ml_dsa::MlDsa65>(key, signature, &parts)
                    }
                    AvbAlgorithmType::MlDsa87 => {
                        verify_mldsa::<ml_dsa::MlDsa87>(key, signature, &parts)
                    }
                    _ => unreachable!(),
                },
        );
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

fn sign_blocks(
    algorithm: AvbAlgorithmType,
    key: &SigningKey,
    header: &[u8],
    auxiliary: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    use ml_dsa::signature::MultipartSigner;
    let parts = [header, auxiliary];
    let key = match key {
        SigningKey::MlDsa65(k) => return Ok((vec![], k.multipart_sign(&parts).encode().to_vec())),
        SigningKey::MlDsa87(k) => return Ok((vec![], k.multipart_sign(&parts).encode().to_vec())),
        SigningKey::Rsa(k) => k,
    };
    let (hash, scheme) = if algorithm.is_sha512() {
        (
            Sha512::new()
                .chain_update(header)
                .chain_update(auxiliary)
                .finalize()
                .to_vec(),
            Pkcs1v15Sign::new::<Sha512>(),
        )
    } else {
        (
            Sha256::new()
                .chain_update(header)
                .chain_update(auxiliary)
                .finalize()
                .to_vec(),
            Pkcs1v15Sign::new::<Sha256>(),
        )
    };
    let sig = key
        .sign(scheme, &hash)
        .map_err(|e| AmgError::Avb(format!("VBMeta signing failed: {e}")))?;
    Ok((hash, sig))
}

/// Outcome of in-place re-signing a linked VBMeta block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkedSignOutcome {
    Unsigned,
    MatchedOriginal {
        algorithm: &'static str,
        key_label: String,
    },
    KeyChanged {
        algorithm: &'static str,
        original_label: String,
        new_label: String,
        fallback_testkey: bool,
    },
}

fn resign_linked_vbmeta_inplace(
    bytes: &mut [u8],
    vb: &VbmetaImage,
    aux: usize,
    end: usize,
    key_path: Option<&Path>,
) -> Result<LinkedSignOutcome> {
    if vb.algorithm == AvbAlgorithmType::None {
        return Ok(LinkedSignOutcome::Unsigned);
    }
    let (alg, key) = resolve_signing_key(vb.algorithm, key_path)?;
    let key = key.ok_or_else(|| {
        AmgError::Avb(format!(
            "no signing key available for {}",
            vb.algorithm.as_str()
        ))
    })?;
    if alg != vb.algorithm {
        return Err(AmgError::Avb(format!(
            "signing key algorithm {} does not match original {}",
            alg.as_str(),
            vb.algorithm.as_str()
        )));
    }
    let new_pk = key.public_blob()?;
    let pk_offset = aux + read_u64_be(bytes, 64) as usize;
    let pk_size = read_u64_be(bytes, 72) as usize;
    if new_pk.len() != pk_size || pk_offset + pk_size > end {
        return Err(AmgError::Avb(format!(
            "signing key public blob size ({}) does not match original ({pk_size})",
            new_pk.len()
        )));
    }
    let key_matched = new_pk == vb.public_key;
    if !key_matched {
        bytes[pk_offset..pk_offset + pk_size].copy_from_slice(&new_pk);
    }

    let (hash, sig) = sign_blocks(
        vb.algorithm,
        &key,
        &bytes[..AVB_VBMETA_HEADER_SIZE],
        &bytes[aux..end],
    )?;
    for (offset, value) in [(32, hash), (48, sig)] {
        let start = AVB_VBMETA_HEADER_SIZE + read_u64_be(bytes, offset) as usize;
        if read_u64_be(bytes, offset + 8) != value.len() as u64 {
            return Err(AmgError::Avb("invalid authentication field size".into()));
        }
        bytes[start..start + value.len()].copy_from_slice(&value);
    }
    let checked = VbmetaImage::parse(bytes)?;
    if checked.signature_valid != Some(true) || checked.public_key != new_pk {
        return Err(AmgError::Avb("linked signature verification failed".into()));
    }

    let new_info = identify_signing_key(vb.algorithm, &new_pk);
    if key_matched {
        Ok(LinkedSignOutcome::MatchedOriginal {
            algorithm: vb.algorithm.as_str(),
            key_label: new_info.label,
        })
    } else {
        let orig_info = identify_signing_key(vb.algorithm, &vb.public_key);
        Ok(LinkedSignOutcome::KeyChanged {
            algorithm: vb.algorithm.as_str(),
            original_label: orig_info.label,
            new_label: new_info.label,
            fallback_testkey: key_path.is_none(),
        })
    }
}

/// Update only the target Hash descriptor and authentication fields. Re-encoding
/// the whole auxiliary block could normalize unrelated descriptors and padding.
pub(crate) fn update_linked_hash(
    bytes: &mut [u8],
    index: usize,
    payload: &[u8],
    key_path: Option<&Path>,
) -> Result<LinkedSignOutcome> {
    let vb = VbmetaImage::parse(bytes)?;
    let Some(AvbDescriptor::Hash(h)) = vb.descriptors.get(index) else {
        return Err(AmgError::Avb("expected linked hash descriptor".into()));
    };
    let digest = compute_hash(&h.hash_algorithm, &h.salt, payload)?;
    if h.image_size == payload.len() as u64 && h.digest == digest {
        return Ok(LinkedSignOutcome::Unsigned);
    }
    if h.digest.len() != digest.len() {
        return Err(AmgError::Avb("unsupported linked digest length".into()));
    }
    // parse() has validated all block ranges and the descriptor list.
    let aux = AVB_VBMETA_HEADER_SIZE + read_u64_be(bytes, 12) as usize;
    let end = aux + read_u64_be(bytes, 20) as usize;
    let mut pos = aux + read_u64_be(bytes, 96) as usize;
    for _ in 0..index {
        pos += 16 + read_u64_be(bytes, pos + 8) as usize;
    }
    let start = pos + 132 + read_u32_be(bytes, pos + 56) as usize + h.salt.len();
    write_u64_be(bytes, pos + 16, payload.len() as u64);
    bytes[start..start + digest.len()].copy_from_slice(&digest);
    resign_linked_vbmeta_inplace(bytes, &vb, aux, end, key_path)
}

/// Update only the target ChainPartition descriptor's public key and re-sign in-place.
pub(crate) fn update_linked_chain_pubkey(
    bytes: &mut [u8],
    index: usize,
    new_child_pk: &[u8],
    key_path: Option<&Path>,
) -> Result<LinkedSignOutcome> {
    let vb = VbmetaImage::parse(bytes)?;
    let Some(AvbDescriptor::ChainPartition(cp)) = vb.descriptors.get(index) else {
        return Err(AmgError::Avb(
            "expected linked chain_partition descriptor".into(),
        ));
    };
    if cp.public_key == new_child_pk {
        return Ok(LinkedSignOutcome::Unsigned);
    }
    if cp.public_key.len() != new_child_pk.len() {
        return Err(AmgError::Avb(format!(
            "chained public key size ({}) does not match original ({})",
            new_child_pk.len(),
            cp.public_key.len()
        )));
    }
    let aux = AVB_VBMETA_HEADER_SIZE + read_u64_be(bytes, 12) as usize;
    let end = aux + read_u64_be(bytes, 20) as usize;
    let mut pos = aux + read_u64_be(bytes, 96) as usize;
    for _ in 0..index {
        pos += 16 + read_u64_be(bytes, pos + 8) as usize;
    }
    let part_len = read_u32_be(bytes, pos + 20) as usize;
    let pk_len = read_u32_be(bytes, pos + 24) as usize;
    let pk_start = pos + 92 + part_len;
    if pk_len != new_child_pk.len() || pk_start + pk_len > end {
        return Err(AmgError::Avb("invalid chain_partition public key range".into()));
    }
    bytes[pk_start..pk_start + pk_len].copy_from_slice(new_child_pk);
    resign_linked_vbmeta_inplace(bytes, &vb, aux, end, key_path)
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
        if total > data.len() - pos {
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
    // Malformed lengths must not overflow while probing an adjacent vbmeta.
    if key_len.saturating_add(val_len).saturating_add(34) > raw.len() {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_PROPERTY,
            raw: raw.to_vec(),
        };
    }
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
    let dm_verity_version = read_u32_be(raw, 16);
    let image_size = read_u64_be(raw, 20);
    let tree_offset = read_u64_be(raw, 28);
    let tree_size = read_u64_be(raw, 36);
    let data_block_size = read_u32_be(raw, 44);
    let hash_block_size = read_u32_be(raw, 48);
    let fec_num_roots = read_u32_be(raw, 52);
    let fec_offset = read_u64_be(raw, 56);
    let fec_size = read_u64_be(raw, 64);
    let hash_algorithm = read_cstr(&raw[72..104]);
    let part_len = read_u32_be(raw, 104) as usize;
    let salt_len = read_u32_be(raw, 108) as usize;
    let root_digest_len = read_u32_be(raw, 112) as usize;
    let flags = read_u32_be(raw, 116);

    let part_start = 180;
    let salt_start = part_start + part_len;
    let digest_start = salt_start + salt_len;
    if digest_start + root_digest_len > raw.len() {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_HASHTREE,
            raw: raw.to_vec(),
        };
    }

    let partition_name = String::from_utf8_lossy(&raw[part_start..salt_start]).into_owned();
    let salt = raw[salt_start..digest_start].to_vec();
    let root_digest = raw[digest_start..digest_start + root_digest_len].to_vec();

    AvbDescriptor::Hashtree(AvbHashtreeDescriptor {
        dm_verity_version,
        image_size,
        tree_offset,
        tree_size,
        data_block_size,
        hash_block_size,
        fec_num_roots,
        fec_offset,
        fec_size,
        hash_algorithm,
        partition_name,
        salt,
        root_digest,
        flags,
    })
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
    let Some(cmd_slice) = raw.get(24..24 + len) else {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_KERNEL_CMDLINE,
            raw: raw.to_vec(),
        };
    };
    let cmdline = String::from_utf8_lossy(cmd_slice).into_owned();
    AvbDescriptor::KernelCmdline(AvbKernelCmdlineDescriptor { flags, cmdline })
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
    let pk_len = read_u32_be(raw, 24) as usize;
    let flags = read_u32_be(raw, 28);

    let pk_start = 92 + part_len;
    if pk_start + pk_len > raw.len() {
        return AvbDescriptor::Unknown {
            tag: AVB_DESCRIPTOR_TAG_CHAIN_PARTITION,
            raw: raw.to_vec(),
        };
    }
    let partition_name = String::from_utf8_lossy(&raw[92..pk_start]).into_owned();
    let public_key = raw[pk_start..pk_start + pk_len].to_vec();
    AvbDescriptor::ChainPartition(AvbChainPartitionDescriptor {
        rollback_index_location,
        partition_name,
        public_key,
        flags,
    })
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
    fn vbmeta_sign_and_verify_builtin_keys() {
        let salt = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let payload = b"FAKE_BOOT_IMAGE_BYTES";
        let digest = compute_hash("sha256", &salt, payload).unwrap();

        for alg in [
            AvbAlgorithmType::Sha256Rsa2048,
            AvbAlgorithmType::Sha256Rsa4096,
            AvbAlgorithmType::Sha512Rsa2048,
            AvbAlgorithmType::Sha512Rsa4096,
            AvbAlgorithmType::MlDsa65,
            AvbAlgorithmType::MlDsa87,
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
            assert_eq!(
                parsed.signature_valid,
                Some(true),
                "signature invalid for {alg:?}"
            );
            assert_eq!(parsed.descriptors.len(), 1);
            if alg.mldsa_key_size().is_some() {
                let mut updated = bytes;
                update_linked_hash(&mut updated, 0, b"edited payload", None).unwrap();
                let checked = VbmetaImage::parse(&updated).unwrap();
                assert_eq!(checked.signature_valid, Some(true));
                assert_eq!(checked.public_key, parsed.public_key);
                assert_ne!(checked.signature, parsed.signature);
            }
        }
    }

    #[test]
    fn aosp_mldsa_fingerprints_match_avbtool() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.pem");
        for (alg, pem, sha1, name) in [
            (
                AvbAlgorithmType::MlDsa65,
                DEFAULT_TESTKEY_MLDSA65_PEM,
                "8c9fdad9320bcf548d6367c20fdc71c14dd5b227",
                "AOSP testkey_mldsa65",
            ),
            (
                AvbAlgorithmType::MlDsa87,
                DEFAULT_TESTKEY_MLDSA87_PEM,
                "a30172810d75ae08679102fcd36905003db8d5e8",
                "AOSP testkey_mldsa87",
            ),
        ] {
            let pk = extract_public_key_from_bytes(pem.as_bytes()).unwrap();
            let info = identify_signing_key(alg, &pk);
            assert_eq!(info.sha1.as_deref(), Some(sha1));
            assert!(info.is_known && info.is_builtin && info.label.contains(name));
            assert!(describe_signing_key_match(alg, Some(sha1), None).unwrap().1);
            fs::write(&path, pem).unwrap();
            assert!(
                describe_signing_key_match(alg, Some(sha1), Some(&path))
                    .unwrap()
                    .1
            );
        }
        assert!(resolve_signing_key(AvbAlgorithmType::MlDsa65, Some(&path)).is_err());
    }

    #[test]
    fn avb_footer_attach_extract_and_verify() {
        let raw_img = vec![0x42u8; 8192];
        // Intentionally non-alphabetical order (os_version before fingerprint) to verify exact order preservation.
        let props = vec![
            (
                "com.android.build.boot.os_version".to_string(),
                "14".to_string(),
            ),
            (
                "com.android.build.boot.fingerprint".to_string(),
                "vendor/device:14".to_string(),
            ),
            (
                "com.android.build.boot.security_patch".to_string(),
                "2024-06-05".to_string(),
            ),
        ];

        let cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 65536,
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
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
    fn kodiak_public_keys_are_known_and_distinct() {
        let root = include_bytes!("../../assets/avb/kodiak-vbmeta.avbpubkey");
        let system = include_bytes!("../../assets/avb/kodiak-vbmeta_system.avbpubkey");
        assert_ne!(root, system);
        for (key, usage) in [(root, "vbmeta / boot"), (system, "vbmeta_system")] {
            let info = identify_signing_key(AvbAlgorithmType::MlDsa65, key);
            assert!(info.is_known && !info.is_builtin);
            assert!(info.label.contains("kodiak") && info.label.contains(usage));
            assert_eq!(extract_public_key_from_bytes(key).unwrap(), key.as_slice());
            assert!(!identify_signing_key(AvbAlgorithmType::MlDsa87, key).is_known);
            assert!(extract_public_key_from_bytes(&key[..1955]).is_err());
        }
    }

    #[test]
    fn mldsa_verifies_header_and_auxiliary_block() {
        use ml_dsa::{Keypair, Signer, SigningKey};
        fn check<P: ml_dsa::MlDsaParams>(alg: AvbAlgorithmType) {
            let sk = SigningKey::<P>::from_seed(&[42; 32].into());
            let public = sk.verifying_key().encode();
            let mut key = (public.len() as u32).to_be_bytes().to_vec();
            key.extend_from_slice(&public);
            let signature = sk.sign(b"headeraux").encode();
            let valid = |key: &[u8], sig: &[u8], aux: &[u8]| {
                verify_vbmeta_signature(alg, b"header", aux, &[], sig, key)
            };
            assert_eq!(valid(&key, &signature, b"aux"), Some(true));
            assert_eq!(valid(&key, &signature, b"bad"), Some(false));
            assert_eq!(valid(&key, &signature[1..], b"aux"), Some(false));
            key[3] ^= 1;
            assert_eq!(valid(&key, &signature, b"aux"), Some(false));
            assert!(resolve_signing_key(alg, None).is_ok());
            assert!(alg.with_key_bits(4096).is_err());
            assert_eq!(AvbAlgorithmType::from_u32(alg.to_u32()).unwrap(), alg);
        }
        check::<ml_dsa::MlDsa65>(AvbAlgorithmType::MlDsa65);
        check::<ml_dsa::MlDsa87>(AvbAlgorithmType::MlDsa87);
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
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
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

    #[test]
    fn vbmeta_manifest_edits_all_descriptor_types_roundtrip() {
        let key2048 = load_private_key_pem(DEFAULT_TESTKEY_RSA2048_PEM).unwrap();
        let pk2048 = encode_avb_public_key(&key2048.to_public_key()).unwrap();
        let key4096 = load_private_key_pem(DEFAULT_TESTKEY_RSA4096_PEM).unwrap();
        let pk4096 = encode_avb_public_key(&key4096.to_public_key()).unwrap();

        let prop_raw = encode_property_descriptor("com.android.build.test", "1").unwrap();
        let vb = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            rollback_index: 5,
            flags: 0,
            rollback_index_location: 0,
            release_string: "avbtool 1.2.0".to_string(),
            descriptors: vec![
                AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: 4096,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: "boot".to_string(),
                    salt: vec![0x11, 0x22],
                    digest: vec![0xAA; 32],
                    flags: 0,
                }),
                AvbDescriptor::Hashtree(AvbHashtreeDescriptor {
                    dm_verity_version: 1,
                    image_size: 1024 * 1024,
                    tree_offset: 1024 * 1024,
                    tree_size: 16384,
                    data_block_size: 4096,
                    hash_block_size: 4096,
                    fec_num_roots: 2,
                    fec_offset: 1024 * 1024 + 16384,
                    fec_size: 8192,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: "system".to_string(),
                    salt: vec![0x33, 0x44],
                    root_digest: vec![0xBB; 32],
                    flags: 1,
                }),
                AvbDescriptor::ChainPartition(AvbChainPartitionDescriptor {
                    rollback_index_location: 2,
                    partition_name: "vbmeta_system".to_string(),
                    public_key: pk2048.clone(),
                    flags: 0,
                }),
                AvbDescriptor::KernelCmdline(AvbKernelCmdlineDescriptor {
                    flags: 1,
                    cmdline: "androidboot.veritymode=enforcing".to_string(),
                }),
                AvbDescriptor::Property {
                    key: "com.android.build.test".to_string(),
                    value: "1".to_string(),
                    raw: prop_raw,
                },
            ],
            public_key: Vec::new(),
            public_key_metadata: Vec::new(),
            hash: Vec::new(),
            signature: Vec::new(),
            signature_valid: None,
            original_size: 0,
        };

        let raw_orig = vb.build_and_sign(None).unwrap();
        let parsed = VbmetaImage::parse(&raw_orig).unwrap();
        assert_eq!(parsed.signature_valid, Some(true));

        // 1. Unmodified manifest roundtrip must be 0-byte diff.
        let manifest = parsed.to_manifest("vbmeta.img").unwrap();
        let json_str = serde_json::to_string_pretty(&manifest).unwrap();
        let mut edited_manifest: VbmetaManifest = serde_json::from_str(&json_str).unwrap();
        let repacked_unmodified = VbmetaImage::from_manifest(&edited_manifest)
            .unwrap()
            .build_and_sign(None)
            .unwrap();
        assert_eq!(repacked_unmodified, raw_orig);

        // 2. Edit Hashtree, ChainPartition, and KernelCmdline in amg.json manifest and repack.
        for desc in &mut edited_manifest.descriptors {
            match desc {
                VbmetaDescriptorManifest::Hashtree {
                    image_size,
                    root_digest_hex,
                    ..
                } => {
                    *image_size = 2 * 1024 * 1024;
                    *root_digest_hex = hex::encode([0xCCu8; 32]);
                }
                VbmetaDescriptorManifest::ChainPartition {
                    rollback_index_location,
                    public_key_hex,
                    ..
                } => {
                    *rollback_index_location = 7;
                    *public_key_hex = hex::encode(&pk4096);
                }
                VbmetaDescriptorManifest::KernelCmdline { flags, cmdline } => {
                    *flags = 2;
                    *cmdline = "androidboot.veritymode=disabled".to_string();
                }
                _ => {}
            }
        }

        let repacked_edited = VbmetaImage::from_manifest(&edited_manifest)
            .unwrap()
            .build_and_sign(None)
            .unwrap();
        let parsed_edited = VbmetaImage::parse(&repacked_edited).unwrap();
        assert_eq!(parsed_edited.signature_valid, Some(true));

        match &parsed_edited.descriptors[1] {
            AvbDescriptor::Hashtree(ht) => {
                assert_eq!(ht.partition_name, "system");
                assert_eq!(ht.image_size, 2 * 1024 * 1024);
                assert_eq!(ht.root_digest, vec![0xCCu8; 32]);
                assert_eq!(ht.fec_num_roots, 2);
            }
            _ => panic!("expected hashtree descriptor"),
        }
        match &parsed_edited.descriptors[2] {
            AvbDescriptor::ChainPartition(cp) => {
                assert_eq!(cp.partition_name, "vbmeta_system");
                assert_eq!(cp.rollback_index_location, 7);
                assert_eq!(cp.public_key, pk4096);
            }
            _ => panic!("expected chain partition descriptor"),
        }
        match &parsed_edited.descriptors[3] {
            AvbDescriptor::KernelCmdline(kc) => {
                assert_eq!(kc.flags, 2);
                assert_eq!(kc.cmdline, "androidboot.veritymode=disabled");
            }
            _ => panic!("expected kernel cmdline descriptor"),
        }
    }

    #[test]
    fn avb_verify_hashtree_footer_and_standalone() {
        let tmp = tempfile::tempdir().unwrap();
        let image = tmp.path().join("system.img");
        let standalone = tmp.path().join("vbmeta.img");
        let salt = [0x12, 0x34];
        let hash = |bytes: &[u8]| compute_hash("sha256", &salt, bytes).unwrap();

        // 129 blocks require two leaf blocks and one top-level block.
        let mut data = vec![0u8; 129 * 4096];
        let size = data.len() as u64;
        let mut leaves = hash(&data[..4096]).repeat(129);
        leaves.resize(8192, 0);
        let mut top = hash(&leaves[..4096]);
        top.extend(hash(&leaves[4096..]));
        top.resize(4096, 0);
        data.extend(&top);
        data.extend(&leaves);

        let mut h = AvbHashtreeDescriptor {
            dm_verity_version: 1,
            image_size: size,
            tree_offset: size,
            tree_size: 12288,
            data_block_size: 4096,
            hash_block_size: 4096,
            fec_num_roots: 0,
            fec_offset: 0,
            fec_size: 0,
            hash_algorithm: "sha256".into(),
            partition_name: "system".into(),
            salt: salt.to_vec(),
            root_digest: hash(&top),
            flags: 0,
        };
        let vb = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::None,
            rollback_index: 0,
            flags: 0,
            rollback_index_location: 0,
            release_string: "amg test".into(),
            descriptors: vec![AvbDescriptor::Hashtree(h.clone())],
            public_key: vec![],
            public_key_metadata: vec![],
            hash: vec![],
            signature: vec![],
            signature_valid: None,
            original_size: 0,
        }
        .build_and_sign(None)
        .unwrap();
        let footer = AvbFooter {
            version_major: 1,
            version_minor: 0,
            original_image_size: size,
            vbmeta_offset: data.len() as u64,
            vbmeta_size: vb.len() as u64,
        };
        fs::write(&standalone, &vb).unwrap();
        data.extend(vb);
        data.extend(footer.to_bytes());

        let check = |bytes: &[u8], expected| {
            fs::write(&image, bytes).unwrap();
            for report in [
                verify_avb_image(&image, None, &[], false).unwrap(),
                verify_avb_image(
                    &standalone,
                    None,
                    &[("system".into(), image.clone())],
                    false,
                )
                .unwrap(),
            ] {
                assert!(!report.signature_ok);
                assert_eq!(report.verified, expected, "{report:?}");
                assert_eq!(report.partitions[0].descriptor_type, "hashtree");
                assert_eq!(report.partitions[0].ok, expected);
            }
        };
        check(&data, true);
        for offset in [4096, size as usize, size as usize + 8192] {
            data[offset] ^= 1;
            check(&data, false);
            data[offset] ^= 1;
        }
        h.root_digest[0] ^= 1;
        assert!(verify_hashtree(&h, &data).is_err());
        h.root_digest[0] ^= 1;
        h.tree_size = u64::MAX;
        assert!(verify_hashtree(&h, &data).is_err());
        h.tree_size = 0;
        assert!(verify_hashtree(&h, &data).is_err());
        h.image_size = 4096;
        h.root_digest = hash(&data[..4096]);
        verify_hashtree(&h, &data).unwrap();
    }

    #[test]
    fn avb_verify_extract_pubkey_and_erase_footer() {
        let tmp = tempfile::tempdir().unwrap();

        // Build a footer-signed boot.img (RSA-2048) and a chained vendor_boot.img (RSA-4096).
        let boot_payload = vec![0x5Au8; 8192];
        let boot_cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 65536,
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            hash_algorithm: "sha256".to_string(),
            salt_hex: "01020304".to_string(),
            rollback_index: 0,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: None,
            props: Vec::new(),
            raw_extra_descriptors_hex: Vec::new(),
            original: None,
        };
        let signed_boot = append_hash_footer(&boot_payload, &boot_cfg, None).unwrap();
        let boot_path = tmp.path().join("boot.img");
        fs::write(&boot_path, &signed_boot).unwrap();

        // Verify footer-signed boot.img succeeds.
        let report = verify_avb_image(&boot_path, None, &[], false).unwrap();
        assert!(report.verified, "errors: {:?}", report.errors);
        assert_eq!(report.mode, "footer");
        assert!(report.signature_ok);
        assert_eq!(report.partitions.len(), 1);
        assert!(report.partitions[0].ok);

        // Extract public key & verify against extracted .avbpubkey.
        let extracted_pk = extract_public_key_from_bytes(&signed_boot).unwrap();
        let pubkey_path = tmp.path().join("boot.avbpubkey");
        fs::write(&pubkey_path, &extracted_pk).unwrap();
        let report_key = verify_avb_image(&boot_path, Some(&pubkey_path), &[], false).unwrap();
        assert!(report_key.verified);
        assert_eq!(report_key.expected_key_matched, Some(true));

        // Erase footer recovers exact original payload.
        let stripped = erase_avb_footer(&signed_boot).unwrap();
        assert_eq!(stripped, boot_payload);

        // Tampering payload byte causes footer verification to fail.
        let mut tampered_boot = signed_boot.clone();
        tampered_boot[10] ^= 0xFF;
        let tampered_path = tmp.path().join("boot_tampered.img");
        fs::write(&tampered_path, &tampered_boot).unwrap();
        let bad_report = verify_avb_image(&tampered_path, None, &[], false).unwrap();
        assert!(!bad_report.verified);
        assert!(!bad_report.partitions[0].ok);

        // Build standalone vbmeta.img with a Hash descriptor for boot and ChainPartition for vbmeta_system.
        let vb_sys = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa4096,
            rollback_index: 0,
            flags: 0,
            rollback_index_location: 1,
            release_string: "amg test".to_string(),
            descriptors: Vec::new(),
            public_key: Vec::new(),
            public_key_metadata: Vec::new(),
            hash: Vec::new(),
            signature: Vec::new(),
            signature_valid: None,
            original_size: 0,
        };
        let vb_sys_bytes = vb_sys.build_and_sign(None).unwrap();
        let vb_sys_path = tmp.path().join("vbmeta_system.img");
        fs::write(&vb_sys_path, &vb_sys_bytes).unwrap();
        let vb_sys_pk = extract_public_key_from_bytes(&vb_sys_bytes).unwrap();

        let boot_salt = vec![0xDE, 0xAD];
        let boot_digest = compute_hash("sha256", &boot_salt, &boot_payload).unwrap();
        let root_vb = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            rollback_index: 0,
            flags: 0,
            rollback_index_location: 0,
            release_string: "amg test".to_string(),
            descriptors: vec![
                AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: boot_payload.len() as u64,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: "boot".to_string(),
                    salt: boot_salt,
                    digest: boot_digest,
                    flags: 0,
                }),
                AvbDescriptor::ChainPartition(AvbChainPartitionDescriptor {
                    rollback_index_location: 1,
                    partition_name: "vbmeta_system".to_string(),
                    public_key: vb_sys_pk,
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
        let root_vb_bytes = root_vb.build_and_sign(None).unwrap();
        let root_vb_path = tmp.path().join("vbmeta.img");
        fs::write(&root_vb_path, &root_vb_bytes).unwrap();

        // Verify with --follow-chain auto-discovers boot.img and vbmeta_system.img.
        let chain_report = verify_avb_image(&root_vb_path, None, &[], true).unwrap();
        assert!(chain_report.verified, "errors: {:?}", chain_report.errors);
        assert_eq!(chain_report.partitions.len(), 2);
        assert!(chain_report.partitions.iter().all(|p| p.ok));
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/184:
    /// Requesting `SHA256_RSA8192` or `SHA512_RSA8192` without `--key` must sign with
    /// the built-in AOSP `testkey_rsa8192` and preserve algorithm ID 3 / 6 rather than
    /// silently downgrading to RSA4096.
    #[test]
    fn issue_184_rsa8192_avb_sign_and_verify() {
        let payload = vec![0x77u8; 4096];
        for (alg, expected_id) in [
            (AvbAlgorithmType::Sha256Rsa8192, 3u32),
            (AvbAlgorithmType::Sha512Rsa8192, 6u32),
        ] {
            let cfg = AvbFooterConfig {
                partition_name: "boot".to_string(),
                partition_size: 65536,
                required_libavb_version_major: 1,
                required_libavb_version_minor: 0,
                algorithm: alg,
                hash_algorithm: "sha256".to_string(),
                salt_hex: "01020304".to_string(),
                rollback_index: 0,
                rollback_index_location: 0,
                flags: 0,
                hash_flags: 0,
                release_string: Some("avbtool 1.1.0".to_string()),
                props: Vec::new(),
                raw_extra_descriptors_hex: Vec::new(),
                original: None,
            };
            let signed = append_hash_footer(&payload, &cfg, None).unwrap();
            let footer = AvbFooter::parse_from_image(&signed).unwrap().unwrap();
            let start = footer.vbmeta_offset as usize;
            let end = start + footer.vbmeta_size as usize;
            let vb = VbmetaImage::parse(&signed[start..end]).unwrap();
            assert_eq!(vb.algorithm, alg);
            assert_eq!(vb.algorithm.to_u32(), expected_id);
            assert_eq!(vb.signature_valid, Some(true));

            let info = inspect_avb_footer(&signed).unwrap().unwrap();
            assert_eq!(info.algorithm, alg.as_str());
            assert_eq!(info.signature_valid, Some(true));
            assert!(
                info.signing_key.contains("AOSP testkey_rsa8192"),
                "unexpected signing_key: {}",
                info.signing_key
            );
        }
    }

    /// Regression test for #191:
    /// `extract_avb_footer_config` and `append_hash_footer` must faithfully preserve
    /// `required_libavb_version_major/minor` (e.g. 1.4 on Pixel 11 boot/init_boot,
    /// or 1.0 on ML-DSA-65 images that specify 1.0) without forcing or downgrading it.
    #[test]
    fn issue_191_footer_preserves_required_libavb_version() {
        let payload = vec![0x55u8; 4096];
        for (alg, major, minor) in [
            (AvbAlgorithmType::MlDsa65, 1u32, 4u32),
            (AvbAlgorithmType::MlDsa65, 1u32, 0u32),
            (AvbAlgorithmType::Sha256Rsa2048, 1u32, 4u32),
        ] {
            let cfg = AvbFooterConfig {
                partition_name: "boot".to_string(),
                partition_size: 65536,
                required_libavb_version_major: major,
                required_libavb_version_minor: minor,
                algorithm: alg,
                hash_algorithm: "sha256".to_string(),
                salt_hex: "01020304".to_string(),
                rollback_index: 0,
                rollback_index_location: 0,
                flags: 0,
                hash_flags: 0,
                release_string: Some("avbtool 1.3.0".to_string()),
                props: Vec::new(),
                raw_extra_descriptors_hex: Vec::new(),
                original: None,
            };
            let orig = append_hash_footer(&payload, &cfg, None).unwrap();
            let extracted = extract_avb_footer_config(&orig).unwrap().unwrap();
            assert_eq!(extracted.required_libavb_version_major, major);
            assert_eq!(extracted.required_libavb_version_minor, minor);

            // Roundtrip through JSON (amg.json) and repack.
            let json = serde_json::to_string(&extracted).unwrap();
            let reloaded: AvbFooterConfig = serde_json::from_str(&json).unwrap();
            let repacked = append_hash_footer(&payload, &reloaded, None).unwrap();

            let footer = AvbFooter::parse_from_image(&repacked).unwrap().unwrap();
            let start = footer.vbmeta_offset as usize;
            let end = start + footer.vbmeta_size as usize;
            let vb = VbmetaImage::parse(&repacked[start..end]).unwrap();
            assert_eq!(vb.required_libavb_version_major, major);
            assert_eq!(vb.required_libavb_version_minor, minor);
            assert_eq!(vb.algorithm, alg);
            assert_eq!(vb.signature_valid, Some(true));
        }

        // Legacy amg.json without required_libavb_version_* fields must default to 1.0.
        let legacy_json = r#"{
            "partition_name": "boot",
            "partition_size": 65536,
            "algorithm": "SHA256_RSA2048",
            "hash_algorithm": "sha256",
            "salt_hex": "0102",
            "rollback_index": 0,
            "flags": 0
        }"#;
        let legacy: AvbFooterConfig = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.required_libavb_version_major, 1);
        assert_eq!(legacy.required_libavb_version_minor, 0);
    }

    #[test]
    fn avb_footer_rejects_partition_capacity_overflow() {
        let partition_size = 131_072u64;
        for (alg, fit_payload_len, overflow_payload_len) in [
            (AvbAlgorithmType::None, 126_976usize, 131_072usize),
            (AvbAlgorithmType::Sha256Rsa2048, 126_976usize, 131_072usize),
            (AvbAlgorithmType::Sha256Rsa4096, 126_976usize, 131_072usize),
            (AvbAlgorithmType::MlDsa65, 122_880usize, 126_976usize),
            (AvbAlgorithmType::MlDsa87, 122_880usize, 126_976usize),
        ] {
            let cfg = AvbFooterConfig {
                partition_name: "boot".to_string(),
                partition_size,
                required_libavb_version_major: 1,
                required_libavb_version_minor: 4,
                algorithm: alg,
                hash_algorithm: "sha256".to_string(),
                salt_hex: "01020304".to_string(),
                rollback_index: 0,
                rollback_index_location: 0,
                flags: 0,
                hash_flags: 0,
                release_string: Some("avbtool 1.3.0".to_string()),
                props: Vec::new(),
                raw_extra_descriptors_hex: Vec::new(),
                original: None,
            };

            let fit_payload = vec![0x11u8; fit_payload_len];
            let signed = append_hash_footer(&fit_payload, &cfg, None).unwrap();
            assert_eq!(signed.len(), partition_size as usize, "alg={alg:?}");

            let overflow_payload = vec![0x22u8; overflow_payload_len];
            let err = append_hash_footer(&overflow_payload, &cfg, None)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("partition_size=131072 bytes"),
                "alg={alg:?}, err={err}"
            );
            assert!(
                err.contains("required=135168 bytes"),
                "alg={alg:?}, err={err}"
            );
            assert!(
                err.contains("exceeds by 4096 bytes"),
                "alg={alg:?}, err={err}"
            );
        }
    }
}
