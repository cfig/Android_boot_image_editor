//! Streaming Android A/B OTA `payload.bin` (`CrAU`) inspector and partition extractor.
//!
//! Decodes the `DeltaArchiveManifest` protobuf directly without external codegen/CLI tools
//! and extracts full-OTA partitions (`REPLACE`, `REPLACE_BZ`, `REPLACE_XZ`, `ZSTD`, `ZERO`,
//! `DISCARD`) with SHA-256 verification and constant memory usage.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use flate2::read::DeflateDecoder;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AmgError, Result};
use crate::format::avb_keys::{DEFAULT_OTA_TESTKEY_CERT_PEM, DEFAULT_OTA_TESTKEY_PEM};
use crate::format::vb1::{
    build_minimal_self_signed_x509, der_integer_u64, der_tlv, ALG_SHA256_RSA_DER,
};

/// Android OTA payload magic (`CrAU`).
pub const PAYLOAD_MAGIC: [u8; 4] = *b"CrAU";
const ZIP_LOCAL_FILE_MAGIC: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_CENTRAL_DIR_MAGIC: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const ZIP_EOCD_MAGIC: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP64_EOCD_LOCATOR_MAGIC: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];
const ZIP64_EOCD_MAGIC: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];

/// Standard AOSP full-OTA operation chunk size (2 MiB).
const FULL_OTA_CHUNK_BYTES: usize = 2 * 1024 * 1024;

// AOSP `InstallOperation.Type` enum values from `update_metadata.proto`.
const OP_REPLACE: u64 = 0;
const OP_REPLACE_BZ: u64 = 1;
const OP_ZERO: u64 = 6;
const OP_DISCARD: u64 = 7;
const OP_REPLACE_XZ: u64 = 8;
const OP_ZSTD: u64 = 14;

#[derive(Debug, Clone)]
struct Extent {
    start_block: u64,
    num_blocks: u64,
}

#[derive(Debug, Clone)]
struct InstallOperation {
    op_type: u64,
    data_offset: u64,
    data_length: u64,
    dst_extents: Vec<Extent>,
    data_sha256_hash: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PartitionUpdate {
    partition_name: String,
    new_size: u64,
    new_hash: Vec<u8>,
    operations: Vec<InstallOperation>,
}

#[derive(Debug, Clone)]
struct DeltaArchiveManifest {
    block_size: u32,
    minor_version: u32,
    max_timestamp: i64,
    partitions: Vec<PartitionUpdate>,
    dynamic_partition_metadata_raw: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct ParsedPayloadHeader {
    version: u64,
    manifest_size: u64,
    metadata_signature_size: u32,
    data_blobs_offset: u64,
    manifest: DeltaArchiveManifest,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadPartitionInspectInfo {
    pub name: String,
    pub size: u64,
    pub operations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadInspectInfo {
    pub format: String,
    pub version: u64,
    pub minor_version: u32,
    pub block_size: u32,
    pub max_timestamp: i64,
    pub manifest_size: u64,
    pub metadata_signature_size: u32,
    pub payload_size: u64,
    pub partitions: Vec<PayloadPartitionInspectInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadExtractedPartition {
    pub name: String,
    pub file: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadManifest {
    pub source_name: String,
    #[serde(default)]
    pub source_is_ota_zip: bool,
    pub version: u64,
    pub minor_version: u32,
    pub block_size: u32,
    #[serde(default)]
    pub max_timestamp: i64,
    #[serde(default)]
    pub signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_partition_metadata_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ota_extra_files: Vec<String>,
    pub partitions: Vec<PayloadExtractedPartition>,
}

#[derive(Debug, Clone)]
pub struct PayloadPackSummary {
    pub payload_size: u64,
    pub payload_sha256: [u8; 32],
    pub metadata_size: u64,
    pub metadata_sha256: [u8; 32],
    pub partition_count: usize,
    pub signed: bool,
}

#[derive(Debug, Clone)]
pub struct OtaZipPackSummary {
    pub zip_size: u64,
    pub payload_size: u64,
    pub payload_offset: u64,
    pub partition_count: usize,
    pub signed: bool,
}

/// Fast 4-byte magic check (`CrAU`) without reading the whole payload file into RAM.
pub fn is_payload_file(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut magic = [0u8; 4];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == PAYLOAD_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(AmgError::Io(e)),
    }
}

/// Check if `path` is either a standalone `payload.bin` (`CrAU`) or an Android A/B `ota.zip`
/// containing a `STORED` `payload.bin` entry (streaming, zero full-file read).
pub fn is_payload_or_ota_zip_file(path: &Path) -> Result<bool> {
    if is_payload_file(path)? {
        return Ok(true);
    }
    let mut file = File::open(path)?;
    Ok(locate_payload_in_zip(&mut file)?.is_some())
}

/// Resolve `(is_ota_zip, payload_base_offset, payload_size)` for a `payload.bin` or `ota.zip`.
fn resolve_payload_span(file: &mut File) -> Result<(bool, u64, u64)> {
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| AmgError::InvalidImage(format!("failed to read payload magic: {e}")))?;
    if magic == PAYLOAD_MAGIC {
        return Ok((false, 0, file_len));
    }
    if magic == ZIP_LOCAL_FILE_MAGIC {
        if let Some((offset, size)) = locate_payload_in_zip(file)? {
            return Ok((true, offset, size));
        }
        return Err(AmgError::InvalidImage(
            "ZIP archive does not contain an uncompressed `payload.bin` entry".to_string(),
        ));
    }
    Err(AmgError::InvalidImage(
        "missing OTA payload magic (CrAU) or ota.zip header".to_string(),
    ))
}

/// Zero-dependency streaming ZIP / ZIP64 scanner that locates `payload.bin` (STORED)
/// inside an Android `ota.zip` and returns `(data_offset, uncompressed_size)`.
fn locate_payload_in_zip(file: &mut File) -> Result<Option<(u64, u64)>> {
    let file_len = file.metadata()?.len();
    if file_len < 22 {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(0))?;
    let mut sig = [0u8; 4];
    file.read_exact(&mut sig)?;
    if sig != ZIP_LOCAL_FILE_MAGIC {
        return Ok(None);
    }

    // Read tail window (up to 64 KiB comment + 22-byte EOCD) to locate EOCD (`PK\x05\x06`).
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let eocd_rel = (0..=tail_len.saturating_sub(22))
        .rev()
        .find(|&i| tail[i..i + 4] == ZIP_EOCD_MAGIC);
    let Some(eocd_rel) = eocd_rel else {
        return Ok(None);
    };
    let eocd_pos = tail_start + eocd_rel as u64;

    let mut cd_entries =
        u64::from(u16::from_le_bytes(tail[eocd_rel + 10..eocd_rel + 12].try_into().unwrap()));
    let mut cd_size =
        u64::from(u32::from_le_bytes(tail[eocd_rel + 12..eocd_rel + 16].try_into().unwrap()));
    let mut cd_offset =
        u64::from(u32::from_le_bytes(tail[eocd_rel + 16..eocd_rel + 20].try_into().unwrap()));

    // Handle ZIP64 EOCD if any field is saturated (common for >4 GiB ota.zip).
    if (cd_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd_pos >= 20
    {
        file.seek(SeekFrom::Start(eocd_pos - 20))?;
        let mut loc = [0u8; 20];
        file.read_exact(&mut loc)?;
        if loc[0..4] == ZIP64_EOCD_LOCATOR_MAGIC {
            let z64_eocd_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            file.seek(SeekFrom::Start(z64_eocd_off))?;
            let mut z64 = [0u8; 56];
            file.read_exact(&mut z64)?;
            if z64[0..4] == ZIP64_EOCD_MAGIC {
                cd_entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
                cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
                cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
            }
        }
    }

    if cd_offset.saturating_add(cd_size) > file_len || cd_size > 64 * 1024 * 1024 {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd_buf)?;

    let mut pos = 0usize;
    for _ in 0..cd_entries {
        if pos + 46 > cd_buf.len() || cd_buf[pos..pos + 4] != ZIP_CENTRAL_DIR_MAGIC {
            break;
        }
        let method = u16::from_le_bytes(cd_buf[pos + 10..pos + 12].try_into().unwrap());
        let mut comp_size =
            u64::from(u32::from_le_bytes(cd_buf[pos + 20..pos + 24].try_into().unwrap()));
        let mut uncomp_size =
            u64::from(u32::from_le_bytes(cd_buf[pos + 24..pos + 28].try_into().unwrap()));
        let name_len =
            u16::from_le_bytes(cd_buf[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(cd_buf[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let comment_len =
            u16::from_le_bytes(cd_buf[pos + 32..pos + 34].try_into().unwrap()) as usize;
        let mut local_hdr_off =
            u64::from(u32::from_le_bytes(cd_buf[pos + 42..pos + 46].try_into().unwrap()));

        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let next_pos = extra_start + extra_len + comment_len;
        if next_pos > cd_buf.len() {
            break;
        }

        let name = std::str::from_utf8(&cd_buf[name_start..extra_start]).unwrap_or("");
        if name == "payload.bin" {
            // Parse ZIP64 extra field (header ID 0x0001) if needed.
            if uncomp_size == 0xFFFF_FFFF
                || comp_size == 0xFFFF_FFFF
                || local_hdr_off == 0xFFFF_FFFF
            {
                let extra = &cd_buf[extra_start..extra_start + extra_len];
                let mut ep = 0usize;
                while ep + 4 <= extra.len() {
                    let eid = u16::from_le_bytes(extra[ep..ep + 2].try_into().unwrap());
                    let esz =
                        u16::from_le_bytes(extra[ep + 2..ep + 4].try_into().unwrap()) as usize;
                    ep += 4;
                    if ep + esz > extra.len() {
                        break;
                    }
                    if eid == 0x0001 {
                        let mut z = ep;
                        if uncomp_size == 0xFFFF_FFFF && z + 8 <= ep + esz {
                            uncomp_size = u64::from_le_bytes(extra[z..z + 8].try_into().unwrap());
                            z += 8;
                        }
                        if comp_size == 0xFFFF_FFFF && z + 8 <= ep + esz {
                            comp_size = u64::from_le_bytes(extra[z..z + 8].try_into().unwrap());
                            z += 8;
                        }
                        if local_hdr_off == 0xFFFF_FFFF && z + 8 <= ep + esz {
                            local_hdr_off = u64::from_le_bytes(extra[z..z + 8].try_into().unwrap());
                        }
                        break;
                    }
                    ep += esz;
                }
            }

            if method != 0 {
                return Err(AmgError::InvalidImage(format!(
                    "payload.bin inside ota.zip uses unsupported ZIP compression method {method} (Android A/B OTAs require STORED=0)"
                )));
            }

            // Read 30-byte Local File Header to get exact payload data offset.
            file.seek(SeekFrom::Start(local_hdr_off))?;
            let mut lfh = [0u8; 30];
            file.read_exact(&mut lfh)?;
            if lfh[0..4] != ZIP_LOCAL_FILE_MAGIC {
                return Err(AmgError::InvalidImage(
                    "invalid ZIP local file header for payload.bin".to_string(),
                ));
            }
            let lfh_name_len = u16::from_le_bytes(lfh[26..28].try_into().unwrap()) as u64;
            let lfh_extra_len = u16::from_le_bytes(lfh[28..30].try_into().unwrap()) as u64;
            let data_offset = local_hdr_off + 30 + lfh_name_len + lfh_extra_len;

            // Verify CrAU magic at data_offset.
            file.seek(SeekFrom::Start(data_offset))?;
            let mut crau = [0u8; 4];
            file.read_exact(&mut crau)?;
            if crau != PAYLOAD_MAGIC {
                return Err(AmgError::InvalidImage(
                    "payload.bin entry inside ota.zip does not start with CrAU magic".to_string(),
                ));
            }

            return Ok(Some((data_offset, uncomp_size.max(comp_size))));
        }

        pos = next_pos;
    }

    Ok(None)
}

const OTA_META_DIR: &str = "ota_meta";
const MAX_OTA_META_ENTRY_BYTES: u64 = 16 * 1024 * 1024;

fn is_preserved_ota_meta_entry(name: &str) -> bool {
    if name.is_empty()
        || name.ends_with('/')
        || name.starts_with('/')
        || name.contains('\\')
        || name.split('/').any(|seg| seg == "..")
    {
        return false;
    }
    if name == "payload.bin" || name == "payload_properties.txt" {
        return false;
    }
    if let Some(rest) = name.strip_prefix("META-INF/") {
        if rest == "MANIFEST.MF"
            || rest.ends_with(".SF")
            || rest.ends_with(".RSA")
            || rest.ends_with(".EC")
            || rest.ends_with(".DSA")
        {
            return false;
        }
    }
    true
}

/// Extract auxiliary metadata files (e.g. `META-INF/com/android/metadata`, `care_map.pb`,
/// `compatibility.zip`) from an `ota.zip` into `<out_dir>/ota_meta/` so `amg pack` can
/// preserve them when rebuilding `ota.zip`.
fn extract_ota_zip_metadata_files(file: &mut File, out_dir: &Path) -> Result<Vec<String>> {
    let file_len = file.metadata()?.len();
    if file_len < 22 {
        return Ok(Vec::new());
    }

    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let Some(eocd_rel) = (0..=tail_len.saturating_sub(22))
        .rev()
        .find(|&i| tail[i..i + 4] == ZIP_EOCD_MAGIC)
    else {
        return Ok(Vec::new());
    };
    let eocd_pos = tail_start + eocd_rel as u64;

    let mut cd_entries =
        u64::from(u16::from_le_bytes(tail[eocd_rel + 10..eocd_rel + 12].try_into().unwrap()));
    let mut cd_size =
        u64::from(u32::from_le_bytes(tail[eocd_rel + 12..eocd_rel + 16].try_into().unwrap()));
    let mut cd_offset =
        u64::from(u32::from_le_bytes(tail[eocd_rel + 16..eocd_rel + 20].try_into().unwrap()));

    if (cd_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd_pos >= 20
    {
        file.seek(SeekFrom::Start(eocd_pos - 20))?;
        let mut loc = [0u8; 20];
        file.read_exact(&mut loc)?;
        if loc[0..4] == ZIP64_EOCD_LOCATOR_MAGIC {
            let z64_eocd_off = u64::from_le_bytes(loc[8..16].try_into().unwrap());
            file.seek(SeekFrom::Start(z64_eocd_off))?;
            let mut z64 = [0u8; 56];
            file.read_exact(&mut z64)?;
            if z64[0..4] == ZIP64_EOCD_MAGIC {
                cd_entries = u64::from_le_bytes(z64[32..40].try_into().unwrap());
                cd_size = u64::from_le_bytes(z64[40..48].try_into().unwrap());
                cd_offset = u64::from_le_bytes(z64[48..56].try_into().unwrap());
            }
        }
    }

    if cd_offset.saturating_add(cd_size) > file_len || cd_size > 64 * 1024 * 1024 {
        return Ok(Vec::new());
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd_buf)?;

    let meta_root = out_dir.join(OTA_META_DIR);
    let mut saved = Vec::new();
    let mut pos = 0usize;

    for _ in 0..cd_entries {
        if pos + 46 > cd_buf.len() || cd_buf[pos..pos + 4] != ZIP_CENTRAL_DIR_MAGIC {
            break;
        }
        let method = u16::from_le_bytes(cd_buf[pos + 10..pos + 12].try_into().unwrap());
        let mut comp_size =
            u64::from(u32::from_le_bytes(cd_buf[pos + 20..pos + 24].try_into().unwrap()));
        let mut uncomp_size =
            u64::from(u32::from_le_bytes(cd_buf[pos + 24..pos + 28].try_into().unwrap()));
        let name_len =
            u16::from_le_bytes(cd_buf[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(cd_buf[pos + 30..pos + 32].try_into().unwrap()) as usize;
        let comment_len =
            u16::from_le_bytes(cd_buf[pos + 32..pos + 34].try_into().unwrap()) as usize;
        let mut local_hdr_off =
            u64::from(u32::from_le_bytes(cd_buf[pos + 42..pos + 46].try_into().unwrap()));

        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let next_pos = extra_start + extra_len + comment_len;
        if next_pos > cd_buf.len() {
            break;
        }

        let name = std::str::from_utf8(&cd_buf[name_start..extra_start]).unwrap_or("");
        if is_preserved_ota_meta_entry(name) && (method == 0 || method == 8) {
            if uncomp_size == 0xFFFF_FFFF
                || comp_size == 0xFFFF_FFFF
                || local_hdr_off == 0xFFFF_FFFF
            {
                let extra = &cd_buf[extra_start..extra_start + extra_len];
                let mut ep = 0usize;
                while ep + 4 <= extra.len() {
                    let eid = u16::from_le_bytes(extra[ep..ep + 2].try_into().unwrap());
                    let esz =
                        u16::from_le_bytes(extra[ep + 2..ep + 4].try_into().unwrap()) as usize;
                    ep += 4;
                    if ep + esz > extra.len() {
                        break;
                    }
                    if eid == 0x0001 {
                        let mut z = ep;
                        if uncomp_size == 0xFFFF_FFFF && z + 8 <= ep + esz {
                            uncomp_size = u64::from_le_bytes(extra[z..z + 8].try_into().unwrap());
                            z += 8;
                        }
                        if comp_size == 0xFFFF_FFFF && z + 8 <= ep + esz {
                            comp_size = u64::from_le_bytes(extra[z..z + 8].try_into().unwrap());
                            z += 8;
                        }
                        if local_hdr_off == 0xFFFF_FFFF && z + 8 <= ep + esz {
                            local_hdr_off = u64::from_le_bytes(extra[z..z + 8].try_into().unwrap());
                        }
                        break;
                    }
                    ep += esz;
                }
            }

            if comp_size <= MAX_OTA_META_ENTRY_BYTES && uncomp_size <= MAX_OTA_META_ENTRY_BYTES {
                file.seek(SeekFrom::Start(local_hdr_off))?;
                let mut lfh = [0u8; 30];
                if file.read_exact(&mut lfh).is_ok() && lfh[0..4] == ZIP_LOCAL_FILE_MAGIC {
                    let lfh_name_len =
                        u16::from_le_bytes(lfh[26..28].try_into().unwrap()) as u64;
                    let lfh_extra_len =
                        u16::from_le_bytes(lfh[28..30].try_into().unwrap()) as u64;
                    let data_off = local_hdr_off + 30 + lfh_name_len + lfh_extra_len;
                    file.seek(SeekFrom::Start(data_off))?;
                    let mut raw = vec![0u8; comp_size as usize];
                    if file.read_exact(&mut raw).is_ok() {
                        let content = if method == 0 {
                            Some(raw)
                        } else {
                            let mut dec = DeflateDecoder::new(raw.as_slice());
                            let mut out = Vec::new();
                            dec.read_to_end(&mut out).ok().map(|_| out)
                        };
                        if let Some(bytes) = content {
                            let dst = meta_root.join(name);
                            if let Some(parent) = dst.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            fs::write(&dst, &bytes)?;
                            saved.push(name.to_string());
                        }
                    }
                }
            }
        }

        pos = next_pos;
    }

    Ok(saved)
}

fn read_payload_header(file: &mut File, base_offset: u64) -> Result<ParsedPayloadHeader> {
    file.seek(SeekFrom::Start(base_offset))?;

    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| AmgError::InvalidImage(format!("failed to read payload magic: {e}")))?;
    if magic != PAYLOAD_MAGIC {
        return Err(AmgError::InvalidImage(
            "missing OTA payload magic (CrAU)".to_string(),
        ));
    }

    let mut u64_buf = [0u8; 8];
    file.read_exact(&mut u64_buf)?;
    let version = u64::from_be_bytes(u64_buf);
    if version != 2 {
        return Err(AmgError::InvalidImage(format!(
            "unsupported OTA payload version: {version} (expected 2)"
        )));
    }

    file.read_exact(&mut u64_buf)?;
    let manifest_size = u64::from_be_bytes(u64_buf);

    let mut u32_buf = [0u8; 4];
    file.read_exact(&mut u32_buf)?;
    let metadata_signature_size = u32::from_be_bytes(u32_buf);

    let manifest_len = usize::try_from(manifest_size)
        .map_err(|_| AmgError::InvalidImage("payload manifest_size exceeds usize".to_string()))?;
    if manifest_len > 128 * 1024 * 1024 {
        return Err(AmgError::InvalidImage(format!(
            "payload manifest_size suspiciously large: {manifest_len} bytes"
        )));
    }

    let mut manifest_bytes = vec![0u8; manifest_len];
    file.read_exact(&mut manifest_bytes)?;
    let manifest = decode_delta_archive_manifest(&manifest_bytes)?;

    let data_blobs_offset =
        base_offset + 4u64 + 8 + 8 + 4 + manifest_size + u64::from(metadata_signature_size);

    Ok(ParsedPayloadHeader {
        version,
        manifest_size,
        metadata_signature_size,
        data_blobs_offset,
        manifest,
    })
}

/// Inspect an Android OTA `payload.bin` or `ota.zip` by reading only its header and protobuf manifest.
pub fn inspect_payload_file(path: &Path) -> Result<PayloadInspectInfo> {
    let mut file = File::open(path)?;
    let (is_zip, base_offset, payload_size) = resolve_payload_span(&mut file)?;
    let hdr = read_payload_header(&mut file, base_offset)?;

    let partitions = hdr
        .manifest
        .partitions
        .iter()
        .map(|p| PayloadPartitionInspectInfo {
            name: p.partition_name.clone(),
            size: p.new_size,
            operations: p.operations.len(),
            sha256: if p.new_hash.is_empty() {
                None
            } else {
                Some(hex::encode(&p.new_hash))
            },
        })
        .collect();

    Ok(PayloadInspectInfo {
        format: if is_zip {
            "ota_zip".to_string()
        } else {
            "payload".to_string()
        },
        version: hdr.version,
        minor_version: hdr.manifest.minor_version,
        block_size: hdr.manifest.block_size,
        max_timestamp: hdr.manifest.max_timestamp,
        manifest_size: hdr.manifest_size,
        metadata_signature_size: hdr.metadata_signature_size,
        payload_size,
        partitions,
    })
}

/// Extract partitions from a full-OTA `payload.bin` or `ota.zip` into `<out_dir>/<partition>.img`.
///
/// If `only_partitions` is non-empty, only the requested partition names are extracted
/// (returning an error if any requested name is not present in the OTA manifest).
pub fn unpack_payload_file(
    path: &Path,
    source_name: &str,
    out_dir: &Path,
    only_partitions: &[String],
) -> Result<PayloadManifest> {
    let mut file = File::open(path)?;
    let (is_ota_zip, base_offset, _) = resolve_payload_span(&mut file)?;
    let hdr = read_payload_header(&mut file, base_offset)?;

    if hdr.manifest.minor_version != 0 {
        return Err(AmgError::InvalidImage(format!(
            "incremental/delta OTA (minor_version={}) is not supported without source images",
            hdr.manifest.minor_version
        )));
    }

    // Validate requested partition filter names before creating output files.
    let selected_parts: Vec<&PartitionUpdate> = if only_partitions.is_empty() {
        hdr.manifest.partitions.iter().collect()
    } else {
        for req in only_partitions {
            if !hdr
                .manifest
                .partitions
                .iter()
                .any(|p| p.partition_name == *req)
            {
                let avail: Vec<&str> = hdr
                    .manifest
                    .partitions
                    .iter()
                    .map(|p| p.partition_name.as_str())
                    .collect();
                return Err(AmgError::InvalidArgument(format!(
                    "partition '{req}' not found in OTA payload (available: {})",
                    avail.join(", ")
                )));
            }
        }
        hdr.manifest
            .partitions
            .iter()
            .filter(|p| only_partitions.iter().any(|r| r == &p.partition_name))
            .collect()
    };

    fs::create_dir_all(out_dir)?;
    let blk_sz = u64::from(hdr.manifest.block_size);
    let mut extracted = Vec::with_capacity(selected_parts.len());

    for part in selected_parts {
        let out_name = format!("{}.img", part.partition_name);
        let out_path = out_dir.join(&out_name);
        let mut out_file = File::create(&out_path)?;

        for (op_idx, op) in part.operations.iter().enumerate() {
            let expected_len: u64 = op.dst_extents.iter().map(|e| e.num_blocks * blk_sz).sum();
            let raw_bytes: Vec<u8> = match op.op_type {
                OP_ZERO | OP_DISCARD => Vec::new(),
                OP_REPLACE | OP_REPLACE_BZ | OP_REPLACE_XZ | OP_ZSTD => {
                    let blob_pos = hdr.data_blobs_offset.checked_add(op.data_offset).ok_or_else(
                        || AmgError::InvalidImage("payload data_offset overflow".to_string()),
                    )?;
                    let blob_len = usize::try_from(op.data_length).map_err(|_| {
                        AmgError::InvalidImage("payload operation data_length too large".to_string())
                    })?;
                    file.seek(SeekFrom::Start(blob_pos))?;
                    let mut blob = vec![0u8; blob_len];
                    file.read_exact(&mut blob)?;

                    match op.op_type {
                        OP_REPLACE => blob,
                        OP_REPLACE_BZ => {
                            let mut dec = bzip2_rs::DecoderReader::new(Cursor::new(&blob));
                            let mut out = Vec::with_capacity(expected_len as usize);
                            dec.read_to_end(&mut out).map_err(|e| {
                                AmgError::Compression(format!(
                                    "payload bzip2 decompress failed for '{}' op #{op_idx}: {e}",
                                    part.partition_name
                                ))
                            })?;
                            out
                        }
                        OP_REPLACE_XZ => {
                            let mut dec = lzma_rust2::XzReader::new(blob.as_slice(), true);
                            let mut out = Vec::with_capacity(expected_len as usize);
                            dec.read_to_end(&mut out).map_err(|e| {
                                AmgError::Compression(format!(
                                    "payload xz decompress failed for '{}' op #{op_idx}: {e}",
                                    part.partition_name
                                ))
                            })?;
                            out
                        }
                        OP_ZSTD => {
                            let mut dec = ruzstd::decoding::StreamingDecoder::new(blob.as_slice())
                                .map_err(|e| {
                                    AmgError::Compression(format!(
                                        "payload zstd init failed for '{}' op #{op_idx}: {e}",
                                        part.partition_name
                                    ))
                                })?;
                            let mut out = Vec::with_capacity(expected_len as usize);
                            dec.read_to_end(&mut out).map_err(|e| {
                                AmgError::Compression(format!(
                                    "payload zstd decompress failed for '{}' op #{op_idx}: {e}",
                                    part.partition_name
                                ))
                            })?;
                            out
                        }
                        _ => unreachable!(),
                    }
                }
                other => {
                    return Err(AmgError::InvalidImage(format!(
                        "unsupported payload operation type {other} in partition '{}' op #{op_idx} \
                         (delta/incremental OTA operations are not supported)",
                        part.partition_name
                    )));
                }
            };

            if matches!(op.op_type, OP_ZERO | OP_DISCARD) {
                let zero_block = vec![0u8; blk_sz as usize];
                for ext in &op.dst_extents {
                    out_file.seek(SeekFrom::Start(ext.start_block * blk_sz))?;
                    for _ in 0..ext.num_blocks {
                        out_file.write_all(&zero_block)?;
                    }
                }
            } else {
                let mut offset = 0usize;
                for ext in &op.dst_extents {
                    let seg_len = (ext.num_blocks * blk_sz) as usize;
                    out_file.seek(SeekFrom::Start(ext.start_block * blk_sz))?;
                    let avail = raw_bytes.len().saturating_sub(offset).min(seg_len);
                    if avail > 0 {
                        out_file.write_all(&raw_bytes[offset..offset + avail])?;
                    }
                    if avail < seg_len {
                        let pad = vec![0u8; seg_len - avail];
                        out_file.write_all(&pad)?;
                    }
                    offset = offset.saturating_add(seg_len);
                }
            }
        }

        if part.new_size > 0 {
            out_file.set_len(part.new_size)?;
        }
        out_file.flush()?;
        drop(out_file);

        // Verify SHA-256 against manifest hash when provided.
        let sha256_hex = if !part.new_hash.is_empty() {
            let actual = sha256_file(&out_path)?;
            if actual != part.new_hash {
                return Err(AmgError::InvalidImage(format!(
                    "SHA-256 mismatch for extracted partition '{}': expected {}, got {}",
                    part.partition_name,
                    hex::encode(&part.new_hash),
                    hex::encode(&actual)
                )));
            }
            Some(hex::encode(&actual))
        } else {
            None
        };

        let final_size = fs::metadata(&out_path)?.len();
        extracted.push(PayloadExtractedPartition {
            name: part.partition_name.clone(),
            file: out_name,
            size: final_size,
            sha256: sha256_hex,
        });
    }

    let ota_extra_files = if is_ota_zip {
        extract_ota_zip_metadata_files(&mut file, out_dir)?
    } else {
        Vec::new()
    };

    Ok(PayloadManifest {
        source_name: source_name.to_string(),
        source_is_ota_zip: is_ota_zip,
        version: hdr.version,
        minor_version: hdr.manifest.minor_version,
        block_size: hdr.manifest.block_size,
        max_timestamp: hdr.manifest.max_timestamp,
        signed: hdr.metadata_signature_size > 0,
        dynamic_partition_metadata_hex: hdr.manifest.dynamic_partition_metadata_raw.map(hex::encode),
        ota_extra_files,
        partitions: extracted,
    })
}

struct TempFileGuard(std::path::PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Repack extracted partition images into a complete AOSP v2 full-OTA `payload.bin`
/// (with streaming 2 MiB XZ/RAW/ZERO operations, per-op & per-partition SHA-256 hashes,
/// and AOSP v2 RSA PKCS#1 v1.5 SHA-256 metadata + payload signatures).
pub fn pack_payload_file(
    dir: &Path,
    manifest: &PayloadManifest,
    out_path: &Path,
    key_path: Option<&Path>,
) -> Result<PayloadPackSummary> {
    let block_size = if manifest.block_size == 0 {
        4096u32
    } else {
        manifest.block_size
    };
    let blk_sz = block_size as usize;
    let blocks_per_chunk = (FULL_OTA_CHUNK_BYTES / blk_sz).max(1);
    let chunk_bytes = blocks_per_chunk * blk_sz;

    let tmp_blobs_path = out_path.with_extension("blobs.tmp");
    let _tmp_guard = TempFileGuard(tmp_blobs_path.clone());
    let mut blobs_writer = BufWriter::with_capacity(256 * 1024, File::create(&tmp_blobs_path)?);
    let mut blobs_offset = 0u64;

    let mut part_updates = Vec::with_capacity(manifest.partitions.len());
    let mut chunk_buf = vec![0u8; chunk_bytes];

    for part_meta in &manifest.partitions {
        let part_path = dir.join(&part_meta.file);
        let part_len = fs::metadata(&part_path)?.len();
        let part_hash = sha256_file(&part_path)?;

        let mut reader = BufReader::with_capacity(256 * 1024, File::open(&part_path)?);
        let mut operations = Vec::new();
        let mut start_block = 0u64;
        let mut remaining = part_len;

        while remaining > 0 {
            let to_read = (remaining as usize).min(chunk_bytes);
            reader.read_exact(&mut chunk_buf[..to_read])?;
            let num_blocks = to_read.div_ceil(blk_sz);
            let padded_len = num_blocks * blk_sz;
            if to_read < padded_len {
                chunk_buf[to_read..padded_len].fill(0);
            }
            let slice = &chunk_buf[..padded_len];
            let extent = Extent {
                start_block,
                num_blocks: num_blocks as u64,
            };

            if slice.iter().all(|&b| b == 0) {
                operations.push(InstallOperation {
                    op_type: OP_ZERO,
                    data_offset: 0,
                    data_length: 0,
                    dst_extents: vec![extent],
                    data_sha256_hash: Vec::new(),
                });
            } else {
                let xz_out = crate::ramdisk::compress::compress(
                    slice,
                    crate::ramdisk::compress::CompressionFormat::Xz,
                );
                let (op_type, blob): (u64, &[u8]) = match &xz_out {
                    Ok(compressed) if compressed.len() < slice.len() => {
                        (OP_REPLACE_XZ, compressed.as_slice())
                    }
                    _ => (OP_REPLACE, slice),
                };
                let data_sha256_hash = Sha256::digest(blob).to_vec();
                let data_length = blob.len() as u64;
                blobs_writer.write_all(blob)?;

                operations.push(InstallOperation {
                    op_type,
                    data_offset: blobs_offset,
                    data_length,
                    dst_extents: vec![extent],
                    data_sha256_hash,
                });
                blobs_offset += data_length;
            }

            start_block += num_blocks as u64;
            remaining -= to_read as u64;
        }

        part_updates.push(PartitionUpdate {
            partition_name: part_meta.name.clone(),
            new_size: part_len,
            new_hash: part_hash,
            operations,
        });
    }

    blobs_writer.flush()?;
    drop(blobs_writer);

    let do_sign = manifest.signed || key_path.is_some();
    let signing_key = if do_sign {
        let key = load_payload_rsa_key(key_path)?;
        let key_label = match key_path {
            None => "AOSP testkey (testkey.pk8 + testkey.x509.pem)".to_string(),
            Some(p) => format!("custom ({})", p.display()),
        };
        tracing::info!("OTA signing key: {key_label}");
        Some(key)
    } else {
        None
    };

    // Determine exact protobuf Signatures blob size so `signatures_offset` & `signatures_size`
    // can be embedded into `DeltaArchiveManifest` before computing `metadata_signature`.
    let sig_proto_size = match &signing_key {
        Some(k) => {
            let dummy = encode_signatures_proto(&vec![0u8; k.size()]);
            dummy.len() as u64
        }
        None => 0,
    };

    let dpm_raw = match &manifest.dynamic_partition_metadata_hex {
        Some(h) if !h.is_empty() => Some(hex::decode(h).map_err(|e| {
            AmgError::InvalidImage(format!("invalid dynamic_partition_metadata_hex: {e}"))
        })?),
        _ => None,
    };

    let manifest_bytes = encode_delta_archive_manifest(
        block_size,
        if do_sign { Some(blobs_offset) } else { None },
        if do_sign { Some(sig_proto_size) } else { None },
        manifest.max_timestamp,
        &part_updates,
        dpm_raw.as_deref(),
    );

    let metadata_sig_size_u32 = u32::try_from(sig_proto_size)
        .map_err(|_| AmgError::InvalidImage("metadata signature exceeds u32".to_string()))?;

    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&PAYLOAD_MAGIC);
    header[4..12].copy_from_slice(&2u64.to_be_bytes());
    header[12..20].copy_from_slice(&(manifest_bytes.len() as u64).to_be_bytes());
    header[20..24].copy_from_slice(&metadata_sig_size_u32.to_be_bytes());

    let metadata_sig_bytes = if let Some(priv_key) = &signing_key {
        let mut meta_input = Vec::with_capacity(header.len() + manifest_bytes.len());
        meta_input.extend_from_slice(&header);
        meta_input.extend_from_slice(&manifest_bytes);
        let raw_sig = sign_rsa_pkcs1v15_sha256(priv_key, &meta_input);
        let encoded = encode_signatures_proto(&raw_sig);
        debug_assert_eq!(encoded.len() as u64, sig_proto_size);
        encoded
    } else {
        Vec::new()
    };

    let mut out_writer = BufWriter::with_capacity(256 * 1024, File::create(out_path)?);
    let mut payload_hasher = Sha256::new();

    out_writer.write_all(&header)?;
    payload_hasher.update(header);
    out_writer.write_all(&manifest_bytes)?;
    payload_hasher.update(&manifest_bytes);
    if !metadata_sig_bytes.is_empty() {
        out_writer.write_all(&metadata_sig_bytes)?;
        payload_hasher.update(&metadata_sig_bytes);
    }

    let metadata_size = (header.len() + manifest_bytes.len() + metadata_sig_bytes.len()) as u64;
    let metadata_sha256: [u8; 32] = payload_hasher.clone().finalize().into();

    // Stream blobs into output while hashing for payload signature.
    let mut blobs_reader = BufReader::with_capacity(256 * 1024, File::open(&tmp_blobs_path)?);
    let mut copy_buf = [0u8; 256 * 1024];
    loop {
        let n = blobs_reader.read(&mut copy_buf)?;
        if n == 0 {
            break;
        }
        out_writer.write_all(&copy_buf[..n])?;
        payload_hasher.update(&copy_buf[..n]);
    }

    let payload_sha256: [u8; 32] = if let Some(priv_key) = &signing_key {
        let mut full_file_hasher = payload_hasher.clone();
        // Sign the pre-hashed payload digest via PKCS#1 v1.5 SHA-256.
        let digest = payload_hasher.finalize();
        let raw_sig = sign_rsa_pkcs1v15_prehash_sha256(priv_key, &digest)?;
        let encoded = encode_signatures_proto(&raw_sig);
        debug_assert_eq!(encoded.len() as u64, sig_proto_size);
        out_writer.write_all(&encoded)?;
        full_file_hasher.update(&encoded);
        full_file_hasher.finalize().into()
    } else {
        payload_hasher.finalize().into()
    };

    out_writer.flush()?;
    let payload_size = fs::metadata(out_path)?.len();

    Ok(PayloadPackSummary {
        payload_size,
        payload_sha256,
        metadata_size,
        metadata_sha256,
        partition_count: part_updates.len(),
        signed: do_sign,
    })
}

/// Repack extracted partition images into a complete, streaming, 4096-byte-aligned Android A/B
/// `ota.zip` with `payload.bin`, `payload_properties.txt`, preserved `META-INF/com/android/metadata`
/// (with updated `ota-property-files` offsets), ZIP64 support, and Android Recovery whole-file
/// PKCS#7 / CMS `SignedData` signature.
pub fn pack_ota_zip_file(
    dir: &Path,
    manifest: &PayloadManifest,
    out_path: &Path,
    key_path: Option<&Path>,
) -> Result<OtaZipPackSummary> {
    let tmp_payload_path = out_path.with_extension("payload.bin.tmp");
    let _payload_guard = TempFileGuard(tmp_payload_path.clone());

    let payload_summary = pack_payload_file(dir, manifest, &tmp_payload_path, key_path)?;

    let props_text = format!(
        "FILE_HASH={}\nFILE_SIZE={}\nMETADATA_HASH={}\nMETADATA_SIZE={}\n",
        base64_encode(&payload_summary.payload_sha256),
        payload_summary.payload_size,
        base64_encode(&payload_summary.metadata_sha256),
        payload_summary.metadata_size,
    );

    let mut zip = StreamingZipWriter::create(out_path)?;

    // 1. Write `payload.bin` STORED and 4096-byte aligned for Android `update_engine`.
    let (payload_offset, payload_size) =
        zip.write_file_stored_aligned("payload.bin", &tmp_payload_path, 4096)?;

    // 2. Write `payload_properties.txt` STORED.
    let (props_offset, props_size) =
        zip.write_bytes_stored("payload_properties.txt", props_text.as_bytes())?;

    // 3. Write preserved auxiliary files (except `META-INF/com/android/metadata` which is written last).
    let meta_root = dir.join(OTA_META_DIR);
    let mut property_entries: Vec<(String, u64, u64)> = vec![
        (
            "payload_metadata.bin".to_string(),
            payload_offset,
            payload_summary.metadata_size,
        ),
        ("payload.bin".to_string(), payload_offset, payload_size),
        (
            "payload_properties.txt".to_string(),
            props_offset,
            props_size,
        ),
    ];

    let mut orig_metadata_text: Option<String> = None;
    for rel_name in &manifest.ota_extra_files {
        let src_path = meta_root.join(rel_name);
        if !src_path.is_file() {
            continue;
        }
        if rel_name == "META-INF/com/android/metadata" {
            orig_metadata_text = fs::read_to_string(&src_path).ok();
            continue;
        }
        let (off, sz) = zip.write_file_stored_aligned(rel_name, &src_path, 1)?;
        if matches!(
            rel_name.as_str(),
            "care_map.pb" | "compatibility.zip" | "apex_info.pb"
        ) {
            property_entries.push((rel_name.clone(), off, sz));
        }
    }

    // 4. Write `META-INF/com/android/metadata` with updated `ota-property-files`.
    let updated_metadata = build_ota_metadata_text(
        orig_metadata_text.as_deref(),
        &property_entries,
        manifest.max_timestamp,
    );
    zip.write_bytes_stored("META-INF/com/android/metadata", updated_metadata.as_bytes())?;

    // Finalize Central Directory + EOCD (with 0-byte comment placeholder).
    let eocd_offset = zip.finish()?;

    // 5. Append Android Recovery whole-file PKCS#7 / CMS SignedData signature in EOCD comment.
    let (priv_key, cert_der, key_label) = load_ota_signing_key_and_cert(key_path)?;
    if !payload_summary.signed {
        tracing::info!("OTA signing key: {key_label}");
    }
    sign_zip_whole_file_with_cert(out_path, eocd_offset, &priv_key, &cert_der)?;

    let zip_size = fs::metadata(out_path)?.len();
    Ok(OtaZipPackSummary {
        zip_size,
        payload_size,
        payload_offset,
        partition_count: payload_summary.partition_count,
        signed: true,
    })
}

fn build_ota_metadata_text(
    orig: Option<&str>,
    property_entries: &[(String, u64, u64)],
    max_timestamp: i64,
) -> String {
    let prop_val: String = property_entries
        .iter()
        .map(|(name, off, sz)| format!("{name}:{off}:{sz}"))
        .collect::<Vec<_>>()
        .join(",");
    let prop_line = format!("ota-property-files={prop_val}");

    if let Some(text) = orig {
        let mut lines: Vec<String> = Vec::new();
        let mut replaced = false;
        for line in text.lines() {
            if line.starts_with("ota-property-files=") {
                lines.push(prop_line.clone());
                replaced = true;
            } else {
                lines.push(line.to_string());
            }
        }
        if !replaced {
            lines.push(prop_line);
        }
        let mut out = lines.join("\n");
        out.push('\n');
        out
    } else {
        let mut out = String::from("ota-type=AB\n");
        if max_timestamp > 0 {
            out.push_str(&format!("post-timestamp={max_timestamp}\n"));
        }
        out.push_str(&prop_line);
        out.push('\n');
        out
    }
}

struct ZipCdEntry {
    name: Vec<u8>,
    crc32: u32,
    size: u64,
    local_header_offset: u64,
}

struct StreamingZipWriter {
    writer: BufWriter<File>,
    offset: u64,
    entries: Vec<ZipCdEntry>,
}

impl StreamingZipWriter {
    fn create(path: &Path) -> Result<Self> {
        let file = File::create(path)?;
        Ok(Self {
            writer: BufWriter::with_capacity(256 * 1024, file),
            offset: 0,
            entries: Vec::new(),
        })
    }

    fn write_bytes_stored(&mut self, name: &str, data: &[u8]) -> Result<(u64, u64)> {
        let crc = crc32_ieee_update(0, data);
        let size = data.len() as u64;
        let data_offset = self.write_local_header(name, crc, size, 1)?;
        self.writer.write_all(data)?;
        self.offset += size;
        Ok((data_offset, size))
    }

    fn write_file_stored_aligned(
        &mut self,
        name: &str,
        src_path: &Path,
        alignment: u64,
    ) -> Result<(u64, u64)> {
        let size = fs::metadata(src_path)?.len();
        // Streaming CRC-32 pass before writing local header (no data descriptor needed,
        // required by Android update_engine / recovery).
        let mut crc = 0u32;
        let mut reader = BufReader::with_capacity(256 * 1024, File::open(src_path)?);
        let mut buf = [0u8; 256 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            crc = crc32_ieee_update(crc, &buf[..n]);
        }

        let data_offset = self.write_local_header(name, crc, size, alignment)?;

        let mut reader = BufReader::with_capacity(256 * 1024, File::open(src_path)?);
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.writer.write_all(&buf[..n])?;
            self.offset += n as u64;
        }
        Ok((data_offset, size))
    }

    fn write_local_header(
        &mut self,
        name: &str,
        crc32: u32,
        size: u64,
        alignment: u64,
    ) -> Result<u64> {
        let local_header_offset = self.offset;
        let name_bytes = name.as_bytes();
        let need_zip64 = size >= 0xFFFF_FFFF;

        let mut extra = Vec::new();
        if need_zip64 {
            // ZIP64 Extended Information Extra Field (0x0001): uncomp_size (8) + comp_size (8)
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&16u16.to_le_bytes());
            extra.extend_from_slice(&size.to_le_bytes());
            extra.extend_from_slice(&size.to_le_bytes());
        }

        if alignment > 1 {
            let unaligned_data_off = local_header_offset + 30 + name_bytes.len() as u64 + extra.len() as u64;
            let rem = unaligned_data_off % alignment;
            if rem != 0 {
                let pad = (alignment - rem) as usize;
                extra.resize(extra.len() + pad, 0);
            }
        }

        let size32 = if need_zip64 { 0xFFFF_FFFFu32 } else { size as u32 };
        let version_needed: u16 = if need_zip64 { 45 } else { 20 };

        let mut lfh = [0u8; 30];
        lfh[0..4].copy_from_slice(&ZIP_LOCAL_FILE_MAGIC);
        lfh[4..6].copy_from_slice(&version_needed.to_le_bytes());
        lfh[6..8].copy_from_slice(&0u16.to_le_bytes()); // flags
        lfh[8..10].copy_from_slice(&0u16.to_le_bytes()); // method = STORED
        lfh[10..12].copy_from_slice(&0u16.to_le_bytes()); // mod time
        lfh[12..14].copy_from_slice(&0u16.to_le_bytes()); // mod date
        lfh[14..18].copy_from_slice(&crc32.to_le_bytes());
        lfh[18..22].copy_from_slice(&size32.to_le_bytes());
        lfh[22..26].copy_from_slice(&size32.to_le_bytes());
        lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        lfh[28..30].copy_from_slice(&(extra.len() as u16).to_le_bytes());

        self.writer.write_all(&lfh)?;
        self.writer.write_all(name_bytes)?;
        self.writer.write_all(&extra)?;
        self.offset += 30 + name_bytes.len() as u64 + extra.len() as u64;

        self.entries.push(ZipCdEntry {
            name: name_bytes.to_vec(),
            crc32,
            size,
            local_header_offset,
        });

        Ok(self.offset)
    }

    /// Write Central Directory, optional ZIP64 EOCD + Locator, and EOCD.
    /// Returns the byte offset of the 22-byte EOCD record.
    fn finish(mut self) -> Result<u64> {
        let cd_offset = self.offset;
        let mut any_zip64 = false;

        for e in &self.entries {
            let need_size64 = e.size >= 0xFFFF_FFFF;
            let need_off64 = e.local_header_offset >= 0xFFFF_FFFF;
            let need_z64 = need_size64 || need_off64;
            if need_z64 {
                any_zip64 = true;
            }

            let mut extra = Vec::new();
            if need_z64 {
                let mut z64_body = Vec::new();
                if need_size64 {
                    z64_body.extend_from_slice(&e.size.to_le_bytes());
                    z64_body.extend_from_slice(&e.size.to_le_bytes());
                }
                if need_off64 {
                    z64_body.extend_from_slice(&e.local_header_offset.to_le_bytes());
                }
                extra.extend_from_slice(&0x0001u16.to_le_bytes());
                extra.extend_from_slice(&(z64_body.len() as u16).to_le_bytes());
                extra.extend_from_slice(&z64_body);
            }

            let size32 = if need_size64 { 0xFFFF_FFFFu32 } else { e.size as u32 };
            let off32 = if need_off64 {
                0xFFFF_FFFFu32
            } else {
                e.local_header_offset as u32
            };
            let version: u16 = if need_z64 { 45 } else { 20 };

            let mut cd = [0u8; 46];
            cd[0..4].copy_from_slice(&ZIP_CENTRAL_DIR_MAGIC);
            cd[4..6].copy_from_slice(&version.to_le_bytes());
            cd[6..8].copy_from_slice(&version.to_le_bytes());
            cd[8..10].copy_from_slice(&0u16.to_le_bytes()); // flags
            cd[10..12].copy_from_slice(&0u16.to_le_bytes()); // STORED
            cd[16..20].copy_from_slice(&e.crc32.to_le_bytes());
            cd[20..24].copy_from_slice(&size32.to_le_bytes());
            cd[24..28].copy_from_slice(&size32.to_le_bytes());
            cd[28..30].copy_from_slice(&(e.name.len() as u16).to_le_bytes());
            cd[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
            cd[42..46].copy_from_slice(&off32.to_le_bytes());

            self.writer.write_all(&cd)?;
            self.writer.write_all(&e.name)?;
            self.writer.write_all(&extra)?;
            self.offset += 46 + e.name.len() as u64 + extra.len() as u64;
        }

        let cd_size = self.offset - cd_offset;
        let entry_count = self.entries.len() as u64;

        if any_zip64 || cd_offset >= 0xFFFF_FFFF || cd_size >= 0xFFFF_FFFF || entry_count >= 0xFFFF
        {
            let z64_eocd_offset = self.offset;
            let mut z64_eocd = [0u8; 56];
            z64_eocd[0..4].copy_from_slice(&ZIP64_EOCD_MAGIC);
            z64_eocd[4..12].copy_from_slice(&44u64.to_le_bytes());
            z64_eocd[12..14].copy_from_slice(&45u16.to_le_bytes());
            z64_eocd[14..16].copy_from_slice(&45u16.to_le_bytes());
            z64_eocd[24..32].copy_from_slice(&entry_count.to_le_bytes());
            z64_eocd[32..40].copy_from_slice(&entry_count.to_le_bytes());
            z64_eocd[40..48].copy_from_slice(&cd_size.to_le_bytes());
            z64_eocd[48..56].copy_from_slice(&cd_offset.to_le_bytes());
            self.writer.write_all(&z64_eocd)?;
            self.offset += 56;

            let mut z64_loc = [0u8; 20];
            z64_loc[0..4].copy_from_slice(&ZIP64_EOCD_LOCATOR_MAGIC);
            z64_loc[4..8].copy_from_slice(&0u32.to_le_bytes());
            z64_loc[8..16].copy_from_slice(&z64_eocd_offset.to_le_bytes());
            z64_loc[16..20].copy_from_slice(&1u32.to_le_bytes());
            self.writer.write_all(&z64_loc)?;
            self.offset += 20;
        }

        let eocd_offset = self.offset;
        let entries16 = entry_count.min(0xFFFF) as u16;
        let cd_size32 = cd_size.min(0xFFFF_FFFF) as u32;
        let cd_off32 = cd_offset.min(0xFFFF_FFFF) as u32;

        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&ZIP_EOCD_MAGIC);
        eocd[8..10].copy_from_slice(&entries16.to_le_bytes());
        eocd[10..12].copy_from_slice(&entries16.to_le_bytes());
        eocd[12..16].copy_from_slice(&cd_size32.to_le_bytes());
        eocd[16..20].copy_from_slice(&cd_off32.to_le_bytes());
        eocd[20..22].copy_from_slice(&0u16.to_le_bytes()); // comment_len placeholder
        self.writer.write_all(&eocd)?;
        self.writer.flush()?;

        Ok(eocd_offset)
    }
}

/// Build a deterministic self-signed X.509 DER certificate for a custom `priv_key`.
pub(crate) fn build_ota_signing_cert_der(priv_key: &RsaPrivateKey) -> Result<Vec<u8>> {
    let spki_der = priv_key
        .to_public_key()
        .to_public_key_der()
        .map_err(|e| AmgError::Avb(format!("failed to encode RSA SPKI DER: {e}")))?;
    build_minimal_self_signed_x509(priv_key, spki_der.as_bytes())
}

/// Sign `zip_path` with an Android Recovery whole-file PKCS#7 / CMS `SignedData` signature
/// using the supplied X.509 DER certificate `cert_der` (SHA-256).
pub(crate) fn sign_zip_whole_file_with_cert(
    zip_path: &Path,
    eocd_offset: u64,
    priv_key: &RsaPrivateKey,
    cert_der: &[u8],
) -> Result<()> {
    sign_zip_whole_file_with_cert_alg(zip_path, eocd_offset, priv_key, cert_der, false, &[])
}

/// Sign `zip_path` with an Android Recovery whole-file PKCS#7 / CMS `SignedData` signature
/// using either SHA-1 (`use_sha1 = true`, matching Android 8.x SignApk) or SHA-256,
/// optionally preceded by a SignApk EOCD comment prefix (e.g. `b"signed by SignApk\0"`).
pub(crate) fn sign_zip_whole_file_with_cert_alg(
    zip_path: &Path,
    eocd_offset: u64,
    priv_key: &RsaPrivateKey,
    cert_der: &[u8],
    use_sha1: bool,
    comment_prefix: &[u8],
) -> Result<()> {
    // Hash zip[0 .. eocd_offset + 20] (everything up to, excluding, the 2-byte EOCD comment_len).
    let signed_len = eocd_offset + 20;
    let mut reader = BufReader::with_capacity(256 * 1024, File::open(zip_path)?);
    let mut buf = [0u8; 256 * 1024];
    let mut remaining = signed_len;

    let raw_sig = if use_sha1 {
        let mut hasher = sha1::Sha1::new();
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            reader.read_exact(&mut buf[..to_read])?;
            hasher.update(&buf[..to_read]);
            remaining -= to_read as u64;
        }
        drop(reader);
        let digest = hasher.finalize();
        sign_rsa_pkcs1v15_prehash_sha1(priv_key, &digest)?
    } else {
        let mut hasher = Sha256::new();
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            reader.read_exact(&mut buf[..to_read])?;
            hasher.update(&buf[..to_read]);
            remaining -= to_read as u64;
        }
        drop(reader);
        let digest = hasher.finalize();
        sign_rsa_pkcs1v15_prehash_sha256(priv_key, &digest)?
    };

    let pkcs7_der = build_pkcs7_signed_data_der_with_alg(cert_der, &raw_sig, use_sha1);

    let sig_start = u16::try_from(pkcs7_der.len() + 6).map_err(|_| {
        AmgError::InvalidImage("PKCS#7 ZIP signature exceeds 64 KiB".to_string())
    })?;
    let comment_size = u16::try_from(comment_prefix.len() + pkcs7_der.len() + 6).map_err(|_| {
        AmgError::InvalidImage("PKCS#7 ZIP signature comment exceeds 64 KiB".to_string())
    })?;

    let mut file = fs::OpenOptions::new().read(true).write(true).open(zip_path)?;
    file.seek(SeekFrom::Start(eocd_offset + 20))?;
    file.write_all(&comment_size.to_le_bytes())?;
    file.write_all(comment_prefix)?;
    file.write_all(&pkcs7_der)?;
    // Android Recovery 6-byte signature footer: [signature_start u16 LE][0xFF][0xFF][comment_size u16 LE]
    file.write_all(&sig_start.to_le_bytes())?;
    file.write_all(&[0xFF, 0xFF])?;
    file.write_all(&comment_size.to_le_bytes())?;
    file.flush()?;
    Ok(())
}

/// Read one DER TLV starting at `pos`, returning `(tag, full_tlv_slice, value_slice, next_pos)`.
fn read_der_tlv<'a>(buf: &'a [u8], pos: usize) -> Option<(u8, &'a [u8], &'a [u8], usize)> {
    let tag = *buf.get(pos)?;
    let len_byte = *buf.get(pos + 1)?;
    let (val_start, val_len) = if (len_byte & 0x80) == 0 {
        (pos + 2, usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 || pos + 2 + count > buf.len() {
            return None;
        }
        let mut len = 0usize;
        for &b in &buf[pos + 2..pos + 2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (pos + 2 + count, len)
    };
    let val_end = val_start.checked_add(val_len)?;
    if val_end > buf.len() {
        return None;
    }
    Some((tag, &buf[pos..val_end], &buf[val_start..val_end], val_end))
}

/// Extract `(issuer_der_tlv, serial_der_tlv)` from an X.509 DER `Certificate`.
fn parse_x509_issuer_and_serial(cert_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (cert_tag, _, cert_body, _) = read_der_tlv(cert_der, 0)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, _, tbs_body, _) = read_der_tlv(cert_body, 0)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut pos = 0usize;
    // Optional explicit [0] version
    let (tag0, _, _, next0) = read_der_tlv(tbs_body, pos)?;
    if tag0 == 0xA0 {
        pos = next0;
    }
    // serialNumber (INTEGER)
    let (ser_tag, ser_tlv, _, next_ser) = read_der_tlv(tbs_body, pos)?;
    if ser_tag != 0x02 {
        return None;
    }
    // signature (AlgorithmIdentifier SEQUENCE)
    let (sig_tag, _, _, next_sig) = read_der_tlv(tbs_body, next_ser)?;
    if sig_tag != 0x30 {
        return None;
    }
    // issuer (Name SEQUENCE)
    let (iss_tag, iss_tlv, _, _) = read_der_tlv(tbs_body, next_sig)?;
    if iss_tag != 0x30 {
        return None;
    }
    Some((iss_tlv.to_vec(), ser_tlv.to_vec()))
}

/// Build a DER-encoded PKCS#7 / CMS `ContentInfo` containing `SignedData` using either
/// SHA-1 (`use_sha1 = true`, matching AOSP SignApk `sha1` + `rsaEncryption`) or SHA-256.
pub(crate) fn build_pkcs7_signed_data_der_with_alg(
    cert_der: &[u8],
    raw_sig: &[u8],
    use_sha1: bool,
) -> Vec<u8> {
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_OID: u8 = 0x06;
    const TAG_UTF8_STRING: u8 = 0x0C;
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_SET: u8 = 0x31;

    // OID 1.2.840.113549.1.7.2 (id-signedData)
    let oid_signed_data = der_tlv(TAG_OID, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
    // OID 1.2.840.113549.1.7.1 (id-data)
    let oid_data = der_tlv(TAG_OID, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]);
    // AlgorithmIdentifier for SHA-1 (1.3.14.3.2.26, NULL)
    let alg_sha1: &[u8] = &[
        0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00,
    ];
    // AlgorithmIdentifier for SHA-256 (2.16.840.1.101.3.4.2.1, NULL)
    let alg_sha256: &[u8] = &[
        0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];
    // AlgorithmIdentifier for rsaEncryption (1.2.840.113549.1.1.1, NULL) — RFC 5652 / SignApk
    let alg_rsa_encryption: &[u8] = &[
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];

    let digest_alg = if use_sha1 { alg_sha1 } else { alg_sha256 };
    let sig_alg = if use_sha1 {
        alg_rsa_encryption
    } else {
        ALG_SHA256_RSA_DER
    };

    let (issuer, serial) = parse_x509_issuer_and_serial(cert_der).unwrap_or_else(|| {
        let mut atv = Vec::new();
        atv.extend_from_slice(&der_tlv(TAG_OID, &[0x55, 0x04, 0x03]));
        atv.extend_from_slice(&der_tlv(TAG_UTF8_STRING, b"Android"));
        let fallback_issuer = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &atv)));
        (fallback_issuer, der_integer_u64(1))
    });

    let mut sid_body = Vec::new();
    sid_body.extend_from_slice(&issuer);
    sid_body.extend_from_slice(&serial);
    let sid = der_tlv(TAG_SEQUENCE, &sid_body);

    // SignerInfo
    let mut si_body = Vec::new();
    si_body.extend_from_slice(&der_integer_u64(1)); // version = 1
    si_body.extend_from_slice(&sid);
    si_body.extend_from_slice(digest_alg);
    si_body.extend_from_slice(sig_alg);
    si_body.extend_from_slice(&der_tlv(TAG_OCTET_STRING, raw_sig));
    let signer_infos = der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &si_body));

    // SignedData
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&der_integer_u64(1)); // version = 1
    sd_body.extend_from_slice(&der_tlv(TAG_SET, digest_alg)); // digestAlgorithms
    sd_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &oid_data)); // encapContentInfo
    sd_body.extend_from_slice(&der_tlv(0xA0, cert_der)); // certificates [0] IMPLICIT
    sd_body.extend_from_slice(&signer_infos);
    let signed_data = der_tlv(TAG_SEQUENCE, &sd_body);

    // ContentInfo
    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&oid_signed_data);
    ci_body.extend_from_slice(&der_tlv(0xA0, &signed_data));
    der_tlv(TAG_SEQUENCE, &ci_body)
}

pub(crate) fn crc32_ieee_update(crc: u32, bytes: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in bytes {
        c ^= u32::from(b);
        for _ in 0..8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
        }
    }
    !c
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_pem_der(pem: &str) -> Result<Vec<u8>> {
    let mut b64 = Vec::new();
    for line in pem.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("-----") {
            continue;
        }
        b64.extend_from_slice(t.as_bytes());
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b64.len() * 3 / 4);
    for chunk in b64.chunks(4) {
        if chunk.len() < 4 {
            return Err(AmgError::Avb("invalid PEM base64 length".to_string()));
        }
        let a = val(chunk[0]).ok_or_else(|| AmgError::Avb("invalid PEM base64 char".into()))?;
        let b = val(chunk[1]).ok_or_else(|| AmgError::Avb("invalid PEM base64 char".into()))?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or_else(|| AmgError::Avb("invalid PEM base64 char".into()))?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d =
                    val(chunk[3]).ok_or_else(|| AmgError::Avb("invalid PEM base64 char".into()))?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

/// Load the OTA signing keypair `(RsaPrivateKey, cert_der, human_label)`:
/// - When `key_path` is `None`, uses the bundled official AOSP `testkey.pk8` + `testkey.x509.pem`.
/// - When `key_path` is `Some(path)`, loads the custom PEM/PK8 key and generates a matching X.509 cert.
pub(crate) fn load_ota_signing_key_and_cert(
    key_path: Option<&Path>,
) -> Result<(RsaPrivateKey, Vec<u8>, String)> {
    match key_path {
        None => {
            let key = load_payload_rsa_key(None)?;
            let cert_der = decode_pem_der(DEFAULT_OTA_TESTKEY_CERT_PEM)?;
            Ok((
                key,
                cert_der,
                "AOSP testkey (testkey.pk8 + testkey.x509.pem)".to_string(),
            ))
        }
        Some(p) => {
            let key = load_payload_rsa_key(Some(p))?;
            let cert_der = build_ota_signing_cert_der(&key)?;
            Ok((key, cert_der, format!("custom ({})", p.display())))
        }
    }
}

pub(crate) fn load_payload_rsa_key(key_path: Option<&Path>) -> Result<RsaPrivateKey> {
    let raw = match key_path {
        Some(p) => fs::read(p)?,
        None => DEFAULT_OTA_TESTKEY_PEM.as_bytes().to_vec(),
    };
    if let Ok(pem) = std::str::from_utf8(&raw) {
        if let Ok(k) = RsaPrivateKey::from_pkcs8_pem(pem) {
            return Ok(k);
        }
        if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(pem) {
            return Ok(k);
        }
    }
    rsa::pkcs8::DecodePrivateKey::from_pkcs8_der(&raw)
        .map_err(|e| AmgError::Avb(format!("failed to parse RSA private key (PEM/PK8): {e}")))
}

pub(crate) fn sign_rsa_pkcs1v15_sha256(key: &RsaPrivateKey, data: &[u8]) -> Vec<u8> {
    let sk = SigningKey::<Sha256>::new(key.clone());
    sk.sign(data).to_vec()
}

pub(crate) fn sign_rsa_pkcs1v15_sha1(key: &RsaPrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    let digest = sha1::Sha1::digest(data);
    sign_rsa_pkcs1v15_prehash_sha1(key, &digest)
}

fn sign_rsa_pkcs1v15_prehash_sha256(key: &RsaPrivateKey, digest: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs1v15::Pkcs1v15Sign;
    key.sign(Pkcs1v15Sign::new::<Sha256>(), digest)
        .map_err(|e| AmgError::Avb(format!("payload RSA signing failed: {e}")))
}

fn sign_rsa_pkcs1v15_prehash_sha1(key: &RsaPrivateKey, digest: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs1v15::Pkcs1v15Sign;
    // RFC 3447 §9.2 DigestInfo prefix for SHA-1 (OID 1.3.14.3.2.26, NULL, OCTET STRING len 20)
    const SHA1_DIGEST_INFO_PREFIX: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
    ];
    let mut digest_info = Vec::with_capacity(SHA1_DIGEST_INFO_PREFIX.len() + digest.len());
    digest_info.extend_from_slice(&SHA1_DIGEST_INFO_PREFIX);
    digest_info.extend_from_slice(digest);
    key.sign(Pkcs1v15Sign::new_unprefixed(), &digest_info)
        .map_err(|e| AmgError::Avb(format!("payload RSA SHA-1 signing failed: {e}")))
}

fn pb_write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_write_tag_varint(out: &mut Vec<u8>, field: u32, val: u64) {
    pb_write_varint(out, (u64::from(field) << 3) | 0);
    pb_write_varint(out, val);
}

fn pb_write_tag_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    pb_write_varint(out, (u64::from(field) << 3) | 2);
    pb_write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn pb_write_tag_fixed32(out: &mut Vec<u8>, field: u32, val: u32) {
    pb_write_varint(out, (u64::from(field) << 3) | 5);
    out.extend_from_slice(&val.to_le_bytes());
}

fn encode_signatures_proto(raw_sig: &[u8]) -> Vec<u8> {
    let mut sig_msg = Vec::with_capacity(raw_sig.len() + 16);
    pb_write_tag_bytes(&mut sig_msg, 2, raw_sig);
    pb_write_tag_fixed32(&mut sig_msg, 3, raw_sig.len() as u32);
    let mut wrapper = Vec::with_capacity(sig_msg.len() + 8);
    pb_write_tag_bytes(&mut wrapper, 1, &sig_msg);
    wrapper
}

fn encode_delta_archive_manifest(
    block_size: u32,
    signatures_offset: Option<u64>,
    signatures_size: Option<u64>,
    max_timestamp: i64,
    partitions: &[PartitionUpdate],
    dynamic_partition_metadata: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    pb_write_tag_varint(&mut out, 3, u64::from(block_size));
    if let Some(off) = signatures_offset {
        pb_write_tag_varint(&mut out, 4, off);
    }
    if let Some(sz) = signatures_size {
        pb_write_tag_varint(&mut out, 5, sz);
    }
    pb_write_tag_varint(&mut out, 12, 0); // minor_version = 0 (full OTA)

    for p in partitions {
        let mut p_buf = Vec::new();
        pb_write_tag_bytes(&mut p_buf, 1, p.partition_name.as_bytes());

        let mut pi_buf = Vec::new();
        pb_write_tag_varint(&mut pi_buf, 1, p.new_size);
        if !p.new_hash.is_empty() {
            pb_write_tag_bytes(&mut pi_buf, 2, &p.new_hash);
        }
        pb_write_tag_bytes(&mut p_buf, 7, &pi_buf);

        for op in &p.operations {
            let mut op_buf = Vec::new();
            pb_write_tag_varint(&mut op_buf, 1, op.op_type);
            if op.data_length > 0 {
                pb_write_tag_varint(&mut op_buf, 2, op.data_offset);
                pb_write_tag_varint(&mut op_buf, 3, op.data_length);
            }
            for ext in &op.dst_extents {
                let mut ext_buf = Vec::new();
                pb_write_tag_varint(&mut ext_buf, 1, ext.start_block);
                pb_write_tag_varint(&mut ext_buf, 2, ext.num_blocks);
                pb_write_tag_bytes(&mut op_buf, 6, &ext_buf);
            }
            if !op.data_sha256_hash.is_empty() {
                pb_write_tag_bytes(&mut op_buf, 7, &op.data_sha256_hash);
            }
            pb_write_tag_bytes(&mut p_buf, 8, &op_buf);
        }

        pb_write_tag_bytes(&mut out, 13, &p_buf);
    }

    if max_timestamp != 0 {
        pb_write_tag_varint(&mut out, 14, max_timestamp as u64);
    }
    if let Some(dpm) = dynamic_partition_metadata {
        pb_write_tag_bytes(&mut out, 15, dpm);
    }

    out
}

fn sha256_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_vec())
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency Protobuf wire decoder for `update_metadata.proto`
// ---------------------------------------------------------------------------

struct PbReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PbReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            result |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                return Err(AmgError::InvalidImage("protobuf varint overflow".to_string()));
            }
        }
        Err(AmgError::InvalidImage("truncated protobuf varint".to_string()))
    }

    fn read_tag(&mut self) -> Result<(u32, u8)> {
        let tag = self.read_varint()?;
        Ok(((tag >> 3) as u32, (tag & 0x07) as u8))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| AmgError::InvalidImage("protobuf length exceeds usize".to_string()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| AmgError::InvalidImage("protobuf slice overflow".to_string()))?;
        if end > self.data.len() {
            return Err(AmgError::InvalidImage("truncated protobuf bytes".to_string()));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<()> {
        match wire_type {
            0 => {
                self.read_varint()?;
            }
            1 => {
                if self.pos + 8 > self.data.len() {
                    return Err(AmgError::InvalidImage("truncated protobuf fixed64".to_string()));
                }
                self.pos += 8;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                if self.pos + 4 > self.data.len() {
                    return Err(AmgError::InvalidImage("truncated protobuf fixed32".to_string()));
                }
                self.pos += 4;
            }
            other => {
                return Err(AmgError::InvalidImage(format!(
                    "unsupported protobuf wire type: {other}"
                )));
            }
        }
        Ok(())
    }
}

fn decode_delta_archive_manifest(bytes: &[u8]) -> Result<DeltaArchiveManifest> {
    let mut r = PbReader::new(bytes);
    let mut block_size = 4096u32;
    let mut minor_version = 0u32;
    let mut max_timestamp = 0i64;
    let mut partitions = Vec::new();
    let mut dynamic_partition_metadata_raw = None;

    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (3, 0) => block_size = r.read_varint()? as u32,
            (12, 0) => minor_version = r.read_varint()? as u32,
            (13, 2) => {
                let sub = r.read_bytes()?;
                partitions.push(decode_partition_update(sub)?);
            }
            (14, 0) => max_timestamp = r.read_varint()? as i64,
            (15, 2) => dynamic_partition_metadata_raw = Some(r.read_bytes()?.to_vec()),
            _ => r.skip_field(wire)?,
        }
    }

    Ok(DeltaArchiveManifest {
        block_size,
        minor_version,
        max_timestamp,
        partitions,
        dynamic_partition_metadata_raw,
    })
}

fn decode_partition_update(bytes: &[u8]) -> Result<PartitionUpdate> {
    let mut r = PbReader::new(bytes);
    let mut partition_name = String::new();
    let mut new_size = 0u64;
    let mut new_hash = Vec::new();
    let mut operations = Vec::new();

    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                let s = r.read_bytes()?;
                partition_name = String::from_utf8_lossy(s).into_owned();
            }
            (7, 2) => {
                let sub = r.read_bytes()?;
                let (sz, hash) = decode_partition_info(sub)?;
                new_size = sz;
                new_hash = hash;
            }
            (8, 2) => {
                let sub = r.read_bytes()?;
                operations.push(decode_install_operation(sub)?);
            }
            _ => r.skip_field(wire)?,
        }
    }

    Ok(PartitionUpdate {
        partition_name,
        new_size,
        new_hash,
        operations,
    })
}

fn decode_partition_info(bytes: &[u8]) -> Result<(u64, Vec<u8>)> {
    let mut r = PbReader::new(bytes);
    let mut size = 0u64;
    let mut hash = Vec::new();
    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => size = r.read_varint()?,
            (2, 2) => hash = r.read_bytes()?.to_vec(),
            _ => r.skip_field(wire)?,
        }
    }
    Ok((size, hash))
}

fn decode_install_operation(bytes: &[u8]) -> Result<InstallOperation> {
    let mut r = PbReader::new(bytes);
    let mut op_type = 0u64;
    let mut data_offset = 0u64;
    let mut data_length = 0u64;
    let mut dst_extents = Vec::new();
    let mut data_sha256_hash = Vec::new();

    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => op_type = r.read_varint()?,
            (2, 0) => data_offset = r.read_varint()?,
            (3, 0) => data_length = r.read_varint()?,
            (6, 2) => {
                let sub = r.read_bytes()?;
                dst_extents.push(decode_extent(sub)?);
            }
            (7, 2) => data_sha256_hash = r.read_bytes()?.to_vec(),
            _ => r.skip_field(wire)?,
        }
    }

    Ok(InstallOperation {
        op_type,
        data_offset,
        data_length,
        dst_extents,
        data_sha256_hash,
    })
}

fn decode_extent(bytes: &[u8]) -> Result<Extent> {
    let mut r = PbReader::new(bytes);
    let mut start_block = 0u64;
    let mut num_blocks = 0u64;
    while !r.is_eof() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => start_block = r.read_varint()?,
            (2, 0) => num_blocks = r.read_varint()?,
            _ => r.skip_field(wire)?,
        }
    }
    Ok(Extent {
        start_block,
        num_blocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ramdisk::compress::{compress, CompressionFormat};
    use tempfile::TempDir;

    fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_tag_varint(out: &mut Vec<u8>, field: u32, val: u64) {
        pb_varint(out, (u64::from(field) << 3) | 0);
        pb_varint(out, val);
    }

    fn pb_tag_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
        pb_varint(out, (u64::from(field) << 3) | 2);
        pb_varint(out, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }

    fn encode_extent(start_block: u64, num_blocks: u64) -> Vec<u8> {
        let mut out = Vec::new();
        pb_tag_varint(&mut out, 1, start_block);
        pb_tag_varint(&mut out, 2, num_blocks);
        out
    }

    fn encode_op(op_type: u64, data_offset: u64, data_len: u64, ext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        pb_tag_varint(&mut out, 1, op_type);
        if data_len > 0 {
            pb_tag_varint(&mut out, 2, data_offset);
            pb_tag_varint(&mut out, 3, data_len);
        }
        pb_tag_bytes(&mut out, 6, ext);
        out
    }

    fn encode_part_info(size: u64, hash: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        pb_tag_varint(&mut out, 1, size);
        pb_tag_bytes(&mut out, 2, hash);
        out
    }

    #[test]
    fn payload_inspect_and_unpack_replace_xz_zstd_zero_with_sha256_verify() {
        let blk = 4096usize;

        // Partition 1: "boot" (2 blocks: block 0 via REPLACE_XZ, block 1 via ZERO)
        let mut boot_blk0 = vec![0u8; blk];
        boot_blk0[0..8].copy_from_slice(b"ANDROID!");
        let boot_xz = compress(&boot_blk0, CompressionFormat::Xz).unwrap();
        let mut expected_boot = Vec::with_capacity(2 * blk);
        expected_boot.extend_from_slice(&boot_blk0);
        expected_boot.extend_from_slice(&vec![0u8; blk]);
        let boot_hash = Sha256::digest(&expected_boot);

        // Partition 2: "vbmeta" (1 block via ZSTD, truncated to 1024 bytes via new_partition_info.size)
        let mut vb_blk0 = vec![0u8; blk];
        vb_blk0[0..4].copy_from_slice(b"AVB0");
        let vb_zstd = compress(&vb_blk0, CompressionFormat::Zstd).unwrap();
        let expected_vb = vb_blk0[..1024].to_vec();
        let vb_hash = Sha256::digest(&expected_vb);

        let mut blobs = Vec::new();
        let boot_off = blobs.len() as u64;
        blobs.extend_from_slice(&boot_xz);
        let vb_off = blobs.len() as u64;
        blobs.extend_from_slice(&vb_zstd);

        // Encode PartitionUpdate for "boot"
        let mut part_boot = Vec::new();
        pb_tag_bytes(&mut part_boot, 1, b"boot");
        pb_tag_bytes(
            &mut part_boot,
            7,
            &encode_part_info(expected_boot.len() as u64, &boot_hash),
        );
        pb_tag_bytes(
            &mut part_boot,
            8,
            &encode_op(OP_REPLACE_XZ, boot_off, boot_xz.len() as u64, &encode_extent(0, 1)),
        );
        pb_tag_bytes(
            &mut part_boot,
            8,
            &encode_op(OP_ZERO, 0, 0, &encode_extent(1, 1)),
        );

        // Encode PartitionUpdate for "vbmeta"
        let mut part_vb = Vec::new();
        pb_tag_bytes(&mut part_vb, 1, b"vbmeta");
        pb_tag_bytes(
            &mut part_vb,
            7,
            &encode_part_info(expected_vb.len() as u64, &vb_hash),
        );
        pb_tag_bytes(
            &mut part_vb,
            8,
            &encode_op(OP_ZSTD, vb_off, vb_zstd.len() as u64, &encode_extent(0, 1)),
        );

        // Encode DeltaArchiveManifest
        let mut manifest_pb = Vec::new();
        pb_tag_varint(&mut manifest_pb, 3, blk as u64);
        pb_tag_varint(&mut manifest_pb, 12, 0); // full OTA
        pb_tag_bytes(&mut manifest_pb, 13, &part_boot);
        pb_tag_bytes(&mut manifest_pb, 13, &part_vb);
        pb_tag_varint(&mut manifest_pb, 14, 1_700_000_000);

        // Assemble CrAU v2 payload.bin
        let mut payload = Vec::new();
        payload.extend_from_slice(&PAYLOAD_MAGIC);
        payload.extend_from_slice(&2u64.to_be_bytes());
        payload.extend_from_slice(&(manifest_pb.len() as u64).to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&manifest_pb);
        payload.extend_from_slice(&blobs);

        let tmp = TempDir::new().unwrap();
        let payload_path = tmp.path().join("payload.bin");
        fs::write(&payload_path, &payload).unwrap();

        assert!(is_payload_file(&payload_path).unwrap());

        let info = inspect_payload_file(&payload_path).unwrap();
        assert_eq!(info.version, 2);
        assert_eq!(info.block_size, 4096);
        assert_eq!(info.partitions.len(), 2);
        assert_eq!(info.partitions[0].name, "boot");
        assert_eq!(info.partitions[1].name, "vbmeta");

        let out_dir = tmp.path().join("out");
        let manifest = unpack_payload_file(&payload_path, "payload", &out_dir, &[]).unwrap();
        assert_eq!(manifest.partitions.len(), 2);
        assert_eq!(fs::read(out_dir.join("boot.img")).unwrap(), expected_boot);
        assert_eq!(fs::read(out_dir.join("vbmeta.img")).unwrap(), expected_vb);

        // Selective extraction: only `vbmeta`.
        let sel_dir = tmp.path().join("out_sel");
        let sel_manifest = unpack_payload_file(
            &payload_path,
            "payload",
            &sel_dir,
            &["vbmeta".to_string()],
        )
        .unwrap();
        assert_eq!(sel_manifest.partitions.len(), 1);
        assert_eq!(sel_manifest.partitions[0].name, "vbmeta");
        assert!(sel_dir.join("vbmeta.img").exists());
        assert!(!sel_dir.join("boot.img").exists());

        // Unknown partition filter must fail with helpful error.
        let err = unpack_payload_file(
            &payload_path,
            "payload",
            &sel_dir,
            &["nonexistent".to_string()],
        )
        .unwrap_err();
        assert!(err.to_string().contains("not found in OTA payload"));

        // Wrap payload.bin inside a minimal valid STORED ota.zip and verify direct streaming inspect & unpack.
        let ota_zip_path = tmp.path().join("ota.zip");
        let zip_bytes = build_test_ota_zip(&payload);
        fs::write(&ota_zip_path, &zip_bytes).unwrap();

        assert!(is_payload_or_ota_zip_file(&ota_zip_path).unwrap());
        let zip_info = inspect_payload_file(&ota_zip_path).unwrap();
        assert_eq!(zip_info.format, "ota_zip");
        assert_eq!(zip_info.partitions.len(), 2);

        let zip_out = tmp.path().join("out_zip");
        let zip_manifest = unpack_payload_file(
            &ota_zip_path,
            "ota",
            &zip_out,
            &["boot".to_string()],
        )
        .unwrap();
        assert_eq!(zip_manifest.partitions.len(), 1);
        assert_eq!(fs::read(zip_out.join("boot.img")).unwrap(), expected_boot);
        assert!(!zip_out.join("vbmeta.img").exists());

        // Full repack + RSA v2 signing roundtrip: edit boot.img, pack -> signed payload.repacked.bin -> unpack & verify.
        let mut edited_boot = expected_boot.clone();
        edited_boot[8..16].copy_from_slice(b"MODIFIED");
        fs::write(out_dir.join("boot.img"), &edited_boot).unwrap();

        let mut signed_manifest = manifest.clone();
        signed_manifest.signed = true;
        let repacked_path = out_dir.join("payload.repacked.bin");
        let summary = pack_payload_file(&out_dir, &signed_manifest, &repacked_path, None).unwrap();
        assert!(summary.signed);
        assert_eq!(summary.partition_count, 2);

        let repacked_info = inspect_payload_file(&repacked_path).unwrap();
        assert!(repacked_info.metadata_signature_size > 0);
        assert_eq!(repacked_info.partitions.len(), 2);

        let verify_dir = tmp.path().join("verify_repacked");
        let verified_manifest =
            unpack_payload_file(&repacked_path, "payload", &verify_dir, &[]).unwrap();
        assert!(verified_manifest.signed);
        assert_eq!(fs::read(verify_dir.join("boot.img")).unwrap(), edited_boot);
        assert_eq!(fs::read(verify_dir.join("vbmeta.img")).unwrap(), expected_vb);
    }

    fn build_test_ota_zip(payload: &[u8]) -> Vec<u8> {
        let mut zip = Vec::new();

        // Entry 1: META-INF/com/android/metadata (STORED)
        let meta_name = b"META-INF/com/android/metadata";
        let meta_data = b"ota-type=AB\n";
        let meta_off = zip.len() as u32;
        write_zip_lfh(&mut zip, meta_name, meta_data);

        // Entry 2: payload.bin (STORED)
        let pay_name = b"payload.bin";
        let pay_off = zip.len() as u32;
        write_zip_lfh(&mut zip, pay_name, payload);

        // Central Directory
        let cd_off = zip.len() as u32;
        write_zip_cdh(&mut zip, meta_name, meta_data.len() as u32, meta_off);
        write_zip_cdh(&mut zip, pay_name, payload.len() as u32, pay_off);
        let cd_size = (zip.len() as u32) - cd_off;

        // End of Central Directory (22 bytes)
        zip.extend_from_slice(&ZIP_EOCD_MAGIC);
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk num
        zip.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        zip.extend_from_slice(&2u16.to_le_bytes()); // entries on disk
        zip.extend_from_slice(&2u16.to_le_bytes()); // total entries
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
        zip
    }

    fn write_zip_lfh(out: &mut Vec<u8>, name: &[u8], data: &[u8]) {
        out.extend_from_slice(&ZIP_LOCAL_FILE_MAGIC);
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // comp size
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncomp size
        out.extend_from_slice(&(name.len() as u16).to_le_bytes()); // name len
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(data);
    }

    fn write_zip_cdh(out: &mut Vec<u8>, name: &[u8], size: u32, lfh_off: u32) {
        out.extend_from_slice(&ZIP_CENTRAL_DIR_MAGIC);
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&size.to_le_bytes()); // comp size
        out.extend_from_slice(&size.to_le_bytes()); // uncomp size
        out.extend_from_slice(&(name.len() as u16).to_le_bytes()); // name len
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&lfh_off.to_le_bytes()); // local header offset
        out.extend_from_slice(name);
    }

    #[test]
    fn ota_zip_unpack_edit_repack_aligned_and_pkcs7_signed() {
        let tmp = tempfile::tempdir().unwrap();

        // Build an initial signed payload.bin, then wrap it in a minimal ota.zip.
        let init_dir = tmp.path().join("init");
        fs::create_dir_all(&init_dir).unwrap();
        let boot_v1 = vec![0x11u8; 8192];
        let vendor_v1 = vec![0x22u8; 4096];
        fs::write(init_dir.join("boot.img"), &boot_v1).unwrap();
        fs::write(init_dir.join("vendor_boot.img"), &vendor_v1).unwrap();

        let seed_manifest = PayloadManifest {
            source_name: "ota".to_string(),
            source_is_ota_zip: true,
            version: 2,
            minor_version: 0,
            block_size: 4096,
            max_timestamp: 1_700_000_000,
            signed: true,
            dynamic_partition_metadata_hex: None,
            ota_extra_files: Vec::new(),
            partitions: vec![
                PayloadExtractedPartition {
                    name: "boot".to_string(),
                    file: "boot.img".to_string(),
                    size: boot_v1.len() as u64,
                    sha256: None,
                },
                PayloadExtractedPartition {
                    name: "vendor_boot".to_string(),
                    file: "vendor_boot.img".to_string(),
                    size: vendor_v1.len() as u64,
                    sha256: None,
                },
            ],
        };
        let seed_payload_path = tmp.path().join("seed_payload.bin");
        pack_payload_file(&init_dir, &seed_manifest, &seed_payload_path, None).unwrap();
        let seed_payload_bytes = fs::read(&seed_payload_path).unwrap();

        let orig_ota_zip = tmp.path().join("orig_ota.zip");
        fs::write(&orig_ota_zip, build_test_ota_zip(&seed_payload_bytes)).unwrap();

        // 1. Unpack ota.zip and verify metadata preservation.
        let unpack_dir = tmp.path().join("unpacked");
        let manifest = unpack_payload_file(&orig_ota_zip, "orig_ota", &unpack_dir, &[]).unwrap();
        assert!(manifest.source_is_ota_zip);
        assert!(manifest
            .ota_extra_files
            .contains(&"META-INF/com/android/metadata".to_string()));
        assert!(unpack_dir.join("ota_meta/META-INF/com/android/metadata").is_file());

        // 2. Edit boot.img and repack as ota.zip.
        let boot_v2 = vec![0x77u8; 12288];
        fs::write(unpack_dir.join("boot.img"), &boot_v2).unwrap();

        let repacked_zip = tmp.path().join("repacked_ota.zip");
        let summary = pack_ota_zip_file(&unpack_dir, &manifest, &repacked_zip, None).unwrap();
        assert!(summary.signed);
        assert_eq!(summary.partition_count, 2);
        assert_eq!(
            summary.payload_offset % 4096,
            0,
            "payload.bin inside repacked ota.zip must be 4096-byte aligned"
        );

        // 3. Verify Android Recovery whole-file PKCS#7 footer marker (0xFF 0xFF).
        let zip_bytes = fs::read(&repacked_zip).unwrap();
        assert!(zip_bytes.len() > 64);
        let footer = &zip_bytes[zip_bytes.len() - 6..];
        assert_eq!(&footer[2..4], &[0xFF, 0xFF]);
        let sig_start = u16::from_le_bytes([footer[0], footer[1]]) as usize;
        let comment_size = u16::from_le_bytes([footer[4], footer[5]]) as usize;
        assert_eq!(sig_start, comment_size);
        let pkcs7_start = zip_bytes.len() - sig_start;
        assert_eq!(zip_bytes[pkcs7_start], 0x30, "PKCS#7 ContentInfo must start with DER SEQUENCE");

        // 4. Re-inspect and re-unpack the repacked ota.zip and verify contents + metadata.
        let info = inspect_payload_file(&repacked_zip).unwrap();
        assert_eq!(info.format, "ota_zip");
        assert_eq!(info.partitions.len(), 2);
        assert_eq!(info.partitions[0].size, boot_v2.len() as u64);

        let verify_dir = tmp.path().join("verified");
        let manifest2 = unpack_payload_file(&repacked_zip, "repacked_ota", &verify_dir, &[]).unwrap();
        assert!(manifest2.source_is_ota_zip);
        assert_eq!(fs::read(verify_dir.join("boot.img")).unwrap(), boot_v2);
        assert_eq!(fs::read(verify_dir.join("vendor_boot.img")).unwrap(), vendor_v1);

        let meta_text = fs::read_to_string(
            verify_dir.join("ota_meta/META-INF/com/android/metadata"),
        )
        .unwrap();
        assert!(meta_text.contains("ota-type=AB"));
        assert!(meta_text.contains(&format!(
            "payload.bin:{}:{}",
            summary.payload_offset, summary.payload_size
        )));
    }
}
