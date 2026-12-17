//! Legacy Android OTA (`ota.zip` without `payload.bin`, e.g. BLOCK / FILE OTA using
//! `META-INF/com/google/android/updater-script`) inspector, unpacker, and repacker
//! with two-layer JAR v1 (`MANIFEST.MF` / `CERT.SF` / `CERT.RSA` + `otacert`) and
//! SignApk whole-file PKCS#7 signing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::error::{AmgError, Result};
use crate::format::payload::{
    base64_encode, build_pkcs7_signed_data_der_with_alg, crc32_ieee_update,
    load_ota_signing_key_and_cert, sign_rsa_pkcs1v15_sha1, sign_rsa_pkcs1v15_sha256,
    sign_zip_whole_file_with_cert_alg,
};

const ZIP_LFH_SIG: u32 = 0x0403_4b50;
const ZIP_DATA_DESC_SIG: u32 = 0x0807_4b50;
const ZIP_CDH_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_METHOD_STORE: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;
/// Java `ZipOutputStream` flags for `DEFLATED` entries: bit 3 (Data Descriptor) + bit 11 (UTF-8).
const ZIP_FLAG_DATA_DESC_UTF8: u16 = 0x0808;
/// Java `JarOutputStream` 4-byte JAR magic extra field on the first entry:
/// Extra Field ID `0xCAFE` (`JAR_MAGIC`, little-endian `0xFE 0xCA`) with data length `0x0000`.
/// Origin: OpenJDK `java.util.jar.JarOutputStream.putNextEntry()` (added in JDK-4138619 /
/// documented in JDK-6808540 so Solaris could identify executable JARs), inherited by AOSP
/// `SignApk.java` (`new JarOutputStream(...)`).
const JAR_MAGIC_EXTRA: [u8; 4] = [0xFE, 0xCA, 0x00, 0x00];
/// Standard AOSP SignApk EOCD comment prefix before the whole-file PKCS#7 signature.
const SIGNAPK_COMMENT_PREFIX: &[u8] = b"signed by SignApk\0";

/// Standard AOSP SignApk deterministic DOS timestamp: 2008-02-29 10:33:46.
const SIGNAPK_DOS_TIME: u16 = 0x5437;
const SIGNAPK_DOS_DATE: u16 = 0x385D;

const ENTRY_METADATA: &str = "META-INF/com/android/metadata";
const ENTRY_OTACERT: &str = "META-INF/com/android/otacert";
const ENTRY_UPDATER_SCRIPT: &str = "META-INF/com/google/android/updater-script";
const ENTRY_UPDATE_BINARY: &str = "META-INF/com/google/android/update-binary";
const ENTRY_MANIFEST_MF: &str = "META-INF/MANIFEST.MF";
const ENTRY_CERT_SF: &str = "META-INF/CERT.SF";
const ENTRY_CERT_RSA: &str = "META-INF/CERT.RSA";

/// Entry metadata recorded in `amg.json` for deterministic legacy OTA repacking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyOtaEntryMeta {
    pub path: String,
    pub compression_method: u16,
}

/// Manifest stored in `amg.json` when unpacking a legacy Android OTA ZIP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyOtaManifest {
    pub source_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ota_type: Option<String>,
    pub entries: Vec<LegacyOtaEntryMeta>,
    #[serde(default)]
    pub jar_signed: bool,
    #[serde(default)]
    pub whole_file_signed: bool,
    #[serde(default)]
    pub has_otacert: bool,
    /// Original JAR / SignApk digest algorithm (`"sha1"` or `"sha256"`), detected from `MANIFEST.MF`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<String>,
    /// Per-entry digest attribute name in `CERT.SF` (e.g. `"SHA1-Digest-Manifest"` for historic
    /// SignApk vs `"SHA1-Digest"` / `"SHA-256-Digest"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sf_entry_digest_attr: Option<String>,
    /// Entry order recorded from the original `META-INF/MANIFEST.MF` sections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_order: Vec<String>,
    /// True when the original ZIP wrote Java `ZipOutputStream` Data Descriptors (`flag = 0x0808`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub use_data_descriptor: bool,
    /// True when the original ZIP's first entry carried the Java `JarOutputStream` `0xCAFE` extra field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub jar_magic_extra: bool,
    /// True when the original SignApk EOCD comment began with `"signed by SignApk\0"`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signapk_comment_prefix: bool,
}

/// Summary of a single ZIP entry for `amg inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LegacyOtaEntryInspectInfo {
    pub path: String,
    pub compression: &'static str,
    pub uncompressed_size: u64,
    pub compressed_size: u64,
}

/// Read-only inspection report for a legacy Android OTA ZIP (`amg inspect [--json]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LegacyOtaInspectInfo {
    pub image_type: &'static str,
    pub file_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ota_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub android_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_timestamp: Option<String>,
    pub jar_signed: bool,
    pub whole_file_signed: bool,
    pub has_otacert: bool,
    pub entry_count: usize,
    pub entries: Vec<LegacyOtaEntryInspectInfo>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct ZipCdEntry {
    name: String,
    method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    lfh_offset: u64,
}

struct ParsedZip {
    file_size: u64,
    entries: Vec<ZipCdEntry>,
    whole_file_signed: bool,
    use_data_descriptor: bool,
    jar_magic_extra: bool,
    signapk_comment_prefix: bool,
}

fn is_generated_sig_entry(name: &str) -> bool {
    matches!(
        name,
        ENTRY_MANIFEST_MF | ENTRY_CERT_SF | ENTRY_CERT_RSA | ENTRY_OTACERT
    ) || (name.starts_with("META-INF/")
        && (name.ends_with(".SF") || name.ends_with(".RSA") || name.ends_with(".DSA")))
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn parse_zip_directory(file: &mut File) -> Result<Option<ParsedZip>> {
    let file_size = file.metadata()?.len();
    if file_size < 22 {
        return Ok(None);
    }
    let mut lead = [0u8; 4];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut lead)?;
    if u32::from_le_bytes(lead) != ZIP_LFH_SIG {
        return Ok(None);
    }

    let search_len = file_size.min(65535 + 22) as usize;
    let search_start = file_size - search_len as u64;
    file.seek(SeekFrom::Start(search_start))?;
    let mut tail = vec![0u8; search_len];
    file.read_exact(&mut tail)?;

    // Locate EOCD scanning backwards so comment_len matches the exact end of file.
    let mut eocd_rel = None;
    for i in (0..=search_len - 22).rev() {
        if read_u32_le(&tail, i) == ZIP_EOCD_SIG {
            let comment_len = usize::from(read_u16_le(&tail, i + 20));
            if i + 22 + comment_len == search_len {
                eocd_rel = Some(i);
                break;
            }
        }
    }
    let Some(eocd_i) = eocd_rel else {
        return Ok(None);
    };

    let comment_len = usize::from(read_u16_le(&tail, eocd_i + 20));
    let comment = &tail[eocd_i + 22..eocd_i + 22 + comment_len];
    let whole_file_signed = comment.len() >= 6
        && comment[comment.len() - 4] == 0xFF
        && comment[comment.len() - 3] == 0xFF
        && usize::from(read_u16_le(comment, comment.len() - 2)) == comment.len();
    let signapk_comment_prefix = whole_file_signed && comment.starts_with(SIGNAPK_COMMENT_PREFIX);

    let mut cd_entries_count = u64::from(read_u16_le(&tail, eocd_i + 10));
    let mut cd_size = u64::from(read_u32_le(&tail, eocd_i + 12));
    let mut cd_offset = u64::from(read_u32_le(&tail, eocd_i + 16));

    // Handle ZIP64 EOCD if present.
    if cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || cd_entries_count == 0xFFFF {
        if eocd_i >= 20 && read_u32_le(&tail, eocd_i - 20) == 0x0706_4b50 {
            let z64_off = read_u64_le(&tail, eocd_i - 12);
            if z64_off + 56 <= file_size {
                let mut z64 = [0u8; 56];
                file.seek(SeekFrom::Start(z64_off))?;
                file.read_exact(&mut z64)?;
                if read_u32_le(&z64, 0) == 0x0606_4b50 {
                    cd_entries_count = read_u64_le(&z64, 32);
                    cd_size = read_u64_le(&z64, 40);
                    cd_offset = read_u64_le(&z64, 48);
                }
            }
        }
    }

    if cd_offset.saturating_add(cd_size) > file_size {
        return Err(AmgError::InvalidImage(
            "ZIP central directory extends past end of file".to_string(),
        ));
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd_buf)?;

    let mut entries = Vec::with_capacity(cd_entries_count.min(4096) as usize);
    let mut use_data_descriptor = false;
    let mut jar_magic_extra = false;
    let mut pos = 0usize;
    while pos + 46 <= cd_buf.len() {
        if read_u32_le(&cd_buf, pos) != ZIP_CDH_SIG {
            break;
        }
        let flags = read_u16_le(&cd_buf, pos + 8);
        let method = read_u16_le(&cd_buf, pos + 10);
        let crc32 = read_u32_le(&cd_buf, pos + 16);
        let mut comp_size = u64::from(read_u32_le(&cd_buf, pos + 20));
        let mut uncomp_size = u64::from(read_u32_le(&cd_buf, pos + 24));
        let name_len = usize::from(read_u16_le(&cd_buf, pos + 28));
        let extra_len = usize::from(read_u16_le(&cd_buf, pos + 30));
        let cmt_len = usize::from(read_u16_le(&cd_buf, pos + 32));
        let mut lfh_offset = u64::from(read_u32_le(&cd_buf, pos + 42));

        let name_end = pos + 46 + name_len;
        let extra_end = name_end + extra_len;
        let next = extra_end + cmt_len;
        if next > cd_buf.len() {
            return Err(AmgError::InvalidImage(
                "truncated ZIP central directory entry".to_string(),
            ));
        }

        if (flags & 0x0008) != 0 {
            use_data_descriptor = true;
        }
        if entries.is_empty() && &cd_buf[name_end..extra_end] == JAR_MAGIC_EXTRA.as_slice() {
            jar_magic_extra = true;
        }

        let name = String::from_utf8_lossy(&cd_buf[pos + 46..name_end]).into_owned();
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || lfh_offset == 0xFFFF_FFFF {
            let extra = &cd_buf[name_end..extra_end];
            let mut ep = 0usize;
            while ep + 4 <= extra.len() {
                let id = read_u16_le(extra, ep);
                let sz = usize::from(read_u16_le(extra, ep + 2));
                ep += 4;
                if ep + sz > extra.len() {
                    break;
                }
                if id == 0x0001 {
                    let mut zp = ep;
                    if uncomp_size == 0xFFFF_FFFF && zp + 8 <= ep + sz {
                        uncomp_size = read_u64_le(extra, zp);
                        zp += 8;
                    }
                    if comp_size == 0xFFFF_FFFF && zp + 8 <= ep + sz {
                        comp_size = read_u64_le(extra, zp);
                        zp += 8;
                    }
                    if lfh_offset == 0xFFFF_FFFF && zp + 8 <= ep + sz {
                        lfh_offset = read_u64_le(extra, zp);
                    }
                    break;
                }
                ep += sz;
            }
        }

        entries.push(ZipCdEntry {
            name,
            method,
            crc32,
            comp_size,
            uncomp_size,
            lfh_offset,
        });
        pos = next;
    }

    Ok(Some(ParsedZip {
        file_size,
        entries,
        whole_file_signed,
        use_data_descriptor,
        jar_magic_extra,
        signapk_comment_prefix,
    }))
}

fn read_zip_entry_bytes(file: &mut File, entry: &ZipCdEntry) -> Result<Vec<u8>> {
    let mut lfh = [0u8; 30];
    file.seek(SeekFrom::Start(entry.lfh_offset))?;
    file.read_exact(&mut lfh)?;
    if read_u32_le(&lfh, 0) != ZIP_LFH_SIG {
        return Err(AmgError::InvalidImage(format!(
            "invalid ZIP local file header for '{}'",
            entry.name
        )));
    }
    let name_len = u64::from(read_u16_le(&lfh, 26));
    let extra_len = u64::from(read_u16_le(&lfh, 28));
    let data_offset = entry.lfh_offset + 30 + name_len + extra_len;
    file.seek(SeekFrom::Start(data_offset))?;

    let mut comp = vec![0u8; entry.comp_size as usize];
    file.read_exact(&mut comp)?;

    let raw = match entry.method {
        ZIP_METHOD_STORE => comp,
        ZIP_METHOD_DEFLATE => {
            let mut dec = DeflateDecoder::new(comp.as_slice());
            let mut out = Vec::with_capacity(entry.uncomp_size as usize);
            dec.read_to_end(&mut out).map_err(|e| {
                AmgError::Compression(format!("failed to inflate ZIP entry '{}': {e}", entry.name))
            })?;
            out
        }
        other => {
            return Err(AmgError::InvalidImage(format!(
                "unsupported ZIP compression method {other} for '{}'",
                entry.name
            )));
        }
    };

    let actual_crc = crc32_ieee_update(0, &raw);
    if actual_crc != entry.crc32 {
        return Err(AmgError::InvalidImage(format!(
            "CRC-32 mismatch for ZIP entry '{}' (expected 0x{:08x}, got 0x{:08x})",
            entry.name, entry.crc32, actual_crc
        )));
    }
    Ok(raw)
}

fn parse_ota_metadata_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

/// Extract `(android_version, build_id)` from an Android build fingerprint such as
/// `google/angler/angler:8.1.0/OPM7.181205.001/5080180:user/release-keys`.
fn parse_build_fingerprint(fp: &str) -> (Option<String>, Option<String>) {
    let Some((_, rest)) = fp.split_once(':') else {
        return (None, None);
    };
    let mut parts = rest.split('/');
    let ver = parts
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let build_id = parts
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    (ver, build_id)
}

fn validate_safe_rel_path(name: &str) -> Result<PathBuf> {
    let p = Path::new(name);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AmgError::InvalidImage(format!(
                    "unsafe path in OTA ZIP: '{name}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(AmgError::InvalidImage(format!(
            "empty path in OTA ZIP: '{name}'"
        )));
    }
    Ok(clean)
}

/// Returns `true` if `path` is a legacy Android OTA ZIP (non-A/B BLOCK/FILE OTA without `payload.bin`).
pub fn is_legacy_ota_zip_file(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let Some(zip) = parse_zip_directory(&mut file)? else {
        return Ok(false);
    };
    // A/B OTA ZIPs with `payload.bin` are handled by `format::payload`.
    if zip.entries.iter().any(|e| e.name == "payload.bin") {
        return Ok(false);
    }
    if zip
        .entries
        .iter()
        .any(|e| e.name == ENTRY_UPDATER_SCRIPT || e.name == ENTRY_UPDATE_BINARY)
    {
        return Ok(true);
    }
    if let Some(meta_entry) = zip.entries.iter().find(|e| e.name == ENTRY_METADATA) {
        if let Ok(bytes) = read_zip_entry_bytes(&mut file, meta_entry) {
            let kv = parse_ota_metadata_kv(&String::from_utf8_lossy(&bytes));
            if let Some(t) = kv.get("ota-type") {
                if !t.eq_ignore_ascii_case("AB") {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Inspect a legacy Android OTA ZIP without extracting it.
pub fn inspect_legacy_ota_file(path: &Path) -> Result<LegacyOtaInspectInfo> {
    let mut file = File::open(path)?;
    let zip = parse_zip_directory(&mut file)?.ok_or_else(|| {
        AmgError::InvalidImage(format!("not a valid ZIP archive: {}", path.display()))
    })?;

    let metadata = if let Some(meta_entry) = zip.entries.iter().find(|e| e.name == ENTRY_METADATA) {
        let bytes = read_zip_entry_bytes(&mut file, meta_entry)?;
        parse_ota_metadata_kv(&String::from_utf8_lossy(&bytes))
    } else {
        BTreeMap::new()
    };

    let post_build = metadata.get("post-build").cloned();
    let (android_version, build_id) = post_build
        .as_deref()
        .map(parse_build_fingerprint)
        .unwrap_or((None, None));

    let has_manifest = zip.entries.iter().any(|e| e.name == ENTRY_MANIFEST_MF);
    let has_sf = zip
        .entries
        .iter()
        .any(|e| e.name.starts_with("META-INF/") && e.name.ends_with(".SF"));
    let has_sig = zip
        .entries
        .iter()
        .any(|e| e.name.starts_with("META-INF/") && (e.name.ends_with(".RSA") || e.name.ends_with(".DSA")));
    let has_otacert = zip.entries.iter().any(|e| e.name == ENTRY_OTACERT);

    let entries: Vec<LegacyOtaEntryInspectInfo> = zip
        .entries
        .iter()
        .map(|e| LegacyOtaEntryInspectInfo {
            path: e.name.clone(),
            compression: match e.method {
                ZIP_METHOD_STORE => "store",
                ZIP_METHOD_DEFLATE => "deflate",
                _ => "other",
            },
            uncompressed_size: e.uncomp_size,
            compressed_size: e.comp_size,
        })
        .collect();

    Ok(LegacyOtaInspectInfo {
        image_type: "legacy_ota",
        file_size: zip.file_size,
        ota_type: metadata.get("ota-type").cloned(),
        pre_device: metadata.get("pre-device").cloned(),
        android_version,
        build_id,
        post_build,
        post_timestamp: metadata.get("post-timestamp").cloned(),
        jar_signed: has_manifest && has_sf && has_sig,
        whole_file_signed: zip.whole_file_signed,
        has_otacert,
        entry_count: entries.len(),
        entries,
        metadata,
    })
}

/// Unfold JAR manifest continuation lines (`\r\n ` or `\n `) into logical lines.
fn unfold_jar_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(prev) = lines.last_mut() {
                prev.push_str(cont);
                continue;
            }
        }
        lines.push(line.to_string());
    }
    lines
}

/// Extract `(digest_algorithm, manifest_order)` from an existing `META-INF/MANIFEST.MF`.
fn parse_manifest_sig_meta(raw: &[u8]) -> (Option<String>, Vec<String>) {
    let text = String::from_utf8_lossy(raw);
    let mut digest_alg: Option<String> = None;
    let mut order = Vec::new();
    for line in unfold_jar_lines(&text) {
        if let Some(name) = line.strip_prefix("Name: ") {
            order.push(name.to_string());
        } else if digest_alg.is_none() {
            if line.starts_with("SHA-256-Digest:") {
                digest_alg = Some("sha256".to_string());
            } else if line.starts_with("SHA1-Digest:") {
                digest_alg = Some("sha1".to_string());
            }
        }
    }
    (digest_alg, order)
}

/// Extract the per-entry digest attribute key (e.g. `"SHA1-Digest-Manifest"` or `"SHA-256-Digest"`)
/// from an existing `META-INF/*.SF`.
fn parse_sf_entry_digest_attr(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let mut in_entry = false;
    for line in unfold_jar_lines(&text) {
        if line.starts_with("Name: ") {
            in_entry = true;
            continue;
        }
        if in_entry {
            if let Some((k, _)) = line.split_once(':') {
                if k.contains("Digest") {
                    return Some(k.to_string());
                }
            }
        }
    }
    None
}

/// Unpack a legacy Android OTA ZIP into `out_dir`, extracting all original ZIP entries
/// (including signature files and `otacert` for inspection/verification); stale signature
/// artifacts are excluded from signing input and regenerated fresh on `pack`.
/// Returns `(manifest, extracted_file_count)` where `extracted_file_count` is the total number
/// of files written from the ZIP archive (excluding `amg.json`).
pub fn unpack_legacy_ota_file(path: &Path, out_dir: &Path) -> Result<(LegacyOtaManifest, usize)> {
    let mut file = File::open(path)?;
    let zip = parse_zip_directory(&mut file)?.ok_or_else(|| {
        AmgError::InvalidImage(format!("not a valid ZIP archive: {}", path.display()))
    })?;

    fs::create_dir_all(out_dir)?;

    let mut ota_type = None;
    let mut has_manifest = false;
    let mut has_sf = false;
    let mut has_sig = false;
    let mut has_otacert = false;
    let mut digest_algorithm = None;
    let mut sf_entry_digest_attr = None;
    let mut manifest_order = Vec::new();
    let mut manifest_entries = Vec::new();
    let mut extracted_files = 0usize;

    for entry in &zip.entries {
        if entry.name == ENTRY_MANIFEST_MF {
            has_manifest = true;
        } else if entry.name.starts_with("META-INF/") && entry.name.ends_with(".SF") {
            has_sf = true;
        } else if entry.name.starts_with("META-INF/")
            && (entry.name.ends_with(".RSA") || entry.name.ends_with(".DSA"))
        {
            has_sig = true;
        } else if entry.name == ENTRY_OTACERT {
            has_otacert = true;
        }

        if entry.name.ends_with('/') {
            let trimmed = entry.name.trim_end_matches('/');
            if !trimmed.is_empty() {
                let rel = validate_safe_rel_path(trimmed)?;
                fs::create_dir_all(out_dir.join(rel))?;
            }
            continue;
        }

        let rel = validate_safe_rel_path(&entry.name)?;
        let raw = read_zip_entry_bytes(&mut file, entry)?;
        if entry.name == ENTRY_METADATA {
            let kv = parse_ota_metadata_kv(&String::from_utf8_lossy(&raw));
            ota_type = kv.get("ota-type").cloned();
        } else if entry.name == ENTRY_MANIFEST_MF {
            let (alg, order) = parse_manifest_sig_meta(&raw);
            digest_algorithm = alg;
            manifest_order = order;
        } else if entry.name.starts_with("META-INF/") && entry.name.ends_with(".SF") {
            if sf_entry_digest_attr.is_none() {
                sf_entry_digest_attr = parse_sf_entry_digest_attr(&raw);
            }
        }
        let target = out_dir.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, &raw)?;
        extracted_files += 1;
        if !is_generated_sig_entry(&entry.name) {
            manifest_entries.push(LegacyOtaEntryMeta {
                path: entry.name.clone(),
                compression_method: entry.method,
            });
        }
    }

    let source_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ota")
        .to_string();

    Ok((
        LegacyOtaManifest {
            source_name,
            ota_type,
            entries: manifest_entries,
            jar_signed: has_manifest && has_sf && has_sig,
            whole_file_signed: zip.whole_file_signed,
            has_otacert,
            digest_algorithm,
            sf_entry_digest_attr,
            manifest_order,
            use_data_descriptor: zip.use_data_descriptor,
            jar_magic_extra: zip.jar_magic_extra,
            signapk_comment_prefix: zip.signapk_comment_prefix,
        },
        extracted_files,
    ))
}

fn format_cert_pem(cert_der: &[u8]) -> Vec<u8> {
    let b64 = base64_encode(cert_der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem.into_bytes()
}

fn collect_workspace_files(root: &Path, cur: &Path, out: &mut Vec<String>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_workspace_files(root, &p, out)?;
        } else if p.is_file() {
            let rel = p.strip_prefix(root).unwrap();
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str == "amg.json" || is_generated_sig_entry(&rel_str) {
                continue;
            }
            out.push(rel_str);
        }
    }
    Ok(())
}

/// Format a JAR manifest attribute line, wrapping at 72 bytes per the JAR specification.
fn push_manifest_attr(out: &mut String, key: &str, value: &str) {
    let line = format!("{key}: {value}");
    let bytes = line.as_bytes();
    if bytes.len() <= 70 {
        out.push_str(&line);
        out.push_str("\r\n");
        return;
    }
    // Wrap conservatively at 70 bytes with "\r\n " continuation.
    out.push_str(&line[..70]);
    out.push_str("\r\n");
    let mut rest = &line[70..];
    while !rest.is_empty() {
        let take = rest.len().min(69);
        out.push(' ');
        out.push_str(&rest[..take]);
        out.push_str("\r\n");
        rest = &rest[take..];
    }
}

fn digest_b64(data: &[u8], use_sha1: bool) -> String {
    if use_sha1 {
        base64_encode(&Sha1::digest(data))
    } else {
        base64_encode(&Sha256::digest(data))
    }
}

/// Build `(MANIFEST.MF, CERT.SF)` in standard JAR / Android SignApk format using either
/// SHA-1 (`use_sha1 = true`) or SHA-256 (`use_sha1 = false`).
fn build_jar_manifest_and_sf(
    files: &[(String, Vec<u8>)],
    use_sha1: bool,
    sf_entry_digest_attr: Option<&str>,
) -> (Vec<u8>, Vec<u8>) {
    let mf_attr = if use_sha1 {
        "SHA1-Digest"
    } else {
        "SHA-256-Digest"
    };
    let sf_manifest_attr = if use_sha1 {
        "SHA1-Digest-Manifest"
    } else {
        "SHA-256-Digest-Manifest"
    };
    let sf_entry_attr = sf_entry_digest_attr.unwrap_or(mf_attr);

    let mut mf = String::from("Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android SignApk)\r\n\r\n");
    let mut sf_sections = String::new();

    for (name, data) in files {
        let entry_digest = digest_b64(data, use_sha1);
        let mut section = String::new();
        push_manifest_attr(&mut section, "Name", name);
        push_manifest_attr(&mut section, mf_attr, &entry_digest);
        section.push_str("\r\n");
        mf.push_str(&section);

        let sec_digest = digest_b64(section.as_bytes(), use_sha1);
        push_manifest_attr(&mut sf_sections, "Name", name);
        push_manifest_attr(&mut sf_sections, sf_entry_attr, &sec_digest);
        sf_sections.push_str("\r\n");
    }

    let mf_digest = digest_b64(mf.as_bytes(), use_sha1);
    let mut sf = String::from("Signature-Version: 1.0\r\nCreated-By: 1.0 (Android SignApk)\r\n");
    push_manifest_attr(&mut sf, sf_manifest_attr, &mf_digest);
    sf.push_str("\r\n");
    sf.push_str(&sf_sections);

    (mf.into_bytes(), sf.into_bytes())
}

struct WrittenZipEntry {
    name: String,
    flags: u16,
    method: u16,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    extra: &'static [u8],
    lfh_offset: u32,
}

fn write_zip_entry(
    out: &mut File,
    name: &str,
    raw: &[u8],
    method: u16,
    use_data_descriptor: bool,
    extra: &'static [u8],
) -> Result<WrittenZipEntry> {
    let lfh_offset = u32::try_from(out.stream_position()?).map_err(|_| {
        AmgError::InvalidImage("legacy OTA ZIP offset exceeds 4 GiB".to_string())
    })?;
    let crc32 = crc32_ieee_update(0, raw);
    let comp_bytes: Vec<u8> = match method {
        ZIP_METHOD_STORE => raw.to_vec(),
        _ => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(raw).map_err(|e| {
                AmgError::Compression(format!("failed to deflate ZIP entry '{name}': {e}"))
            })?;
            enc.finish().map_err(|e| {
                AmgError::Compression(format!("failed to finish deflate for '{name}': {e}"))
            })?
        }
    };
    let actual_method = if method == ZIP_METHOD_STORE {
        ZIP_METHOD_STORE
    } else {
        ZIP_METHOD_DEFLATE
    };
    let comp_size = u32::try_from(comp_bytes.len())
        .map_err(|_| AmgError::InvalidImage(format!("ZIP entry '{name}' exceeds 4 GiB")))?;
    let uncomp_size = u32::try_from(raw.len())
        .map_err(|_| AmgError::InvalidImage(format!("ZIP entry '{name}' exceeds 4 GiB")))?;
    let name_bytes = name.as_bytes();
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| AmgError::InvalidImage(format!("ZIP entry name too long: '{name}'")))?;
    let extra_len = u16::try_from(extra.len()).unwrap();

    let emit_dd = use_data_descriptor && actual_method == ZIP_METHOD_DEFLATE;
    let flags = if emit_dd { ZIP_FLAG_DATA_DESC_UTF8 } else { 0 };

    let mut lfh = [0u8; 30];
    lfh[0..4].copy_from_slice(&ZIP_LFH_SIG.to_le_bytes());
    lfh[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
    lfh[6..8].copy_from_slice(&flags.to_le_bytes());
    lfh[8..10].copy_from_slice(&actual_method.to_le_bytes());
    lfh[10..12].copy_from_slice(&SIGNAPK_DOS_TIME.to_le_bytes());
    lfh[12..14].copy_from_slice(&SIGNAPK_DOS_DATE.to_le_bytes());
    if !emit_dd {
        lfh[14..18].copy_from_slice(&crc32.to_le_bytes());
        lfh[18..22].copy_from_slice(&comp_size.to_le_bytes());
        lfh[22..26].copy_from_slice(&uncomp_size.to_le_bytes());
    }
    lfh[26..28].copy_from_slice(&name_len.to_le_bytes());
    lfh[28..30].copy_from_slice(&extra_len.to_le_bytes());
    out.write_all(&lfh)?;
    out.write_all(name_bytes)?;
    out.write_all(extra)?;
    out.write_all(&comp_bytes)?;
    if emit_dd {
        let mut dd = [0u8; 16];
        dd[0..4].copy_from_slice(&ZIP_DATA_DESC_SIG.to_le_bytes());
        dd[4..8].copy_from_slice(&crc32.to_le_bytes());
        dd[8..12].copy_from_slice(&comp_size.to_le_bytes());
        dd[12..16].copy_from_slice(&uncomp_size.to_le_bytes());
        out.write_all(&dd)?;
    }

    Ok(WrittenZipEntry {
        name: name.to_string(),
        flags,
        method: actual_method,
        crc32,
        comp_size,
        uncomp_size,
        extra,
        lfh_offset,
    })
}

/// Repack an unpacked legacy Android OTA directory into a signed `ota.zip`, regenerating
/// `META-INF/com/android/otacert`, `MANIFEST.MF`, `CERT.SF`, `CERT.RSA`, and the SignApk
/// whole-file PKCS#7 footer.
pub fn pack_legacy_ota_file(
    dir: &Path,
    manifest: &LegacyOtaManifest,
    out_path: &Path,
    key_path: Option<&Path>,
) -> Result<u64> {
    let mut disk_files = Vec::new();
    collect_workspace_files(dir, dir, &mut disk_files)?;
    let disk_set: HashSet<String> = disk_files.iter().cloned().collect();

    let mut ordered_entries: Vec<(String, u16)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut method_map: HashMap<&str, u16> = HashMap::new();
    for meta in &manifest.entries {
        method_map.insert(meta.path.as_str(), meta.compression_method);
        if disk_set.contains(&meta.path) && seen.insert(meta.path.clone()) {
            ordered_entries.push((meta.path.clone(), meta.compression_method));
        }
    }
    for extra in disk_files {
        if seen.insert(extra.clone()) {
            let method = method_map
                .get(extra.as_str())
                .copied()
                .unwrap_or(ZIP_METHOD_DEFLATE);
            ordered_entries.push((extra, method));
        }
    }

    let mut payload_files: Vec<(String, Vec<u8>, u16)> = Vec::with_capacity(ordered_entries.len());
    for (name, method) in ordered_entries {
        let data = fs::read(dir.join(&name))?;
        payload_files.push((name, data, method));
    }

    let do_sign = manifest.jar_signed || manifest.whole_file_signed || key_path.is_some();
    let signing = if do_sign {
        let (priv_key, cert_der, key_label) = load_ota_signing_key_and_cert(key_path)?;
        tracing::info!("OTA signing key: {key_label}");
        Some((priv_key, cert_der))
    } else {
        None
    };

    if let Some((_, cert_der)) = &signing {
        if manifest.has_otacert || manifest.jar_signed || manifest.whole_file_signed {
            payload_files.push((
                ENTRY_OTACERT.to_string(),
                format_cert_pem(cert_der),
                ZIP_METHOD_DEFLATE,
            ));
        }
    }

    let use_sha1 = manifest
        .digest_algorithm
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("sha1"));

    let mut all_zip_entries: Vec<(String, Vec<u8>, u16)> = Vec::new();
    if let Some((priv_key, cert_der)) = &signing {
        if manifest.jar_signed || key_path.is_some() {
            let mut manifest_inputs: Vec<(String, Vec<u8>)> =
                Vec::with_capacity(payload_files.len());
            let mut added_mf: HashSet<&str> = HashSet::new();
            let data_by_name: HashMap<&str, &Vec<u8>> = payload_files
                .iter()
                .map(|(n, d, _)| (n.as_str(), d))
                .collect();
            for name in &manifest.manifest_order {
                if let Some(d) = data_by_name.get(name.as_str()) {
                    if added_mf.insert(name.as_str()) {
                        manifest_inputs.push((name.clone(), (*d).clone()));
                    }
                }
            }
            for (n, d, _) in &payload_files {
                if added_mf.insert(n.as_str()) {
                    manifest_inputs.push((n.clone(), d.clone()));
                }
            }
            let (mf_bytes, sf_bytes) = build_jar_manifest_and_sf(
                &manifest_inputs,
                use_sha1,
                manifest.sf_entry_digest_attr.as_deref(),
            );
            let sf_sig = if use_sha1 {
                sign_rsa_pkcs1v15_sha1(priv_key, &sf_bytes)?
            } else {
                sign_rsa_pkcs1v15_sha256(priv_key, &sf_bytes)
            };
            let cert_rsa = build_pkcs7_signed_data_der_with_alg(cert_der, &sf_sig, use_sha1);

            all_zip_entries.extend(payload_files);
            all_zip_entries.push((ENTRY_MANIFEST_MF.to_string(), mf_bytes, ZIP_METHOD_DEFLATE));
            all_zip_entries.push((ENTRY_CERT_SF.to_string(), sf_bytes, ZIP_METHOD_DEFLATE));
            all_zip_entries.push((ENTRY_CERT_RSA.to_string(), cert_rsa, ZIP_METHOD_DEFLATE));
        } else {
            all_zip_entries.extend(payload_files);
        }
    } else {
        all_zip_entries.extend(payload_files);
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut out = File::create(out_path)?;
    let mut written = Vec::with_capacity(all_zip_entries.len());
    for (idx, (name, data, method)) in all_zip_entries.iter().enumerate() {
        let extra: &'static [u8] = if idx == 0 && manifest.jar_magic_extra {
            &JAR_MAGIC_EXTRA
        } else {
            &[]
        };
        written.push(write_zip_entry(
            &mut out,
            name,
            data,
            *method,
            manifest.use_data_descriptor,
            extra,
        )?);
    }

    let cd_offset = u32::try_from(out.stream_position()?)
        .map_err(|_| AmgError::InvalidImage("legacy OTA central directory exceeds 4 GiB".into()))?;
    for e in &written {
        let name_bytes = e.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).unwrap();
        let extra_len = u16::try_from(e.extra.len()).unwrap();
        let mut cdh = [0u8; 46];
        cdh[0..4].copy_from_slice(&ZIP_CDH_SIG.to_le_bytes());
        cdh[4..6].copy_from_slice(&20u16.to_le_bytes()); // version made by
        cdh[6..8].copy_from_slice(&20u16.to_le_bytes()); // version needed
        cdh[8..10].copy_from_slice(&e.flags.to_le_bytes());
        cdh[10..12].copy_from_slice(&e.method.to_le_bytes());
        cdh[12..14].copy_from_slice(&SIGNAPK_DOS_TIME.to_le_bytes());
        cdh[14..16].copy_from_slice(&SIGNAPK_DOS_DATE.to_le_bytes());
        cdh[16..20].copy_from_slice(&e.crc32.to_le_bytes());
        cdh[20..24].copy_from_slice(&e.comp_size.to_le_bytes());
        cdh[24..28].copy_from_slice(&e.uncomp_size.to_le_bytes());
        cdh[28..30].copy_from_slice(&name_len.to_le_bytes());
        cdh[30..32].copy_from_slice(&extra_len.to_le_bytes());
        cdh[42..46].copy_from_slice(&e.lfh_offset.to_le_bytes());
        out.write_all(&cdh)?;
        out.write_all(name_bytes)?;
        out.write_all(e.extra)?;
    }
    let eocd_offset = out.stream_position()?;
    let cd_size = u32::try_from(eocd_offset - u64::from(cd_offset))
        .map_err(|_| AmgError::InvalidImage("legacy OTA central directory too large".into()))?;
    let entry_count = u16::try_from(written.len())
        .map_err(|_| AmgError::InvalidImage("too many entries in legacy OTA ZIP".into()))?;

    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    eocd[8..10].copy_from_slice(&entry_count.to_le_bytes());
    eocd[10..12].copy_from_slice(&entry_count.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    out.write_all(&eocd)?;
    out.flush()?;
    drop(out);

    if let Some((priv_key, cert_der)) = &signing {
        if manifest.whole_file_signed || key_path.is_some() {
            let comment_prefix: &[u8] = if manifest.signapk_comment_prefix {
                SIGNAPK_COMMENT_PREFIX
            } else {
                &[]
            };
            sign_zip_whole_file_with_cert_alg(
                out_path,
                eocd_offset,
                priv_key,
                cert_der,
                use_sha1,
                comment_prefix,
            )?;
        }
    }

    Ok(fs::metadata(out_path)?.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn legacy_ota_block_inspect_unpack_edit_restore_deterministic() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("META-INF/com/android")).unwrap();
        fs::create_dir_all(src_dir.join("META-INF/com/google/android")).unwrap();
        fs::write(
            src_dir.join(ENTRY_METADATA),
            "ota-required-cache=0\nota-type=BLOCK\npost-build=google/angler/angler:8.1.0/OPM7.181205.001/5080180:user/release-keys\npost-timestamp=1539967506\npre-device=angler\n",
        )
        .unwrap();
        fs::write(
            src_dir.join(ENTRY_UPDATER_SCRIPT),
            "ui_print(\"Updating bootloader...\");\npackage_extract_file(\"bootloader.pmic.img\", \"/dev/block/pmic\");\n",
        )
        .unwrap();
        fs::write(src_dir.join("bootloader.pmic.img"), vec![0x5Au8; 4096]).unwrap();

        let seed_manifest = LegacyOtaManifest {
            source_name: "ota".to_string(),
            ota_type: Some("BLOCK".to_string()),
            entries: vec![
                LegacyOtaEntryMeta {
                    path: ENTRY_METADATA.to_string(),
                    compression_method: ZIP_METHOD_DEFLATE,
                },
                LegacyOtaEntryMeta {
                    path: ENTRY_UPDATER_SCRIPT.to_string(),
                    compression_method: ZIP_METHOD_DEFLATE,
                },
                LegacyOtaEntryMeta {
                    path: "bootloader.pmic.img".to_string(),
                    compression_method: ZIP_METHOD_DEFLATE,
                },
            ],
            jar_signed: true,
            whole_file_signed: true,
            has_otacert: true,
            digest_algorithm: Some("sha1".to_string()),
            sf_entry_digest_attr: Some("SHA1-Digest-Manifest".to_string()),
            manifest_order: vec![
                ENTRY_UPDATER_SCRIPT.to_string(),
                ENTRY_OTACERT.to_string(),
                ENTRY_METADATA.to_string(),
                "bootloader.pmic.img".to_string(),
            ],
            use_data_descriptor: true,
            jar_magic_extra: true,
            signapk_comment_prefix: true,
        };

        let ota_zip = tmp.path().join("ota.zip");
        pack_legacy_ota_file(&src_dir, &seed_manifest, &ota_zip, None).unwrap();

        // 1. Detection & inspect
        assert!(is_legacy_ota_zip_file(&ota_zip).unwrap());
        let info = inspect_legacy_ota_file(&ota_zip).unwrap();
        assert_eq!(info.image_type, "legacy_ota");
        assert_eq!(info.ota_type.as_deref(), Some("BLOCK"));
        assert_eq!(info.pre_device.as_deref(), Some("angler"));
        assert_eq!(info.android_version.as_deref(), Some("8.1.0"));
        assert_eq!(info.build_id.as_deref(), Some("OPM7.181205.001"));
        assert!(info.jar_signed);
        assert!(info.whole_file_signed);
        assert!(info.has_otacert);
        assert_eq!(info.entry_count, 7);

        // 2. Unpack -> all 7 entries (including signature files) extracted byte-for-byte;
        //    no-edit repack excludes stale signatures and reproduces identical bytes with same testkey
        let out_dir = tmp.path().join("out");
        let (manifest, extracted_count) = unpack_legacy_ota_file(&ota_zip, &out_dir).unwrap();
        assert_eq!(extracted_count, 7);
        assert_eq!(manifest.entries.len(), 3);
        for sig_entry in [
            ENTRY_OTACERT,
            ENTRY_MANIFEST_MF,
            ENTRY_CERT_SF,
            ENTRY_CERT_RSA,
        ] {
            assert!(
                out_dir.join(sig_entry).exists(),
                "expected extracted signature artifact: {sig_entry}"
            );
        }
        // Verify all 7 extracted files match the ZIP entry bytes verbatim
        {
            let mut f = File::open(&ota_zip).unwrap();
            let parsed = parse_zip_directory(&mut f).unwrap().unwrap();
            assert_eq!(parsed.entries.len(), 7);
            for entry in &parsed.entries {
                let expected = read_zip_entry_bytes(&mut f, entry).unwrap();
                let actual = fs::read(out_dir.join(&entry.name)).unwrap();
                assert_eq!(actual, expected, "mismatch for extracted entry {}", entry.name);
            }
        }

        let rebuilt1 = tmp.path().join("rebuilt1.zip");
        pack_legacy_ota_file(&out_dir, &manifest, &rebuilt1, None).unwrap();
        assert_eq!(fs::read(&ota_zip).unwrap(), fs::read(&rebuilt1).unwrap());

        // 3. Edit updater-script -> pack changes bytes; restore -> pack matches rebuilt1 byte-for-byte
        let script_path = out_dir.join(ENTRY_UPDATER_SCRIPT);
        let orig_script = fs::read(&script_path).unwrap();
        let mut edited_script = orig_script.clone();
        edited_script.extend_from_slice(b"\nui_print(\"Done\");\n");
        fs::write(&script_path, &edited_script).unwrap();

        let edited_zip = tmp.path().join("edited.zip");
        pack_legacy_ota_file(&out_dir, &manifest, &edited_zip, None).unwrap();
        assert_ne!(fs::read(&rebuilt1).unwrap(), fs::read(&edited_zip).unwrap());

        fs::write(&script_path, &orig_script).unwrap();
        let restored_zip = tmp.path().join("restored.zip");
        pack_legacy_ota_file(&out_dir, &manifest, &restored_zip, None).unwrap();
        assert_eq!(fs::read(&rebuilt1).unwrap(), fs::read(&restored_zip).unwrap());
    }
}
