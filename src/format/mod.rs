//! Android image format detection, manifests, parsers, and serializers.

pub mod avb;
mod avb_keys;
pub mod boot;
pub mod dtb;
pub mod dtbo;
pub mod ext4;
pub mod kernel;
pub mod legacy_ota;
pub mod frp;
pub mod misc;
pub mod payload;
pub mod sparse;
pub mod vb1;
pub mod vendor_boot;

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};
use crate::format::avb::{VbmetaManifest, AVB_MAGIC};
use crate::format::boot::{BootImage, BootManifest, BOOT_MAGIC};
use crate::format::dtb::{DtbManifest, FDT_MAGIC};
use crate::format::dtbo::{DtboManifest, DTBO_MAGIC};
use crate::format::ext4::has_ext4_magic;
use crate::format::legacy_ota::LegacyOtaManifest;
use crate::format::misc::{has_misc_magic, MiscManifest, MISC_MIN_SIZE};
use crate::format::payload::{PayloadManifest, PAYLOAD_MAGIC};
use crate::format::sparse::{SparseManifest, SPARSE_MAGIC};
use crate::format::vendor_boot::{VendorBootManifest, VENDOR_BOOT_MAGIC};
use crate::ramdisk::compress::{decompress, CompressionFormat};
use crate::ramdisk::RamdiskManifest;

/// High-level Android image format detected from magic bytes (and filename fallback for blank misc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Boot,
    InitBoot,
    VendorBoot,
    Vbmeta,
    Ramdisk,
    Misc,
    Sparse,
    Dtbo,
    Dtb,
    Payload,
    Ext4,
}

/// Check if `raw` begins with a CPIO `newc` (`070701`) or `crc` (`070702`) magic header.
fn starts_with_cpio_magic(raw: &[u8]) -> bool {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map(|idx| &raw[idx..])
        .unwrap_or(&[]);
    trimmed.len() >= 6 && (&trimmed[0..6] == b"070701" || &trimmed[0..6] == b"070702")
}

/// Check if `data` is a standalone raw or compressed CPIO ramdisk image.
pub fn is_raw_ramdisk(data: &[u8]) -> bool {
    if starts_with_cpio_magic(data) {
        return true;
    }
    let fmt = CompressionFormat::detect(data);
    if fmt == CompressionFormat::Raw {
        return false;
    }
    decompress(data)
        .map(|(_, raw)| starts_with_cpio_magic(&raw))
        .unwrap_or(false)
}

/// Detect the image format from leading bytes (no reliance on filename).
pub fn detect_image_kind(data: &[u8]) -> Option<ImageKind> {
    detect_image_kind_with_path(data, None)
}

/// Detect the image format from leading bytes, with a filename fallback for blank `/misc` images.
pub fn detect_image_kind_with_path(data: &[u8], path: Option<&Path>) -> Option<ImageKind> {
    if data.len() >= 48 && &data[0..8] == BOOT_MAGIC {
        let header_version = u32::from_le_bytes(data[40..44].try_into().unwrap());
        let kernel_size = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let ramdisk_size = u32::from_le_bytes(data[12..16].try_into().unwrap());
        if matches!(header_version, 3 | 4) && kernel_size == 0 && ramdisk_size > 0 {
            Some(ImageKind::InitBoot)
        } else {
            Some(ImageKind::Boot)
        }
    } else if detect_htc_volantis_wrapper(data).is_some() {
        Some(ImageKind::Boot)
    } else if data.len() >= 8 && &data[0..8] == VENDOR_BOOT_MAGIC {
        Some(ImageKind::VendorBoot)
    } else if data.len() >= 4 && &data[0..4] == AVB_MAGIC {
        Some(ImageKind::Vbmeta)
    } else if data.len() >= 32 && data[0..4] == DTBO_MAGIC {
        Some(ImageKind::Dtbo)
    } else if data.len() >= 40 && data[0..4] == FDT_MAGIC {
        Some(ImageKind::Dtb)
    } else if data.len() >= 24 && data[0..4] == PAYLOAD_MAGIC {
        Some(ImageKind::Payload)
    } else if data.len() >= 28 && data[0..4] == SPARSE_MAGIC {
        Some(ImageKind::Sparse)
    } else if has_ext4_magic(data) {
        Some(ImageKind::Ext4)
    } else if is_raw_ramdisk(data) {
        Some(ImageKind::Ramdisk)
    } else if has_misc_magic(data) {
        Some(ImageKind::Misc)
    } else if data.len() >= MISC_MIN_SIZE && is_misc_filename(path) {
        Some(ImageKind::Misc)
    } else {
        None
    }
}

fn is_misc_filename(path: Option<&Path>) -> bool {
    let Some(stem) = path
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
    else {
        return false;
    };
    let lower = stem.to_ascii_lowercase();
    let base = lower.strip_suffix(".repacked").unwrap_or(&lower);
    let base = base
        .strip_suffix("_a")
        .or_else(|| base.strip_suffix("_b"))
        .unwrap_or(base);
    base == "misc"
}

/// Manifest for a standalone raw/compressed CPIO `ramdisk.img` (without `ANDROID!` header).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRamdiskManifest {
    pub source_name: String,
    pub original_size: usize,
    pub ramdisk: RamdiskManifest,
}

/// Top-level workspace manifest serialized as `<out>/amg.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum AmgManifest {
    Boot(BootManifest),
    InitBoot(BootManifest),
    VendorBoot(VendorBootManifest),
    Vbmeta(VbmetaManifest),
    Ramdisk(RawRamdiskManifest),
    Misc(MiscManifest),
    Frp(frp::FrpManifest),
    Sparse(SparseManifest),
    Dtbo(DtboManifest),
    Dtb(DtbManifest),
    Payload(PayloadManifest),
    LegacyOta(LegacyOtaManifest),
}

impl AmgManifest {
    pub const FILENAME: &'static str = "amg.json";

    pub fn source_name(&self) -> &str {
        match self {
            Self::Boot(m) | Self::InitBoot(m) => &m.source_name,
            Self::VendorBoot(m) => &m.source_name,
            Self::Vbmeta(m) => &m.source_name,
            Self::Ramdisk(m) => &m.source_name,
            Self::Misc(m) => &m.source_name,
            Self::Frp(m) => &m.source_name,
            Self::Sparse(m) => &m.source_name,
            Self::Dtbo(m) => &m.source_name,
            Self::Dtb(m) => &m.source_name,
            Self::Payload(m) => &m.source_name,
            Self::LegacyOta(m) => &m.source_name,
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| AmgError::InvalidImage(format!("failed to serialize amg.json: {e}")))?;
        #[cfg(unix)]
        if matches!(self, Self::Frp(_)) {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            fs::File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(Self::FILENAME))?
                .write_all(json.as_bytes())?;
            return Ok(());
        }
        fs::write(dir.join(Self::FILENAME), json)?;
        Ok(())
    }

    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(Self::FILENAME);
        let content = fs::read_to_string(&path).map_err(|e| {
            AmgError::InvalidArgument(format!("failed to read {}: {e}", path.display()))
        })?;
        serde_json::from_str(&content)
            .map_err(|e| AmgError::InvalidImage(format!("failed to parse amg.json: {e}")))
    }

    pub fn from_boot_image(image: &BootImage, manifest: BootManifest) -> Self {
        if image.is_init_boot() {
            Self::InitBoot(manifest)
        } else {
            Self::Boot(manifest)
        }
    }
}

/// Filename used to store an extracted Samsung trailer (`SignerVer02`/`SignerVer03`/`SEANDROIDENFORCE`).
pub const SAMSUNG_SIGNER_FILENAME: &str = "samsung_signer.bin";
const SAMSUNG_SEANDROID_MAGIC: &[u8] = b"SEANDROIDENFORCE";
const SAMSUNG_SIGNER_VER02_MAGIC: &[u8] = b"SignerVer02\0";
const SAMSUNG_SIGNER_VER03_MAGIC: &[u8] = b"SignerVer03\0";
const SAMSUNG_SIGNER_VER02_SIZE: usize = 512;
const SAMSUNG_SIGNER_VER03_SIZE: usize = 784;

/// Serializable manifest entry for a Samsung vendor signature trailer (`SignerVer02`/`SignerVer03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamsungTrailerManifest {
    pub kind: String,
    pub file: String,
    pub payload_sha256: String,
}

/// Read-only inspection report for a Samsung vendor signature trailer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SamsungTrailerInspectInfo {
    pub kind: String,
    pub offset: u64,
    pub size: usize,
}

/// Detect a Samsung vendor signature trailer (`SignerVer03`, `SignerVer02`, or `SEANDROIDENFORCE`)
/// immediately following `payload_end` in `data`.
pub fn detect_samsung_trailer(data: &[u8], payload_end: usize) -> Option<(&'static str, &[u8])> {
    let tail = data.get(payload_end..)?;
    if tail.len() >= SAMSUNG_SIGNER_VER03_SIZE && tail.starts_with(SAMSUNG_SIGNER_VER03_MAGIC) {
        return Some(("SignerVer03", &tail[..SAMSUNG_SIGNER_VER03_SIZE]));
    }
    if tail.len() >= SAMSUNG_SIGNER_VER02_SIZE && tail.starts_with(SAMSUNG_SIGNER_VER02_MAGIC) {
        return Some(("SignerVer02", &tail[..SAMSUNG_SIGNER_VER02_SIZE]));
    }
    if tail.starts_with(SAMSUNG_SEANDROID_MAGIC) {
        let after = &tail[SAMSUNG_SEANDROID_MAGIC.len()..];
        if after.len() >= SAMSUNG_SIGNER_VER03_SIZE
            && after.starts_with(SAMSUNG_SIGNER_VER03_MAGIC)
        {
            return Some((
                "SEANDROIDENFORCE+SignerVer03",
                &tail[..SAMSUNG_SEANDROID_MAGIC.len() + SAMSUNG_SIGNER_VER03_SIZE],
            ));
        }
        if after.len() >= SAMSUNG_SIGNER_VER02_SIZE
            && after.starts_with(SAMSUNG_SIGNER_VER02_MAGIC)
        {
            return Some((
                "SEANDROIDENFORCE+SignerVer02",
                &tail[..SAMSUNG_SEANDROID_MAGIC.len() + SAMSUNG_SIGNER_VER02_SIZE],
            ));
        }
        return Some(("SEANDROIDENFORCE", &tail[..SAMSUNG_SEANDROID_MAGIC.len()]));
    }
    None
}

/// Inspect an optional Samsung vendor signature trailer immediately after `payload_end`.
pub fn inspect_samsung_trailer(data: &[u8], payload_end: usize) -> Option<SamsungTrailerInspectInfo> {
    let (kind, bytes) = detect_samsung_trailer(data, payload_end)?;
    Some(SamsungTrailerInspectInfo {
        kind: kind.to_string(),
        offset: payload_end as u64,
        size: bytes.len(),
    })
}

/// Extract an optional Samsung vendor signature trailer into `out_dir/samsung_signer.bin`.
pub fn unpack_samsung_trailer(
    data: &[u8],
    payload_end: usize,
    out_dir: &Path,
) -> Result<Option<SamsungTrailerManifest>> {
    use sha2::{Digest, Sha256};

    let Some((kind, bytes)) = detect_samsung_trailer(data, payload_end) else {
        return Ok(None);
    };
    fs::write(out_dir.join(SAMSUNG_SIGNER_FILENAME), bytes)?;
    let payload_sha256 = hex::encode(Sha256::digest(&data[..payload_end]));
    Ok(Some(SamsungTrailerManifest {
        kind: kind.to_string(),
        file: SAMSUNG_SIGNER_FILENAME.to_string(),
        payload_sha256,
    }))
}

/// Re-append an extracted Samsung vendor signature trailer onto `raw_bytes` (before AVB footer),
/// matching `magiskboot` preservation semantics while warning if the payload was modified.
pub fn append_samsung_trailer_if_present(
    raw_bytes: &mut Vec<u8>,
    dir: &Path,
    trailer: Option<&SamsungTrailerManifest>,
) -> Result<()> {
    use sha2::{Digest, Sha256};

    let Some(meta) = trailer else {
        return Ok(());
    };
    let trailer_path = dir.join(&meta.file);
    if !trailer_path.is_file() {
        tracing::info!(
            "Samsung {} trailer '{}' not found; omitted from repacked image.",
            meta.kind,
            meta.file
        );
        return Ok(());
    }
    let trailer_bytes = fs::read(&trailer_path)?;
    let current_sha = hex::encode(Sha256::digest(&*raw_bytes));
    if current_sha == meta.payload_sha256 {
        tracing::info!(
            "Preserving Samsung {} trailer ({} bytes)",
            meta.kind,
            trailer_bytes.len()
        );
    } else {
        tracing::warn!(
            "Preserving original Samsung {} trailer ({} bytes) for bootloader compatibility; payload was modified so its Samsung signature is not re-signed (delete '{}' to strip it).",
            meta.kind,
            trailer_bytes.len(),
            meta.file
        );
    }
    raw_bytes.extend_from_slice(&trailer_bytes);
    Ok(())
}

/// Filename used to store an extracted HTC Volantis 256-byte wrapper header.
pub const HTC_HEADER_FILENAME: &str = "htc_header.bin";
/// Filename used to store an extracted HTC Volantis 256-byte wrapper trailer.
pub const HTC_TRAILER_FILENAME: &str = "htc_trailer.bin";
/// Little-endian magic at offset 0x00 of the HTC Volantis (Nexus 9 / Tegra K1) HBOOT wrapper.
const HTC_VOLANTIS_MAGIC: u32 = 0x1234_5678;
const HTC_VOLANTIS_HEADER_SIZE: usize = 256;
const HTC_VOLANTIS_TRAILER_SIZE: usize = 256;

/// Serializable manifest entry for an HTC Volantis 256 B header + 256 B trailer wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtcWrapperManifest {
    pub header_file: String,
    pub trailer_file: String,
    pub payload_sha256: String,
}

/// Read-only inspection report for an HTC Volantis wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HtcWrapperInspectInfo {
    pub header_size: usize,
    pub payload_offset: u64,
    pub payload_size: usize,
    pub trailer_offset: u64,
    pub trailer_size: usize,
}

/// Zero-copy slice view of an HTC Volantis wrapped Android boot/recovery image.
pub struct HtcWrapperSlice<'a> {
    pub header: &'a [u8],
    pub payload: &'a [u8],
    pub trailer: &'a [u8],
    pub info: HtcWrapperInspectInfo,
}

/// Detect an HTC Volantis (Nexus 9) proprietary wrapper:
/// 256-byte header (`magic = 0x12345678` at `0x00`, `total_size` at `0x08`,
/// `header_size = 256` at `0x0C`, `payload_offset = 256` at `0x10`, `payload_size` at `0x14`,
/// `trailer_offset` at `0x18`, `trailer_size = 256` at `0x1C`) + `ANDROID!` payload + 256-byte trailer.
pub fn detect_htc_volantis_wrapper(data: &[u8]) -> Option<HtcWrapperSlice<'_>> {
    if data.len() < HTC_VOLANTIS_HEADER_SIZE + 48 + HTC_VOLANTIS_TRAILER_SIZE {
        return None;
    }
    let magic = u32::from_le_bytes(data[0x00..0x04].try_into().ok()?);
    if magic != HTC_VOLANTIS_MAGIC {
        return None;
    }
    let total_size = u32::from_le_bytes(data[0x08..0x0C].try_into().ok()?) as usize;
    let header_size = u32::from_le_bytes(data[0x0C..0x10].try_into().ok()?) as usize;
    let payload_offset = u32::from_le_bytes(data[0x10..0x14].try_into().ok()?) as usize;
    let payload_size = u32::from_le_bytes(data[0x14..0x18].try_into().ok()?) as usize;
    let trailer_offset = u32::from_le_bytes(data[0x18..0x1C].try_into().ok()?) as usize;
    let trailer_size = u32::from_le_bytes(data[0x1C..0x20].try_into().ok()?) as usize;

    if header_size != HTC_VOLANTIS_HEADER_SIZE
        || payload_offset != HTC_VOLANTIS_HEADER_SIZE
        || trailer_size != HTC_VOLANTIS_TRAILER_SIZE
        || total_size != data.len()
        || payload_offset.checked_add(payload_size)? != trailer_offset
        || trailer_offset.checked_add(trailer_size)? != data.len()
    {
        return None;
    }
    let payload = data.get(payload_offset..trailer_offset)?;
    if payload.len() < 48 || &payload[0..8] != BOOT_MAGIC {
        return None;
    }
    let header = &data[..HTC_VOLANTIS_HEADER_SIZE];
    let trailer = &data[trailer_offset..];
    Some(HtcWrapperSlice {
        header,
        payload,
        trailer,
        info: HtcWrapperInspectInfo {
            header_size,
            payload_offset: payload_offset as u64,
            payload_size,
            trailer_offset: trailer_offset as u64,
            trailer_size,
        },
    })
}

/// Extract an HTC Volantis wrapper's 256-byte header and 256-byte trailer into `out_dir`.
pub fn unpack_htc_volantis_wrapper(
    wrapper: &HtcWrapperSlice<'_>,
    out_dir: &Path,
) -> Result<HtcWrapperManifest> {
    use sha2::{Digest, Sha256};

    fs::write(out_dir.join(HTC_HEADER_FILENAME), wrapper.header)?;
    fs::write(out_dir.join(HTC_TRAILER_FILENAME), wrapper.trailer)?;
    let payload_sha256 = hex::encode(Sha256::digest(wrapper.payload));
    Ok(HtcWrapperManifest {
        header_file: HTC_HEADER_FILENAME.to_string(),
        trailer_file: HTC_TRAILER_FILENAME.to_string(),
        payload_sha256,
    })
}

/// Re-wrap `payload` with an extracted HTC Volantis 256-byte header and 256-byte trailer.
/// Updates header length/offset fields if the payload size changed and warns when the
/// proprietary OEM signature is no longer valid for a modified payload.
pub fn wrap_htc_volantis_if_present(
    payload: Vec<u8>,
    dir: &Path,
    wrapper: Option<&HtcWrapperManifest>,
) -> Result<(Vec<u8>, Option<&'static str>)> {
    use sha2::{Digest, Sha256};

    let Some(meta) = wrapper else {
        return Ok((payload, None));
    };
    let header_path = dir.join(&meta.header_file);
    let trailer_path = dir.join(&meta.trailer_file);
    if !header_path.is_file() || !trailer_path.is_file() {
        tracing::info!(
            "HTC Volantis wrapper file(s) ('{}' / '{}') not found; packing unwrapped Android boot image.",
            meta.header_file,
            meta.trailer_file
        );
        return Ok((payload, None));
    }

    let mut header = fs::read(&header_path)?;
    if header.len() != HTC_VOLANTIS_HEADER_SIZE {
        return Err(AmgError::InvalidImage(format!(
            "HTC Volantis header '{}' must be {} bytes, got {}",
            meta.header_file,
            HTC_VOLANTIS_HEADER_SIZE,
            header.len()
        )));
    }
    let trailer = fs::read(&trailer_path)?;

    let payload_size = u32::try_from(payload.len())
        .map_err(|_| AmgError::InvalidImage("HTC Volantis payload exceeds u32".into()))?;
    let trailer_offset = u32::try_from(HTC_VOLANTIS_HEADER_SIZE + payload.len())
        .map_err(|_| AmgError::InvalidImage("HTC Volantis trailer offset exceeds u32".into()))?;
    let trailer_size = u32::try_from(trailer.len())
        .map_err(|_| AmgError::InvalidImage("HTC Volantis trailer exceeds u32".into()))?;
    let total_size = trailer_offset
        .checked_add(trailer_size)
        .ok_or_else(|| AmgError::InvalidImage("HTC Volantis total size overflow".into()))?;

    header[0x08..0x0C].copy_from_slice(&total_size.to_le_bytes());
    header[0x14..0x18].copy_from_slice(&payload_size.to_le_bytes());
    header[0x18..0x1C].copy_from_slice(&trailer_offset.to_le_bytes());
    header[0x1C..0x20].copy_from_slice(&trailer_size.to_le_bytes());

    let current_sha = hex::encode(Sha256::digest(&payload));
    let note = if current_sha == meta.payload_sha256 {
        tracing::info!(
            "Preserving HTC Volantis wrapper ({} B header + {} B trailer; payload unchanged)",
            header.len(),
            trailer.len()
        );
        Some(", HTC Volantis wrapped")
    } else {
        tracing::warn!(
            "Payload modified: updated HTC Volantis header offsets/sizes and preserved {} B trailer, but the proprietary OEM signature cannot be regenerated without HTC's private key (delete '{}' to strip the wrapper).",
            trailer.len(),
            meta.trailer_file
        );
        Some(", HTC Volantis wrapped (OEM sig invalid)")
    };

    let mut out = Vec::with_capacity(total_size as usize);
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&trailer);
    Ok((out, note))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn samsung_signer_ver03_and_ver02_detect_unpack_preserve_and_strip() {
        let payload = vec![0xABu8; 4096];
        let mut trailer_v3 = vec![0x33u8; SAMSUNG_SIGNER_VER03_SIZE];
        trailer_v3[..SAMSUNG_SIGNER_VER03_MAGIC.len()]
            .copy_from_slice(SAMSUNG_SIGNER_VER03_MAGIC);

        let mut img = payload.clone();
        img.extend_from_slice(&trailer_v3);
        img.extend_from_slice(&[0u8; 4096]);

        let info = inspect_samsung_trailer(&img, payload.len()).unwrap();
        assert_eq!(info.kind, "SignerVer03");
        assert_eq!(info.offset, 4096);
        assert_eq!(info.size, 784);

        let tmp = TempDir::new().unwrap();
        let meta = unpack_samsung_trailer(&img, payload.len(), tmp.path())
            .unwrap()
            .unwrap();
        assert_eq!(meta.kind, "SignerVer03");
        assert_eq!(fs::read(tmp.path().join(&meta.file)).unwrap(), trailer_v3);

        // Preserve on pack
        let mut rebuilt = payload.clone();
        append_samsung_trailer_if_present(&mut rebuilt, tmp.path(), Some(&meta)).unwrap();
        assert_eq!(rebuilt.len(), payload.len() + 784);
        assert_eq!(&rebuilt[payload.len()..], trailer_v3.as_slice());

        // Delete samsung_signer.bin -> stripped cleanly
        fs::remove_file(tmp.path().join(&meta.file)).unwrap();
        let mut stripped = payload.clone();
        append_samsung_trailer_if_present(&mut stripped, tmp.path(), Some(&meta)).unwrap();
        assert_eq!(stripped.len(), payload.len());

        // SEANDROIDENFORCE + SignerVer02 (16 + 512 = 528 B)
        let mut img2 = payload.clone();
        img2.extend_from_slice(SAMSUNG_SEANDROID_MAGIC);
        let mut v2 = vec![0x22u8; SAMSUNG_SIGNER_VER02_SIZE];
        v2[..SAMSUNG_SIGNER_VER02_MAGIC.len()].copy_from_slice(SAMSUNG_SIGNER_VER02_MAGIC);
        img2.extend_from_slice(&v2);
        let info2 = inspect_samsung_trailer(&img2, payload.len()).unwrap();
        assert_eq!(info2.kind, "SEANDROIDENFORCE+SignerVer02");
        assert_eq!(info2.size, 16 + 512);
    }

    #[test]
    fn htc_volantis_wrapper_detect_unpack_preserve_update_and_strip() {
        let mut payload = vec![0u8; 4096];
        payload[..8].copy_from_slice(BOOT_MAGIC);
        let trailer = vec![0x5Au8; HTC_VOLANTIS_TRAILER_SIZE];

        let total_size = (HTC_VOLANTIS_HEADER_SIZE + payload.len() + trailer.len()) as u32;
        let mut header = vec![0u8; HTC_VOLANTIS_HEADER_SIZE];
        header[0x00..0x04].copy_from_slice(&HTC_VOLANTIS_MAGIC.to_le_bytes());
        header[0x08..0x0C].copy_from_slice(&total_size.to_le_bytes());
        header[0x0C..0x10].copy_from_slice(&(HTC_VOLANTIS_HEADER_SIZE as u32).to_le_bytes());
        header[0x10..0x14].copy_from_slice(&(HTC_VOLANTIS_HEADER_SIZE as u32).to_le_bytes());
        header[0x14..0x18].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        header[0x18..0x1C]
            .copy_from_slice(&((HTC_VOLANTIS_HEADER_SIZE + payload.len()) as u32).to_le_bytes());
        header[0x1C..0x20].copy_from_slice(&(HTC_VOLANTIS_TRAILER_SIZE as u32).to_le_bytes());

        let mut img = header.clone();
        img.extend_from_slice(&payload);
        img.extend_from_slice(&trailer);

        assert_eq!(detect_image_kind(&img), Some(ImageKind::Boot));
        let slice = detect_htc_volantis_wrapper(&img).unwrap();
        assert_eq!(slice.info.payload_offset, 256);
        assert_eq!(slice.info.payload_size, 4096);
        assert_eq!(slice.info.trailer_offset, 256 + 4096);
        assert_eq!(slice.info.trailer_size, 256);

        let tmp = TempDir::new().unwrap();
        let meta = unpack_htc_volantis_wrapper(&slice, tmp.path()).unwrap();

        // Unchanged payload -> byte-exact
        let (rebuilt, note) =
            wrap_htc_volantis_if_present(payload.clone(), tmp.path(), Some(&meta)).unwrap();
        assert_eq!(rebuilt, img);
        assert_eq!(note, Some(", HTC Volantis wrapped"));

        // Modified payload (different size) -> header offsets/sizes updated
        let mut modified = payload.clone();
        modified.extend_from_slice(&[0xCCu8; 2048]);
        let (rebuilt_mod, note_mod) =
            wrap_htc_volantis_if_present(modified.clone(), tmp.path(), Some(&meta)).unwrap();
        assert_eq!(note_mod, Some(", HTC Volantis wrapped (OEM sig invalid)"));
        let slice_mod = detect_htc_volantis_wrapper(&rebuilt_mod).unwrap();
        assert_eq!(slice_mod.info.payload_size, modified.len());
        assert_eq!(slice_mod.info.trailer_offset, (256 + modified.len()) as u64);
        assert_eq!(slice_mod.trailer, trailer.as_slice());

        // Delete trailer -> unwrapped
        fs::remove_file(tmp.path().join(&meta.trailer_file)).unwrap();
        let (unwrapped, note_none) =
            wrap_htc_volantis_if_present(payload.clone(), tmp.path(), Some(&meta)).unwrap();
        assert_eq!(unwrapped, payload);
        assert_eq!(note_none, None);
    }
}
