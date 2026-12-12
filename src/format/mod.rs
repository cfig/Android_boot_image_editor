//! Android image format detection, manifests, parsers, and serializers.

pub mod avb;
mod avb_keys;
pub mod boot;
pub mod dtb;
pub mod dtbo;
pub mod kernel;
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
        if header_version >= 3 && kernel_size == 0 && ramdisk_size > 0 {
            Some(ImageKind::InitBoot)
        } else {
            Some(ImageKind::Boot)
        }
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
    Sparse(SparseManifest),
    Dtbo(DtboManifest),
    Dtb(DtbManifest),
    Payload(PayloadManifest),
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
            Self::Sparse(m) => &m.source_name,
            Self::Dtbo(m) => &m.source_name,
            Self::Dtb(m) => &m.source_name,
            Self::Payload(m) => &m.source_name,
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| AmgError::InvalidImage(format!("failed to serialize amg.json: {e}")))?;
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
