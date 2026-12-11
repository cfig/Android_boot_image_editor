//! Android image format detection, manifests, parsers, and serializers.

pub mod avb;
mod avb_keys;
pub mod boot;
pub mod kernel;
pub mod vendor_boot;

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};
use crate::format::avb::{VbmetaManifest, AVB_MAGIC};
use crate::format::boot::{BootImage, BootManifest, BOOT_MAGIC};
use crate::format::vendor_boot::{VendorBootManifest, VENDOR_BOOT_MAGIC};

/// High-level Android image format detected from magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    Boot,
    InitBoot,
    VendorBoot,
    Vbmeta,
}

/// Detect the image format from leading bytes (no reliance on filename).
pub fn detect_image_kind(data: &[u8]) -> Option<ImageKind> {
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
    } else {
        None
    }
}

/// Top-level workspace manifest serialized as `<out>/amg.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum AmgManifest {
    Boot(BootManifest),
    InitBoot(BootManifest),
    VendorBoot(VendorBootManifest),
    Vbmeta(VbmetaManifest),
}

impl AmgManifest {
    pub const FILENAME: &'static str = "amg.json";

    pub fn source_name(&self) -> &str {
        match self {
            Self::Boot(m) | Self::InitBoot(m) => &m.source_name,
            Self::VendorBoot(m) => &m.source_name,
            Self::Vbmeta(m) => &m.source_name,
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
