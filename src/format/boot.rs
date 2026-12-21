use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

use crate::error::{AmgError, Result};
use crate::format::avb::{
    append_hash_footer, compute_hash, encode_property_descriptor, extract_avb_footer_config,
    vbmeta_total_len, AvbAlgorithmType, AvbDescriptor, AvbFooter, AvbFooterConfig,
    AvbFooterInspectInfo, AvbHashDescriptor, VbmetaImage, VbmetaInspectInfo, AVB_MAGIC,
};
use crate::format::dtb::{pack_dtb_blob, unpack_dtb_blob, DtbEntryManifest, FDT_MAGIC};
use crate::format::kernel::extract_kernel_diagnostics;
use crate::ramdisk::compress::CompressionFormat;
use crate::ramdisk::{pack_ramdisk, unpack_ramdisk, RamdiskManifest};

pub const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
pub const GKI_V2_SIGNATURE_SIZE: usize = 16 * 1024;
pub const BOOT_V0_HEADER_SIZE: usize = 1632;
pub const BOOT_V1_HEADER_SIZE: usize = 1648;
pub const BOOT_V2_HEADER_SIZE: usize = 1660;
pub const BOOT_V3_HEADER_SIZE: usize = 1580;
pub const BOOT_V4_HEADER_SIZE: usize = 1584;
pub const BOOT_V3_PAGE_SIZE: u32 = 4096;

const BOOT_NAME_SIZE: usize = 16;
const BOOT_ARGS_SIZE: usize = 512;
const BOOT_EXTRA_ARGS_SIZE: usize = 1024;
const BOOT_V3_CMDLINE_SIZE: usize = 1536;

/// Parsed representation of an Android `boot.img` (v0-v4) or `init_boot.img` (v3/v4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootImage {
    pub header_version: u32,
    pub page_size: u32,
    pub os_version: Option<String>,
    pub os_patch_level: Option<String>,
    pub cmdline: String,
    pub name: String,

    // v0-v2 load addresses
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,

    // Payloads
    pub kernel: Vec<u8>,
    pub ramdisk: Vec<u8>,
    pub second: Vec<u8>,
    /// Legacy Qualcomm/Exynos `dt_size` (`QCDT`/`DTBH`/raw DT table) stored at header offset 0x28
    /// in pre-Android-9 `boot v0` images (before offset 0x28 became `header_version`).
    pub extra_dt: Vec<u8>,
    pub recovery_dtbo: Vec<u8>,
    pub dtb: Vec<u8>,
    pub boot_signature: Vec<u8>,
    /// Undeclared 16 KB GKI 2.0 boot signature block (v4 with `signature_size == 0`)
    /// located after kernel/ramdisk and before the outer AVB footer.
    pub gki_signature: Vec<u8>,

    /// Whether a v0 boot header's SHA-1 `id` field includes the 4th (`recovery_dtbo`, 0)
    /// section as emitted by AOSP `mkbootimg.py` (Android 9+).
    pub id_includes_recovery_dtbo: bool,
    /// Whether a legacy `dt_size` boot v0 header's SHA-1 `id` field includes `extra_dt`
    /// as emitted by CAF/Qualcomm `mkbootimg --dt`.
    pub id_includes_extra_dt: bool,

    /// Original total file size on disk (includes any trailing AVB footer/padding).
    pub original_size: u64,
}

/// Filename used to store an extracted legacy `dt_size` (`QCDT`/`DTBH`/raw) device-tree blob.
pub const EXTRA_DT_FILENAME: &str = "extra_dt.bin";

/// Identify the vendor magic of a legacy `dt_size` blob (`QCDT`, `DTBH`, `FDT`, or `raw`).
pub fn detect_extra_dt_kind(data: &[u8]) -> &'static str {
    if data.starts_with(b"QCDT") {
        "QCDT"
    } else if data.starts_with(b"DTBH") {
        "DTBH"
    } else if data.len() >= 4 && data[0..4] == FDT_MAGIC {
        "FDT"
    } else {
        "raw"
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Serializable manifest for `boot` / `init_boot` stored inside `amg.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootManifest {
    pub source_name: String,
    pub header_version: u32,
    pub page_size: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_patch_level: Option<String>,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,

    // v0-v2 load addresses (omitted for v3/v4)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_addr: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ramdisk_addr: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_addr: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags_addr: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtb_addr: Option<u64>,

    pub has_kernel: bool,
    #[serde(default)]
    pub has_second: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_extra_dt: bool,
    #[serde(default)]
    pub has_recovery_dtbo: bool,
    #[serde(default)]
    pub has_dtb: bool,
    #[serde(default)]
    pub has_boot_signature: bool,
    #[serde(default)]
    pub has_gki_signature: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub id_includes_recovery_dtbo: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub id_includes_extra_dt: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ramdisk: Option<RamdiskManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dtb_entries: Vec<DtbEntryManifest>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_vbmeta: Option<crate::format::avb::LinkedVbmeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vb1: Option<crate::format::vb1::Vb1Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samsung_trailer: Option<crate::format::SamsungTrailerManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub htc_wrapper: Option<crate::format::HtcWrapperManifest>,

    pub original_size: u64,
}

/// Read-only inspection report for `amg inspect [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootInspectInfo {
    pub image_type: &'static str,
    pub header_version: u32,
    pub page_size: u32,
    pub file_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_patch_level: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub board_name: String,
    pub cmdline: String,
    pub kernel_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_compression: Option<CompressionFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    pub ramdisk_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ramdisk_compression: Option<CompressionFormat>,
    #[serde(skip_serializing_if = "is_zero")]
    pub second_size: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub extra_dt_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_dt_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "is_zero")]
    pub recovery_dtbo_size: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub dtb_size: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub boot_signature_size: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub gki_signature_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gki_signatures: Option<Vec<VbmetaInspectInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterInspectInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vb1: Option<crate::format::vb1::Vb1InspectInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samsung_trailer: Option<crate::format::SamsungTrailerInspectInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub htc_wrapper: Option<crate::format::HtcWrapperInspectInfo>,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

#[inline]
fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

#[inline]
fn write_u32_le(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u64_le(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

fn read_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn page_align(size: usize, page_size: usize) -> usize {
    if size == 0 {
        0
    } else {
        size.div_ceil(page_size) * page_size
    }
}

/// Decode AOSP packed `os_version` u32 into `(os_version, os_patch_level)`.
pub fn decode_os_version(raw: u32) -> (Option<String>, Option<String>) {
    let ver_bits = raw >> 11;
    let lvl_bits = raw & 0x7FF;

    let os_version = if ver_bits != 0 {
        let a = (ver_bits >> 14) & 0x7F;
        let b = (ver_bits >> 7) & 0x7F;
        let c = ver_bits & 0x7F;
        Some(format!("{a}.{b}.{c}"))
    } else {
        None
    };

    let os_patch_level = if lvl_bits != 0 {
        let y = 2000 + ((lvl_bits >> 4) & 0x7F);
        let m = lvl_bits & 0x0F;
        Some(format!("{y:04}-{m:02}"))
    } else {
        None
    };

    (os_version, os_patch_level)
}

/// Encode `(os_version, os_patch_level)` into AOSP packed `os_version` u32.
pub fn encode_os_version(
    os_version: Option<&str>,
    os_patch_level: Option<&str>,
) -> Result<u32> {
    let ver_bits: u32 = match os_version {
        Some(s) if !s.trim().is_empty() => {
            let parts: Vec<&str> = s.trim().split('.').collect();
            if parts.is_empty() || parts.len() > 3 {
                return Err(AmgError::InvalidArgument(format!(
                    "invalid os_version '{s}' (expected A.B.C)"
                )));
            }
            let parse_part = |idx: usize| -> Result<u32> {
                match parts.get(idx) {
                    Some(p) => {
                        let v: u32 = p.parse().map_err(|_| {
                            AmgError::InvalidArgument(format!("invalid os_version '{s}'"))
                        })?;
                        if v > 0x7F {
                            return Err(AmgError::InvalidArgument(format!(
                                "os_version component out of range (0..=127): '{s}'"
                            )));
                        }
                        Ok(v)
                    }
                    None => Ok(0),
                }
            };
            let a = parse_part(0)?;
            let b = parse_part(1)?;
            let c = parse_part(2)?;
            (a << 14) | (b << 7) | c
        }
        _ => 0,
    };

    let lvl_bits: u32 = match os_patch_level {
        Some(s) if !s.trim().is_empty() => {
            let (y_str, m_str) = s.trim().split_once('-').ok_or_else(|| {
                AmgError::InvalidArgument(format!(
                    "invalid os_patch_level '{s}' (expected YYYY-MM)"
                ))
            })?;
            let year: u32 = y_str.parse().map_err(|_| {
                AmgError::InvalidArgument(format!("invalid os_patch_level year '{s}'"))
            })?;
            let month: u32 = m_str.parse().map_err(|_| {
                AmgError::InvalidArgument(format!("invalid os_patch_level month '{s}'"))
            })?;
            if !(2000..=2127).contains(&year) || !(1..=12).contains(&month) {
                return Err(AmgError::InvalidArgument(format!(
                    "os_patch_level out of range: '{s}'"
                )));
            }
            ((year - 2000) << 4) | month
        }
        _ => 0,
    };

    Ok((ver_bits << 11) | lvl_bits)
}

fn slice_section(data: &[u8], offset: &mut usize, size: usize, page_size: usize, name: &str) -> Result<Vec<u8>> {
    if size == 0 {
        return Ok(Vec::new());
    }
    let end = offset
        .checked_add(size)
        .ok_or_else(|| AmgError::InvalidImage(format!("{name} size overflow")))?;
    if end > data.len() {
        return Err(AmgError::InvalidImage(format!(
            "truncated {name}: need {size} bytes at offset {}, file size is {}",
            *offset,
            data.len()
        )));
    }
    let out = data[*offset..end].to_vec();
    *offset += page_align(size, page_size);
    Ok(out)
}

impl BootImage {
    /// Parse an Android `boot.img` (v0-v4) or `init_boot.img` (v3/v4) from raw bytes.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 48 || &data[0..8] != BOOT_MAGIC {
            return Err(AmgError::InvalidImage(
                "missing ANDROID! boot image magic".to_string(),
            ));
        }

        let header_version = read_u32_le(data, 40);
        match header_version {
            0..=2 => Self::parse_v0_to_v2(data, header_version, 0),
            3 | 4 => Self::parse_v3_to_v4(data, header_version),
            dt_size if dt_size > 8 => Self::parse_v0_to_v2(data, 0, dt_size as usize).map_err(|_| {
                AmgError::InvalidImage(format!(
                    "unsupported boot image header version: {dt_size}"
                ))
            }),
            other => Err(AmgError::InvalidImage(format!(
                "unsupported boot image header version: {other}"
            ))),
        }
    }

    fn parse_v0_to_v2(data: &[u8], header_version: u32, extra_dt_size: usize) -> Result<Self> {
        let min_hdr = match header_version {
            0 => BOOT_V0_HEADER_SIZE,
            1 => BOOT_V1_HEADER_SIZE,
            2 => BOOT_V2_HEADER_SIZE,
            _ => unreachable!(),
        };
        if data.len() < min_hdr {
            return Err(AmgError::InvalidImage(format!(
                "boot v{header_version} header truncated ({} < {min_hdr})",
                data.len()
            )));
        }

        let kernel_size = read_u32_le(data, 8) as usize;
        let kernel_addr = read_u32_le(data, 12);
        let ramdisk_size = read_u32_le(data, 16) as usize;
        let ramdisk_addr = read_u32_le(data, 20);
        let second_size = read_u32_le(data, 24) as usize;
        let second_addr = read_u32_le(data, 28);
        let tags_addr = read_u32_le(data, 32);
        let page_size = read_u32_le(data, 36);
        let os_version_raw = read_u32_le(data, 44);

        if page_size < min_hdr as u32 || !page_size.is_power_of_two() {
            return Err(AmgError::InvalidImage(format!(
                "invalid boot image page_size: {page_size}"
            )));
        }
        if data.len() < page_size as usize {
            return Err(AmgError::InvalidImage(format!(
                "image smaller than one page ({} < {page_size})",
                data.len()
            )));
        }

        let name = read_cstr(&data[48..48 + BOOT_NAME_SIZE]);
        let cmdline_main = read_cstr(&data[64..64 + BOOT_ARGS_SIZE]);
        let extra_cmdline = read_cstr(&data[608..608 + BOOT_EXTRA_ARGS_SIZE]);
        let cmdline = if extra_cmdline.is_empty() {
            cmdline_main
        } else {
            format!("{cmdline_main}{extra_cmdline}")
        };

        let recovery_dtbo_size = if header_version >= 1 {
            read_u32_le(data, 1632) as usize
        } else {
            0
        };
        let (dtb_size, dtb_addr) = if header_version >= 2 {
            (read_u32_le(data, 1648) as usize, read_u64_le(data, 1652))
        } else {
            (0, 0)
        };

        let (os_version, os_patch_level) = decode_os_version(os_version_raw);
        let ps = page_size as usize;
        let mut offset = ps;

        let kernel = slice_section(data, &mut offset, kernel_size, ps, "kernel")?;
        let ramdisk = slice_section(data, &mut offset, ramdisk_size, ps, "ramdisk")?;
        let second = slice_section(data, &mut offset, second_size, ps, "second")?;
        let extra_dt = slice_section(data, &mut offset, extra_dt_size, ps, "extra_dt")?;
        let recovery_dtbo =
            slice_section(data, &mut offset, recovery_dtbo_size, ps, "recovery_dtbo")?;
        let dtb = slice_section(data, &mut offset, dtb_size, ps, "dtb")?;

        // CAF/Qualcomm `mkbootimg --dt` hashes `extra_dt` + `dt_size` as the 4th SHA-1 section.
        let id_includes_extra_dt = if !extra_dt.is_empty() {
            let mut h = Sha1::new();
            h.update(&kernel);
            h.update((kernel.len() as u32).to_le_bytes());
            h.update(&ramdisk);
            h.update((ramdisk.len() as u32).to_le_bytes());
            h.update(&second);
            h.update((second.len() as u32).to_le_bytes());
            h.update(&extra_dt);
            h.update((extra_dt.len() as u32).to_le_bytes());
            h.finalize().as_slice() == &data[576..596]
        } else {
            false
        };

        // AOSP `mkbootimg.py` (Android 9+) hashes the 4th (`recovery_dtbo`, 0) section into
        // the boot header `id` even for header_version == 0, whereas older `mkbootimg` hashed
        // only 3 sections (kernel, ramdisk, second). Detect which formula was used.
        let id_includes_recovery_dtbo = if header_version == 0 && extra_dt.is_empty() {
            let mut h = Sha1::new();
            h.update(&kernel);
            h.update((kernel.len() as u32).to_le_bytes());
            h.update(&ramdisk);
            h.update((ramdisk.len() as u32).to_le_bytes());
            h.update(&second);
            h.update((second.len() as u32).to_le_bytes());
            h.update(0u32.to_le_bytes());
            h.finalize().as_slice() == &data[576..596]
        } else {
            false
        };

        Ok(Self {
            header_version,
            page_size,
            os_version,
            os_patch_level,
            cmdline,
            name,
            kernel_addr,
            ramdisk_addr,
            second_addr,
            tags_addr,
            dtb_addr,
            kernel,
            ramdisk,
            second,
            extra_dt,
            recovery_dtbo,
            dtb,
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            id_includes_recovery_dtbo,
            id_includes_extra_dt,
            original_size: data.len() as u64,
        })
    }

    fn parse_v3_to_v4(data: &[u8], header_version: u32) -> Result<Self> {
        let ps = BOOT_V3_PAGE_SIZE as usize;
        if data.len() < ps {
            return Err(AmgError::InvalidImage(format!(
                "boot v{header_version} image smaller than 4096 bytes ({})",
                data.len()
            )));
        }

        let kernel_size = read_u32_le(data, 8) as usize;
        let ramdisk_size = read_u32_le(data, 12) as usize;
        let os_version_raw = read_u32_le(data, 16);
        let cmdline = read_cstr(&data[44..44 + BOOT_V3_CMDLINE_SIZE]);
        let signature_size = if header_version == 4 {
            read_u32_le(data, 1580) as usize
        } else {
            0
        };

        let (os_version, os_patch_level) = decode_os_version(os_version_raw);
        let mut offset = ps;

        let kernel = slice_section(data, &mut offset, kernel_size, ps, "kernel")?;
        let ramdisk = slice_section(data, &mut offset, ramdisk_size, ps, "ramdisk")?;
        let boot_signature =
            slice_section(data, &mut offset, signature_size, ps, "boot_signature")?;

        // Probe for undeclared 16 KB GKI 2.0 boot signature (v4 with signature_size == 0).
        let gki_signature = if header_version == 4 && signature_size == 0 {
            probe_gki_v2_signature(data, offset).unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(Self {
            header_version,
            page_size: BOOT_V3_PAGE_SIZE,
            os_version,
            os_patch_level,
            cmdline,
            name: String::new(),
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            kernel,
            ramdisk,
            second: Vec::new(),
            extra_dt: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature,
            gki_signature,
            id_includes_recovery_dtbo: false,
            id_includes_extra_dt: false,
            original_size: data.len() as u64,
        })
    }

    /// Returns `true` if this image is an `init_boot.img` (v3/v4 without kernel).
    pub fn is_init_boot(&self) -> bool {
        self.header_version >= 3 && self.kernel.is_empty() && !self.ramdisk.is_empty()
    }

    /// Build a read-only inspection summary for `amg inspect`.
    pub fn inspect_info(&self) -> BootInspectInfo {
        let kernel_diag = if !self.kernel.is_empty() {
            extract_kernel_diagnostics(&self.kernel)
        } else {
            Default::default()
        };
        let gki_blobs = if !self.gki_signature.is_empty() {
            parse_gki_signature_blobs(&self.gki_signature)
        } else {
            Vec::new()
        };
        let gki_signatures = (!gki_blobs.is_empty())
            .then(|| gki_blobs.iter().map(|b| b.inspect_info()).collect());

        BootInspectInfo {
            image_type: if self.is_init_boot() {
                "init_boot"
            } else {
                "boot"
            },
            header_version: self.header_version,
            page_size: self.page_size,
            file_size: self.original_size,
            os_version: self.os_version.clone(),
            os_patch_level: self.os_patch_level.clone(),
            board_name: self.name.clone(),
            cmdline: self.cmdline.clone(),
            kernel_size: self.kernel.len(),
            kernel_compression: (!self.kernel.is_empty())
                .then(|| CompressionFormat::detect(&self.kernel)),
            kernel_version: kernel_diag.version,
            ramdisk_size: self.ramdisk.len(),
            ramdisk_compression: (!self.ramdisk.is_empty())
                .then(|| CompressionFormat::detect(&self.ramdisk)),
            second_size: self.second.len(),
            extra_dt_size: self.extra_dt.len(),
            extra_dt_kind: (!self.extra_dt.is_empty())
                .then(|| detect_extra_dt_kind(&self.extra_dt)),
            recovery_dtbo_size: self.recovery_dtbo.len(),
            dtb_size: self.dtb.len(),
            boot_signature_size: self.boot_signature.len(),
            gki_signature_size: self.gki_signature.len(),
            gki_signatures,
            avb: None,
            vb1: None,
            samsung_trailer: None,
            htc_wrapper: None,
        }
    }

    /// Compute the page-aligned byte length of this boot image payload (where trailing VB 1.0 signature begins).
    pub fn payload_end_offset(&self) -> usize {
        let page = self.page_size.max(2048) as usize;
        let align = |n: usize| {
            if n == 0 {
                0
            } else {
                n.div_ceil(page) * page
            }
        };
        let mut total = page; // header page
        total += align(self.kernel.len());
        total += align(self.ramdisk.len());
        if self.header_version <= 2 {
            total += align(self.second.len());
            if self.header_version == 0 {
                total += align(self.extra_dt.len());
            }
            if self.header_version >= 1 {
                total += align(self.recovery_dtbo.len());
            }
            if self.header_version >= 2 {
                total += align(self.dtb.len());
            }
        } else if self.header_version == 4 {
            total += align(self.boot_signature.len());
        }
        total
    }

    /// Serialize this `BootImage` into valid AOSP binary format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        match self.header_version {
            0..=2 => self.to_bytes_v0_to_v2(),
            3 | 4 => self.to_bytes_v3_to_v4(),
            other => Err(AmgError::InvalidArgument(format!(
                "unsupported boot image header version: {other}"
            ))),
        }
    }

    fn to_bytes_v0_to_v2(&self) -> Result<Vec<u8>> {
        let ps = self.page_size as usize;
        let min_hdr = match self.header_version {
            0 => BOOT_V0_HEADER_SIZE,
            1 => BOOT_V1_HEADER_SIZE,
            2 => BOOT_V2_HEADER_SIZE,
            _ => unreachable!(),
        };
        if ps < min_hdr || !self.page_size.is_power_of_two() {
            return Err(AmgError::InvalidArgument(format!(
                "invalid page_size {} for boot v{}",
                self.page_size, self.header_version
            )));
        }

        let name_bytes = self.name.as_bytes();
        if name_bytes.len() >= BOOT_NAME_SIZE {
            return Err(AmgError::InvalidArgument(format!(
                "board name exceeds {} bytes",
                BOOT_NAME_SIZE - 1
            )));
        }

        let cmd_bytes = self.cmdline.as_bytes();
        let max_cmd = (BOOT_ARGS_SIZE - 1) + (BOOT_EXTRA_ARGS_SIZE - 1);
        if cmd_bytes.len() > max_cmd {
            return Err(AmgError::InvalidArgument(format!(
                "cmdline exceeds {max_cmd} bytes"
            )));
        }

        let os_version_raw =
            encode_os_version(self.os_version.as_deref(), self.os_patch_level.as_deref())?;

        // Compute AOSP mkbootimg SHA-1 ID.
        let mut hasher = Sha1::new();
        hasher.update(&self.kernel);
        hasher.update((self.kernel.len() as u32).to_le_bytes());
        hasher.update(&self.ramdisk);
        hasher.update((self.ramdisk.len() as u32).to_le_bytes());
        hasher.update(&self.second);
        hasher.update((self.second.len() as u32).to_le_bytes());
        if self.header_version == 0 && !self.extra_dt.is_empty() && self.id_includes_extra_dt {
            hasher.update(&self.extra_dt);
            hasher.update((self.extra_dt.len() as u32).to_le_bytes());
        } else if self.header_version >= 1 || self.id_includes_recovery_dtbo {
            hasher.update(&self.recovery_dtbo);
            hasher.update((self.recovery_dtbo.len() as u32).to_le_bytes());
        }
        if self.header_version >= 2 {
            hasher.update(&self.dtb);
            hasher.update((self.dtb.len() as u32).to_le_bytes());
        }
        let id_digest = hasher.finalize();

        let recovery_dtbo_offset: u64 = if self.header_version >= 1 && !self.recovery_dtbo.is_empty()
        {
            (ps + page_align(self.kernel.len(), ps)
                + page_align(self.ramdisk.len(), ps)
                + page_align(self.second.len(), ps)) as u64
        } else {
            0
        };

        let mut hdr = vec![0u8; ps];
        hdr[0..8].copy_from_slice(BOOT_MAGIC);
        write_u32_le(&mut hdr, 8, self.kernel.len() as u32);
        write_u32_le(&mut hdr, 12, self.kernel_addr);
        write_u32_le(&mut hdr, 16, self.ramdisk.len() as u32);
        write_u32_le(&mut hdr, 20, self.ramdisk_addr);
        write_u32_le(&mut hdr, 24, self.second.len() as u32);
        write_u32_le(&mut hdr, 28, self.second_addr);
        write_u32_le(&mut hdr, 32, self.tags_addr);
        write_u32_le(&mut hdr, 36, self.page_size);
        let offset40 = if self.header_version == 0 && !self.extra_dt.is_empty() {
            u32::try_from(self.extra_dt.len()).map_err(|_| {
                AmgError::InvalidArgument("extra_dt exceeds u32 size".to_string())
            })?
        } else {
            self.header_version
        };
        write_u32_le(&mut hdr, 40, offset40);
        write_u32_le(&mut hdr, 44, os_version_raw);
        hdr[48..48 + name_bytes.len()].copy_from_slice(name_bytes);

        let split = cmd_bytes.len().min(BOOT_ARGS_SIZE - 1);
        hdr[64..64 + split].copy_from_slice(&cmd_bytes[..split]);
        hdr[576..576 + id_digest.len()].copy_from_slice(&id_digest);
        if cmd_bytes.len() > split {
            let extra = &cmd_bytes[split..];
            hdr[608..608 + extra.len()].copy_from_slice(extra);
        }

        if self.header_version >= 1 {
            write_u32_le(&mut hdr, 1632, self.recovery_dtbo.len() as u32);
            write_u64_le(&mut hdr, 1636, recovery_dtbo_offset);
            write_u32_le(&mut hdr, 1644, min_hdr as u32);
        }
        if self.header_version >= 2 {
            write_u32_le(&mut hdr, 1648, self.dtb.len() as u32);
            write_u64_le(&mut hdr, 1652, self.dtb_addr);
        }

        let mut out = hdr;
        append_aligned(&mut out, &self.kernel, ps);
        append_aligned(&mut out, &self.ramdisk, ps);
        append_aligned(&mut out, &self.second, ps);
        if self.header_version == 0 && !self.extra_dt.is_empty() {
            append_aligned(&mut out, &self.extra_dt, ps);
        }
        if self.header_version >= 1 {
            append_aligned(&mut out, &self.recovery_dtbo, ps);
        }
        if self.header_version >= 2 {
            append_aligned(&mut out, &self.dtb, ps);
        }
        Ok(out)
    }

    fn to_bytes_v3_to_v4(&self) -> Result<Vec<u8>> {
        let ps = BOOT_V3_PAGE_SIZE as usize;
        let cmd_bytes = self.cmdline.as_bytes();
        if cmd_bytes.len() >= BOOT_V3_CMDLINE_SIZE {
            return Err(AmgError::InvalidArgument(format!(
                "cmdline exceeds {} bytes for boot v{}",
                BOOT_V3_CMDLINE_SIZE - 1,
                self.header_version
            )));
        }

        let os_version_raw =
            encode_os_version(self.os_version.as_deref(), self.os_patch_level.as_deref())?;
        let header_size = if self.header_version == 4 {
            BOOT_V4_HEADER_SIZE as u32
        } else {
            BOOT_V3_HEADER_SIZE as u32
        };

        let mut hdr = vec![0u8; ps];
        hdr[0..8].copy_from_slice(BOOT_MAGIC);
        write_u32_le(&mut hdr, 8, self.kernel.len() as u32);
        write_u32_le(&mut hdr, 12, self.ramdisk.len() as u32);
        write_u32_le(&mut hdr, 16, os_version_raw);
        write_u32_le(&mut hdr, 20, header_size);
        // bytes 24..40 reserved (zero)
        write_u32_le(&mut hdr, 40, self.header_version);
        hdr[44..44 + cmd_bytes.len()].copy_from_slice(cmd_bytes);
        if self.header_version == 4 {
            write_u32_le(&mut hdr, 1580, self.boot_signature.len() as u32);
        }

        let mut out = hdr;
        append_aligned(&mut out, &self.kernel, ps);
        append_aligned(&mut out, &self.ramdisk, ps);
        if self.header_version == 4 {
            if !self.boot_signature.is_empty() {
                append_aligned(&mut out, &self.boot_signature, ps);
            } else if !self.gki_signature.is_empty() {
                // Preserve undeclared 16 KB GKI 2.0 signature block (signature_size remains 0).
                append_aligned(&mut out, &self.gki_signature, ps);
            }
        }
        Ok(out)
    }

    /// Unpack this boot image into `out_dir`, expanding the ramdisk into `out_dir/ramdisk/`.
    pub fn unpack_to(&self, source_name: &str, out_dir: &Path) -> Result<BootManifest> {
        fs::create_dir_all(out_dir)?;

        if !self.kernel.is_empty() {
            fs::write(out_dir.join("kernel"), &self.kernel)?;
            let diag = extract_kernel_diagnostics(&self.kernel);
            if let Some(banner) = diag.banner {
                fs::write(out_dir.join("kernel_version.txt"), format!("{banner}\n"))?;
            }
            if let Some(configs) = diag.configs {
                fs::write(out_dir.join("kernel_configs.txt"), configs)?;
            }
        }
        let ramdisk_manifest = if !self.ramdisk.is_empty() {
            Some(unpack_ramdisk(&self.ramdisk, &out_dir.join("ramdisk"))?)
        } else {
            None
        };
        if !self.second.is_empty() {
            fs::write(out_dir.join("second"), &self.second)?;
        }
        if !self.extra_dt.is_empty() {
            fs::write(out_dir.join(EXTRA_DT_FILENAME), &self.extra_dt)?;
        }
        if !self.recovery_dtbo.is_empty() {
            fs::write(out_dir.join("recovery_dtbo"), &self.recovery_dtbo)?;
        }
        let mut dtb_entries = Vec::new();
        if !self.dtb.is_empty() {
            fs::write(out_dir.join("dtb"), &self.dtb)?;
            if self.dtb.len() >= 4 && self.dtb[0..4] == FDT_MAGIC {
                if let Ok(entries) = unpack_dtb_blob(&self.dtb, out_dir, "dtb") {
                    dtb_entries = entries;
                }
            }
        }
        if !self.boot_signature.is_empty() {
            fs::write(out_dir.join("boot_signature"), &self.boot_signature)?;
            if let Ok(vb) = VbmetaImage::parse(&self.boot_signature) {
                if let Ok(json) = serde_json::to_string_pretty(&vb.inspect_info()) {
                    fs::write(out_dir.join("boot_signature.avb.json"), json)?;
                }
            }
        }
        if !self.gki_signature.is_empty() {
            fs::write(out_dir.join("gki_boot_signature"), &self.gki_signature)?;
            for (idx, vb) in parse_gki_signature_blobs(&self.gki_signature)
                .iter()
                .enumerate()
            {
                let part_name = vb.descriptors.iter().find_map(|d| match d {
                    AvbDescriptor::Hash(h) => Some(h.partition_name.as_str()),
                    _ => None,
                });
                let filename = match part_name {
                    Some("boot") => "sig.boot.avb.json".to_string(),
                    Some("generic_kernel") => "sig.kernel.avb.json".to_string(),
                    Some(other) => format!("sig.{other}.avb.json"),
                    None => format!("sig.{idx}.avb.json"),
                };
                if let Ok(json) = serde_json::to_string_pretty(&vb.inspect_info()) {
                    fs::write(out_dir.join(filename), json)?;
                }
            }
        }

        let is_legacy = self.header_version <= 2;
        Ok(BootManifest {
            source_name: source_name.to_string(),
            header_version: self.header_version,
            page_size: self.page_size,
            os_version: self.os_version.clone(),
            os_patch_level: self.os_patch_level.clone(),
            cmdline: self.cmdline.clone(),
            name: self.name.clone(),
            kernel_addr: is_legacy.then_some(self.kernel_addr),
            ramdisk_addr: is_legacy.then_some(self.ramdisk_addr),
            second_addr: is_legacy.then_some(self.second_addr),
            tags_addr: is_legacy.then_some(self.tags_addr),
            dtb_addr: (self.header_version == 2).then_some(self.dtb_addr),
            has_kernel: !self.kernel.is_empty(),
            has_second: !self.second.is_empty(),
            has_extra_dt: !self.extra_dt.is_empty(),
            has_recovery_dtbo: !self.recovery_dtbo.is_empty(),
            has_dtb: !self.dtb.is_empty(),
            has_boot_signature: !self.boot_signature.is_empty(),
            has_gki_signature: !self.gki_signature.is_empty(),
            id_includes_recovery_dtbo: self.id_includes_recovery_dtbo,
            id_includes_extra_dt: self.id_includes_extra_dt,
            ramdisk: ramdisk_manifest,
            dtb_entries,
            avb: None,
            linked_vbmeta: None,
            vb1: None,
            samsung_trailer: None,
            htc_wrapper: None,
            original_size: self.original_size,
        })
    }

    /// Reconstruct a `BootImage` from an unpacked directory and its `BootManifest`.
    pub fn pack_from(dir: &Path, manifest: &BootManifest) -> Result<Self> {
        let read_opt = |flag: bool, filename: &str| -> Result<Vec<u8>> {
            let path = dir.join(filename);
            if flag || path.exists() {
                Ok(fs::read(&path)?)
            } else {
                Ok(Vec::new())
            }
        };

        let kernel = read_opt(manifest.has_kernel, "kernel")?;
        let ramdisk = match &manifest.ramdisk {
            Some(rm) => pack_ramdisk(&dir.join("ramdisk"), rm)?,
            None => Vec::new(),
        };
        let second = read_opt(manifest.has_second, "second")?;
        let extra_dt = read_opt(manifest.has_extra_dt, EXTRA_DT_FILENAME)?;
        let recovery_dtbo = read_opt(manifest.has_recovery_dtbo, "recovery_dtbo")?;
        let dtb = if !manifest.dtb_entries.is_empty() {
            pack_dtb_blob(dir, &manifest.dtb_entries)?
        } else {
            read_opt(manifest.has_dtb, "dtb")?
        };
        let boot_signature = read_opt(manifest.has_boot_signature, "boot_signature")?;
        let gki_signature = read_opt(manifest.has_gki_signature, "gki_boot_signature")?;

        Ok(Self {
            header_version: manifest.header_version,
            page_size: manifest.page_size,
            os_version: manifest.os_version.clone(),
            os_patch_level: manifest.os_patch_level.clone(),
            cmdline: manifest.cmdline.clone(),
            name: manifest.name.clone(),
            kernel_addr: manifest.kernel_addr.unwrap_or(0),
            ramdisk_addr: manifest.ramdisk_addr.unwrap_or(0),
            second_addr: manifest.second_addr.unwrap_or(0),
            tags_addr: manifest.tags_addr.unwrap_or(0),
            dtb_addr: manifest.dtb_addr.unwrap_or(0),
            kernel,
            ramdisk,
            second,
            extra_dt,
            recovery_dtbo,
            dtb,
            boot_signature,
            gki_signature,
            id_includes_recovery_dtbo: manifest.id_includes_recovery_dtbo,
            id_includes_extra_dt: manifest.id_includes_extra_dt,
            original_size: manifest.original_size,
        })
    }

    /// Serialize the v4 boot image header + kernel + ramdisk WITHOUT any `boot_signature`
    /// or `gki_signature` block (`signature_size = 0`), matching the input bytes hashed
    /// by AOSP `certify_bootimg` for the `boot` VBMeta descriptor.
    pub fn to_bytes_v4_without_signature(&self) -> Result<Vec<u8>> {
        if self.header_version != 4 {
            return Err(AmgError::InvalidImage(format!(
                "v4 boot signature requires boot header v4 (got v{})",
                self.header_version
            )));
        }
        let mut unsigned = self.clone();
        unsigned.boot_signature.clear();
        unsigned.gki_signature.clear();
        unsigned.to_bytes_v3_to_v4()
    }

    /// Re-sign embedded boot v4 `boot_signature` or GKI 2.0 `gki_boot_signature` blobs
    /// (matching AOSP `certify_bootimg`) ONLY when the `kernel` or boot payload actually
    /// changed so existing descriptor hashes no longer match.
    ///
    /// Preserves the exact original signature bytes (0-diff) whenever payloads are unchanged,
    /// even if `key_path` is supplied for the outer AVB hash footer (since real GKI 2.0
    /// images use distinct inner GKI and outer AVB signing keys). Use `amg avb certify-boot`
    /// to explicitly re-sign an unchanged boot image's embedded GKI signatures.
    /// Returns `Ok(true)` if signatures were re-signed.
    pub fn resign_v4_signatures(&mut self, key_path: Option<&Path>) -> Result<bool> {
        if self.header_version != 4 {
            return Ok(false);
        }
        let is_declared = !self.boot_signature.is_empty();
        let is_gki = !is_declared && !self.gki_signature.is_empty();
        if !is_declared && !is_gki {
            return Ok(false);
        }

        let unsigned_boot = self.to_bytes_v4_without_signature()?;
        let orig_sig = if is_declared {
            &self.boot_signature
        } else {
            &self.gki_signature
        };
        let mut blobs = parse_gki_signature_blobs(orig_sig);
        if blobs.is_empty() {
            return Ok(false);
        }

        // Check whether existing descriptors already match current boot & kernel payloads.
        let mut all_match = true;
        let mut has_known_target = false;
        for vb in &blobs {
            for desc in &vb.descriptors {
                if let AvbDescriptor::Hash(h) = desc {
                    let target: Option<&[u8]> = match h.partition_name.as_str() {
                        "boot" => Some(&unsigned_boot),
                        "generic_kernel" => Some(&self.kernel),
                        _ => None,
                    };
                    if let Some(payload) = target {
                        has_known_target = true;
                        let actual = compute_hash(&h.hash_algorithm, &h.salt, payload)?;
                        if h.image_size != payload.len() as u64 || h.digest != actual {
                            all_match = false;
                        }
                    }
                }
            }
        }

        if !has_known_target || all_match {
            return Ok(false);
        }

        let target_len = orig_sig.len().max(GKI_V2_SIGNATURE_SIZE);
        let resigned = rebuild_v4_signature_block(
            &mut blobs,
            &unsigned_boot,
            &self.kernel,
            key_path,
            &[],
            target_len,
        )?;

        if is_declared {
            self.boot_signature = resigned;
        } else {
            self.gki_signature = resigned;
        }
        Ok(true)
    }
}

/// Certify or re-certify an Android `boot.img` v4 with a 16 KiB AOSP `certify_bootimg`
/// GKI boot signature (`boot` + `generic_kernel` AVB 2.0 VBMeta blobs).
///
/// If the input `boot.img` already has an outer AVB 2.0 footer, it is automatically
/// re-signed as well so the output image remains fully verified end-to-end.
pub fn certify_boot_v4_image(
    image_bytes: &[u8],
    key_path: Option<&Path>,
    extra_props: &[(String, String)],
    algorithm: Option<AvbAlgorithmType>,
) -> Result<Vec<u8>> {
    let mut boot = BootImage::parse(image_bytes)?;
    if boot.header_version != 4 {
        return Err(AmgError::InvalidImage(format!(
            "certify-boot requires boot image header v4 (got v{})",
            boot.header_version
        )));
    }
    if boot.kernel.is_empty() {
        return Err(AmgError::InvalidImage(
            "certify-boot requires a boot.img containing a kernel (not init_boot.img)".to_string(),
        ));
    }

    let outer_avb = extract_avb_footer_config(image_bytes)?;
    let unsigned_boot = boot.to_bytes_v4_without_signature()?;

    let existing_declared = !boot.boot_signature.is_empty();
    let existing_gki = !existing_declared && !boot.gki_signature.is_empty();

    let (mut blobs, target_len) = if existing_declared || existing_gki {
        let orig = if existing_declared {
            &boot.boot_signature
        } else {
            &boot.gki_signature
        };
        let parsed = parse_gki_signature_blobs(orig);
        let len = orig.len().max(GKI_V2_SIGNATURE_SIZE);
        (parsed, len)
    } else {
        (Vec::new(), GKI_V2_SIGNATURE_SIZE)
    };

    if blobs.is_empty() {
        let alg = algorithm.unwrap_or(AvbAlgorithmType::Sha256Rsa4096);
        let make_blob = |part_name: &str, payload: &[u8]| -> Result<VbmetaImage> {
            let salt = vec![0u8; 32];
            let digest = compute_hash("sha256", &salt, payload)?;
            Ok(VbmetaImage {
                required_libavb_version_major: 1,
                required_libavb_version_minor: 0,
                algorithm: alg,
                rollback_index: 0,
                flags: 0,
                rollback_index_location: 0,
                release_string: concat!("amg ", env!("CARGO_PKG_VERSION")).to_string(),
                descriptors: vec![AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: payload.len() as u64,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: part_name.to_string(),
                    salt,
                    digest,
                    flags: 0,
                })],
                public_key: Vec::new(),
                public_key_metadata: Vec::new(),
                hash: Vec::new(),
                signature: Vec::new(),
                signature_valid: None,
                original_size: 0,
            })
        };
        blobs.push(make_blob("boot", &unsigned_boot)?);
        blobs.push(make_blob("generic_kernel", &boot.kernel)?);
    } else if let Some(alg) = algorithm {
        for vb in &mut blobs {
            vb.algorithm = alg;
        }
    }

    let sig_block = rebuild_v4_signature_block(
        &mut blobs,
        &unsigned_boot,
        &boot.kernel,
        key_path,
        extra_props,
        target_len,
    )?;

    if existing_gki {
        boot.gki_signature = sig_block;
    } else {
        boot.boot_signature = sig_block;
    }

    let raw = boot.to_bytes()?;
    if let Some(avb_cfg) = outer_avb {
        append_hash_footer(&raw, &avb_cfg, key_path)
    } else {
        Ok(raw)
    }
}

fn rebuild_v4_signature_block(
    blobs: &mut [VbmetaImage],
    unsigned_boot: &[u8],
    kernel: &[u8],
    key_path: Option<&Path>,
    extra_props: &[(String, String)],
    min_block_len: usize,
) -> Result<Vec<u8>> {
    let mut combined = Vec::with_capacity(min_block_len);

    for vb in blobs.iter_mut() {
        for desc in &mut vb.descriptors {
            if let AvbDescriptor::Hash(h) = desc {
                let target: Option<&[u8]> = match h.partition_name.as_str() {
                    "boot" => Some(unsigned_boot),
                    "generic_kernel" => Some(kernel),
                    _ => None,
                };
                if let Some(payload) = target {
                    h.image_size = payload.len() as u64;
                    h.digest = compute_hash(&h.hash_algorithm, &h.salt, payload)?;
                }
            }
        }

        // Apply or update any user-specified AVB properties.
        for (k, v) in extra_props {
            let prop_raw = encode_property_descriptor(k, v)?;
            let mut updated = false;
            for desc in &mut vb.descriptors {
                if let AvbDescriptor::Property { key, value, raw } = desc {
                    if key == k {
                        *value = v.clone();
                        *raw = prop_raw.clone();
                        updated = true;
                    }
                }
            }
            if !updated {
                vb.descriptors.push(AvbDescriptor::Property {
                    key: k.clone(),
                    value: v.clone(),
                    raw: prop_raw,
                });
            }
        }

        let signed_blob = vb.build_and_sign(key_path)?;
        combined.extend_from_slice(&signed_blob);
    }

    let final_len = page_align(combined.len().max(min_block_len), BOOT_V3_PAGE_SIZE as usize);
    combined.resize(final_len, 0);
    Ok(combined)
}

/// Probe for an undeclared 16 KB GKI 2.0 boot signature block (`sig.boot` + `sig.kernel`)
/// placed after `payload_end` and before the outer AVB VBMeta.
fn probe_gki_v2_signature(data: &[u8], payload_end: usize) -> Option<Vec<u8>> {
    let footer_opt = AvbFooter::parse_from_image(data).and_then(|r| r.ok());
    let outer_vbmeta_offset = footer_opt.as_ref().map(|f| f.vbmeta_offset as usize);

    let mut candidates = Vec::new();
    if let Some(ref f) = footer_opt {
        let orig_end = f.original_image_size as usize;
        if orig_end >= payload_end + GKI_V2_SIGNATURE_SIZE && orig_end <= data.len() {
            candidates.push(orig_end - GKI_V2_SIGNATURE_SIZE);
        }
    }
    if payload_end + GKI_V2_SIGNATURE_SIZE <= data.len() && Some(payload_end) != outer_vbmeta_offset
    {
        if !candidates.contains(&payload_end) {
            candidates.push(payload_end);
        }
    }

    for start in candidates {
        let slice = &data[start..start + GKI_V2_SIGNATURE_SIZE];
        if slice.starts_with(AVB_MAGIC) && !parse_gki_signature_blobs(slice).is_empty() {
            return Some(slice.to_vec());
        }
    }
    None
}

/// Parse sequential `AVB0` VBMeta blobs stored inside a 16 KB GKI 2.0 signature block.
pub fn parse_gki_signature_blobs(sig_block: &[u8]) -> Vec<VbmetaImage> {
    let mut blobs = Vec::new();
    let mut pos = 0usize;

    while pos + 4 <= sig_block.len() {
        if &sig_block[pos..pos + 4] != AVB_MAGIC {
            break;
        }
        let Some(len) = vbmeta_total_len(&sig_block[pos..]) else {
            break;
        };
        let Ok(vb) = VbmetaImage::parse(&sig_block[pos..pos + len]) else {
            break;
        };
        blobs.push(vb);
        pos += len;
    }

    blobs
}

fn append_aligned(out: &mut Vec<u8>, data: &[u8], page_size: usize) {
    if data.is_empty() {
        return;
    }
    out.extend_from_slice(data);
    let aligned = page_align(data.len(), page_size);
    out.resize(out.len() + (aligned - data.len()), 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ramdisk::compress::compress;
    use crate::ramdisk::cpio::{write_cpio, CpioEntry, S_IFREG};
    use tempfile::TempDir;

    fn sample_ramdisk(fmt: CompressionFormat) -> Vec<u8> {
        let entries = vec![CpioEntry {
            path: "init".to_string(),
            ino: 1,
            mode: S_IFREG | 0o750,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: b"#!/system/bin/sh\necho boot\n".to_vec(),
        }];
        let cpio = write_cpio(&entries).unwrap();
        compress(&cpio, fmt).unwrap()
    }

    #[test]
    fn os_version_encode_decode_roundtrip() {
        let packed = encode_os_version(Some("14.0.0"), Some("2024-06")).unwrap();
        let (ver, lvl) = decode_os_version(packed);
        assert_eq!(ver.as_deref(), Some("14.0.0"));
        assert_eq!(lvl.as_deref(), Some("2024-06"));

        let zero = encode_os_version(None, None).unwrap();
        assert_eq!(zero, 0);
        assert_eq!(decode_os_version(0), (None, None));
    }

    #[test]
    fn roundtrip_boot_v0_v1_v2_v3_v4_and_init_boot() {
        let cases: Vec<BootImage> = vec![
            // v0
            BootImage {
                header_version: 0,
                page_size: 2048,
                os_version: Some("9.0.0".to_string()),
                os_patch_level: Some("2019-05".to_string()),
                cmdline: "console=ttyMSM0,115200n8 androidboot.hardware=qcom".to_string(),
                name: "qcom_v0".to_string(),
                kernel_addr: 0x0000_8000,
                ramdisk_addr: 0x0100_0000,
                second_addr: 0x00F0_0000,
                tags_addr: 0x0000_0100,
                dtb_addr: 0,
                kernel: b"FAKE_KERNEL_V0".to_vec(),
                ramdisk: sample_ramdisk(CompressionFormat::Gzip),
                second: b"SECOND_STAGE".to_vec(),
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                boot_signature: Vec::new(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: false,
                extra_dt: Vec::new(),
                original_size: 0,
            },
            // v1
            BootImage {
                header_version: 1,
                page_size: 4096,
                os_version: Some("10.0.0".to_string()),
                os_patch_level: Some("2020-01".to_string()),
                cmdline: "androidboot.selinux=enforcing".to_string(),
                name: "board_v1".to_string(),
                kernel_addr: 0x0000_8000,
                ramdisk_addr: 0x0100_0000,
                second_addr: 0,
                tags_addr: 0x0000_0100,
                dtb_addr: 0,
                kernel: b"FAKE_KERNEL_V1".to_vec(),
                ramdisk: sample_ramdisk(CompressionFormat::Lz4Legacy),
                second: Vec::new(),
                recovery_dtbo: b"FAKE_RECOVERY_DTBO".to_vec(),
                dtb: Vec::new(),
                boot_signature: Vec::new(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: false,
                extra_dt: Vec::new(),
                original_size: 0,
            },
            // v2 (with dtb and long cmdline spanning extra_cmdline)
            BootImage {
                header_version: 2,
                page_size: 4096,
                os_version: Some("11.0.0".to_string()),
                os_patch_level: Some("2021-08".to_string()),
                cmdline: "k=".to_string() + &"a".repeat(600),
                name: "board_v2".to_string(),
                kernel_addr: 0x0000_8000,
                ramdisk_addr: 0x0100_0000,
                second_addr: 0,
                tags_addr: 0x0000_0100,
                dtb_addr: 0x01F0_0000,
                kernel: b"FAKE_KERNEL_V2".to_vec(),
                ramdisk: sample_ramdisk(CompressionFormat::Lz4),
                second: Vec::new(),
                recovery_dtbo: Vec::new(),
                dtb: b"\xd0\x0d\xfe\xedFAKE_DTB".to_vec(),
                boot_signature: Vec::new(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: false,
                extra_dt: Vec::new(),
                original_size: 0,
            },
            // v3
            BootImage {
                header_version: 3,
                page_size: 4096,
                os_version: Some("12.0.0".to_string()),
                os_patch_level: Some("2022-03".to_string()),
                cmdline: "bootconfig buildvariant=userdebug".to_string(),
                name: String::new(),
                kernel_addr: 0,
                ramdisk_addr: 0,
                second_addr: 0,
                tags_addr: 0,
                dtb_addr: 0,
                kernel: b"FAKE_GKI_KERNEL_V3".to_vec(),
                ramdisk: sample_ramdisk(CompressionFormat::Lz4Legacy),
                second: Vec::new(),
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                boot_signature: Vec::new(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: false,
                extra_dt: Vec::new(),
                original_size: 0,
            },
            // v4 boot.img with boot_signature
            BootImage {
                header_version: 4,
                page_size: 4096,
                os_version: Some("14.0.0".to_string()),
                os_patch_level: Some("2024-06".to_string()),
                cmdline: "console=ttyS0".to_string(),
                name: String::new(),
                kernel_addr: 0,
                ramdisk_addr: 0,
                second_addr: 0,
                tags_addr: 0,
                dtb_addr: 0,
                kernel: b"FAKE_GKI_KERNEL_V4".to_vec(),
                ramdisk: sample_ramdisk(CompressionFormat::Gzip),
                second: Vec::new(),
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                boot_signature: b"AVB0_FAKE_GKI_SIG".to_vec(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: false,
                extra_dt: Vec::new(),
                original_size: 0,
            },
            // v4 init_boot.img (kernel_size == 0)
            BootImage {
                header_version: 4,
                page_size: 4096,
                os_version: Some("15.0.0".to_string()),
                os_patch_level: Some("2025-01".to_string()),
                cmdline: String::new(),
                name: String::new(),
                kernel_addr: 0,
                ramdisk_addr: 0,
                second_addr: 0,
                tags_addr: 0,
                dtb_addr: 0,
                kernel: Vec::new(),
                ramdisk: sample_ramdisk(CompressionFormat::Lz4Legacy),
                second: Vec::new(),
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                boot_signature: Vec::new(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: false,
                extra_dt: Vec::new(),
                original_size: 0,
            },
        ];

        for orig in cases {
            let bytes = orig.to_bytes().unwrap();
            let parsed = BootImage::parse(&bytes).unwrap();

            assert_eq!(parsed.header_version, orig.header_version);
            assert_eq!(parsed.page_size, orig.page_size);
            assert_eq!(parsed.os_version, orig.os_version);
            assert_eq!(parsed.os_patch_level, orig.os_patch_level);
            assert_eq!(parsed.cmdline, orig.cmdline);
            assert_eq!(parsed.name, orig.name);
            assert_eq!(parsed.kernel, orig.kernel);
            assert_eq!(parsed.ramdisk, orig.ramdisk);
            assert_eq!(parsed.second, orig.second);
            assert_eq!(parsed.recovery_dtbo, orig.recovery_dtbo);
            assert_eq!(parsed.dtb, orig.dtb);
            assert_eq!(parsed.boot_signature, orig.boot_signature);

            // Full unpack -> edit cmdline & ramdisk -> pack -> re-parse roundtrip
            let tmp = TempDir::new().unwrap();
            let out_dir = tmp.path().join("out");
            let mut manifest = parsed.unpack_to("test_boot", &out_dir).unwrap();
            manifest.cmdline.push_str(" amg.patched=1");
            fs::write(out_dir.join("ramdisk/init"), b"#!/system/bin/sh\necho ok\n").unwrap();

            let repacked = BootImage::pack_from(&out_dir, &manifest).unwrap();
            let repacked_bytes = repacked.to_bytes().unwrap();
            let reparsed = BootImage::parse(&repacked_bytes).unwrap();

            assert_eq!(reparsed.header_version, orig.header_version);
            assert_eq!(reparsed.cmdline, format!("{} amg.patched=1", orig.cmdline));
            assert_eq!(reparsed.is_init_boot(), orig.is_init_boot());

            let info = reparsed.inspect_info();
            assert_eq!(
                info.image_type,
                if orig.is_init_boot() {
                    "init_boot"
                } else {
                    "boot"
                }
            );
        }
    }

    #[test]
    fn boot_v4_gki2_undeclared_16k_signature_roundtrip() {
        use crate::format::avb::{
            append_hash_footer, compute_hash, extract_avb_footer_config, AvbAlgorithmType,
            AvbHashDescriptor,
        };

        let kernel = b"FAKE_GKI_6_12_KERNEL_IMAGE".to_vec();
        let make_avb_blob = |part: &str, payload: &[u8]| -> Vec<u8> {
            let salt = vec![0xAA, 0xBB];
            let vb = VbmetaImage {
                required_libavb_version_major: 1,
                required_libavb_version_minor: 0,
                algorithm: AvbAlgorithmType::Sha256Rsa2048,
                rollback_index: 0,
                flags: 0,
                rollback_index_location: 0,
                release_string: "avbtool 1.2.0".to_string(),
                descriptors: vec![AvbDescriptor::Hash(AvbHashDescriptor {
                    image_size: payload.len() as u64,
                    hash_algorithm: "sha256".to_string(),
                    partition_name: part.to_string(),
                    salt: salt.clone(),
                    digest: compute_hash("sha256", &salt, payload).unwrap(),
                    flags: 0,
                })],
                public_key: Vec::new(),
                public_key_metadata: Vec::new(),
                hash: Vec::new(),
                signature: Vec::new(),
                signature_valid: None,
                original_size: 0,
            };
            vb.build_and_sign(None).unwrap()
        };

        let sig_boot = make_avb_blob("boot", &kernel);
        let sig_kernel = make_avb_blob("generic_kernel", &kernel);
        let mut gki_16k = vec![0u8; GKI_V2_SIGNATURE_SIZE];
        gki_16k[..sig_boot.len()].copy_from_slice(&sig_boot);
        gki_16k[sig_boot.len()..sig_boot.len() + sig_kernel.len()].copy_from_slice(&sig_kernel);

        // Build v4 boot.img with signature_size == 0 + undeclared 16 KB GKI 2.0 block + outer AVB footer.
        let orig = BootImage {
            header_version: 4,
            page_size: 4096,
            os_version: Some("15.0.0".to_string()),
            os_patch_level: Some("2025-03".to_string()),
            cmdline: String::new(),
            name: String::new(),
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            kernel,
            ramdisk: Vec::new(),
            second: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: gki_16k.clone(),
            id_includes_recovery_dtbo: false,
            id_includes_extra_dt: false,
            extra_dt: Vec::new(),
            original_size: 0,
        };
        let raw_with_gki = orig.to_bytes().unwrap();
        let outer_cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 131072,
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            hash_algorithm: "sha256".to_string(),
            salt_hex: "11223344".to_string(),
            rollback_index: 10,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: Some("avbtool 1.2.0".to_string()),
            props: Default::default(),
            raw_extra_descriptors_hex: Vec::new(),
            original: None,
        };
        let full_img = append_hash_footer(&raw_with_gki, &outer_cfg, None).unwrap();

        // Parse & inspect
        let parsed = BootImage::parse(&full_img).unwrap();
        assert!(parsed.boot_signature.is_empty());
        assert_eq!(parsed.gki_signature, gki_16k);
        let info = parsed.inspect_info();
        assert_eq!(info.gki_signature_size, GKI_V2_SIGNATURE_SIZE);
        let sigs = info.gki_signatures.unwrap();
        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs[0].signature_valid, Some(true));
        assert_eq!(sigs[1].signature_valid, Some(true));

        // Unpack -> verify sig.boot.avb.json, sig.kernel.avb.json, and gki_boot_signature
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let mut manifest = parsed.unpack_to("boot", &out_dir).unwrap();
        manifest.avb = extract_avb_footer_config(&full_img).unwrap();
        assert!(!manifest.has_boot_signature);
        assert!(manifest.has_gki_signature);
        assert!(out_dir.join("gki_boot_signature").exists());
        assert!(out_dir.join("sig.boot.avb.json").exists());
        assert!(out_dir.join("sig.kernel.avb.json").exists());

        // Pack -> must be 100% bit-for-bit identical to full_img!
        let repacked = BootImage::pack_from(&out_dir, &manifest).unwrap();
        let repacked_raw = repacked.to_bytes().unwrap();
        let repacked_full =
            append_hash_footer(&repacked_raw, manifest.avb.as_ref().unwrap(), None).unwrap();
        assert_eq!(repacked_full, full_img);
    }

    #[test]
    fn boot_v4_certify_and_resign_on_kernel_edit() {
        let orig_kernel = vec![0x33u8; 8192];
        let base_boot = BootImage {
            header_version: 4,
            page_size: BOOT_V3_PAGE_SIZE,
            os_version: Some("14.0.0".to_string()),
            os_patch_level: Some("2025-01".to_string()),
            cmdline: "console=ttyMSM0".to_string(),
            name: String::new(),
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            kernel: orig_kernel.clone(),
            ramdisk: Vec::new(),
            second: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            id_includes_recovery_dtbo: false,
            id_includes_extra_dt: false,
            extra_dt: Vec::new(),
            original_size: 0,
        };
        let raw_unsigned = base_boot.to_bytes().unwrap();

        // 1. Certify an uncertified boot v4 image with custom property.
        let props = vec![(
            "com.android.build.boot.os_version".to_string(),
            "14".to_string(),
        )];
        let certified_bytes = certify_boot_v4_image(&raw_unsigned, None, &props, None).unwrap();
        let mut parsed = BootImage::parse(&certified_bytes).unwrap();
        assert_eq!(parsed.boot_signature.len(), GKI_V2_SIGNATURE_SIZE);

        let blobs = parse_gki_signature_blobs(&parsed.boot_signature);
        assert_eq!(blobs.len(), 2);
        assert_eq!(blobs[0].signature_valid, Some(true));
        assert_eq!(blobs[1].signature_valid, Some(true));

        // 2. Unmodified boot image -> resign_v4_signatures(None) must be a no-op (0-diff).
        assert!(!parsed.resign_v4_signatures(None).unwrap());

        // 3. Replace kernel -> resign_v4_signatures(None) must re-hash and re-sign both blobs.
        let new_kernel = vec![0x99u8; 12288];
        parsed.kernel = new_kernel.clone();
        assert!(parsed.resign_v4_signatures(None).unwrap());
        assert_eq!(parsed.boot_signature.len(), GKI_V2_SIGNATURE_SIZE);

        let unsigned_new = parsed.to_bytes_v4_without_signature().unwrap();
        let new_blobs = parse_gki_signature_blobs(&parsed.boot_signature);
        assert_eq!(new_blobs.len(), 2);
        assert_eq!(new_blobs[0].signature_valid, Some(true));
        assert_eq!(new_blobs[1].signature_valid, Some(true));

        // Verify updated digests match new unsigned_boot and new_kernel.
        for vb in &new_blobs {
            for desc in &vb.descriptors {
                if let AvbDescriptor::Hash(h) = desc {
                    match h.partition_name.as_str() {
                        "boot" => {
                            assert_eq!(h.image_size, unsigned_new.len() as u64);
                            assert_eq!(
                                h.digest,
                                compute_hash(&h.hash_algorithm, &h.salt, &unsigned_new).unwrap()
                            );
                        }
                        "generic_kernel" => {
                            assert_eq!(h.image_size, new_kernel.len() as u64);
                            assert_eq!(
                                h.digest,
                                compute_hash(&h.hash_algorithm, &h.salt, &new_kernel).unwrap()
                            );
                        }
                        other => panic!("unexpected partition {other}"),
                    }
                }
            }
        }
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/177
    #[test]
    fn issue_177_boot_v4_pack_with_outer_key_preserves_distinct_inner_gki_signatures() {
        use crate::format::avb_keys::{DEFAULT_TESTKEY_RSA2048_PEM, DEFAULT_TESTKEY_RSA4096_PEM};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let inner_key_path = tmp.path().join("inner_gki_rsa4096.pem");
        let outer_key_path = tmp.path().join("outer_avb_rsa2048.pem");
        fs::write(&inner_key_path, DEFAULT_TESTKEY_RSA4096_PEM).unwrap();
        fs::write(&outer_key_path, DEFAULT_TESTKEY_RSA2048_PEM).unwrap();

        let base_boot = BootImage {
            header_version: 4,
            page_size: BOOT_V3_PAGE_SIZE,
            os_version: Some("14.0.0".to_string()),
            os_patch_level: Some("2025-01".to_string()),
            cmdline: "console=ttyMSM0".to_string(),
            name: String::new(),
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            kernel: vec![0x4Au8; 8192],
            ramdisk: Vec::new(),
            second: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            id_includes_recovery_dtbo: false,
            id_includes_extra_dt: false,
            extra_dt: Vec::new(),
            original_size: 0,
        };

        // Build inner 16 KiB GKI certificate block signed with RSA-4096 (distinct from outer key).
        let raw_unsigned = base_boot.to_bytes().unwrap();
        let certified_raw =
            certify_boot_v4_image(&raw_unsigned, Some(&inner_key_path), &[], None).unwrap();

        // Attach outer AVB 2.0 hash footer signed with RSA-2048.
        let outer_cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 131072,
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            hash_algorithm: "sha256".to_string(),
            salt_hex: "deadbeef".to_string(),
            rollback_index: 3,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: Some("avbtool 1.2.0".to_string()),
            props: Default::default(),
            raw_extra_descriptors_hex: Vec::new(),
            original: None,
        };
        let orig_full =
            append_hash_footer(&certified_raw, &outer_cfg, Some(&outer_key_path)).unwrap();

        // Unpack, leave files untouched, then pack with the outer AVB key.
        let out_dir = tmp.path().join("out");
        let parsed = BootImage::parse(&orig_full).unwrap();
        let mut manifest = parsed.unpack_to("boot", &out_dir).unwrap();
        manifest.avb = extract_avb_footer_config(&orig_full).unwrap();

        let mut repacked = BootImage::pack_from(&out_dir, &manifest).unwrap();
        // Passing outer_key_path MUST NOT re-sign the unchanged inner GKI signatures!
        assert!(!repacked.resign_v4_signatures(Some(&outer_key_path)).unwrap());
        let repacked_raw = repacked.to_bytes().unwrap();
        let repacked_full = append_hash_footer(
            &repacked_raw,
            manifest.avb.as_ref().unwrap(),
            Some(&outer_key_path),
        )
        .unwrap();

        // Full image (inner RSA-4096 GKI block + outer RSA-2048 AVB footer) must be 0-byte diff!
        assert_eq!(repacked_full, orig_full);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/126
    /// Legacy Android 5/6/7 Qualcomm QCDT / Exynos DTBH boot v0 images store `dt_size` (> 8)
    /// at header offset 0x28 (before Android 9 repurposed offset 0x28 as `header_version`).
    #[test]
    fn issue_126_legacy_qcdt_extra_dt_roundtrip() {
        use tempfile::TempDir;

        for (magic, expected_kind, id_with_dt) in [
            (b"QCDT", "QCDT", true),
            (b"DTBH", "DTBH", false),
        ] {
            let mut qcdt = vec![0x5Au8; 6144];
            qcdt[..4].copy_from_slice(magic);

            let orig = BootImage {
                header_version: 0,
                page_size: 2048,
                os_version: Some("6.0.1".to_string()),
                os_patch_level: Some("2017-01".to_string()),
                cmdline: "console=ttyHSL0,115200,n8".to_string(),
                name: String::new(),
                kernel_addr: 0x8000_8000,
                ramdisk_addr: 0x8100_0000,
                second_addr: 0x80F0_0000,
                tags_addr: 0x8000_0100,
                dtb_addr: 0,
                kernel: vec![0x11u8; 3000],
                ramdisk: sample_ramdisk(CompressionFormat::Gzip),
                second: Vec::new(),
                extra_dt: qcdt.clone(),
                recovery_dtbo: Vec::new(),
                dtb: Vec::new(),
                boot_signature: Vec::new(),
                gki_signature: Vec::new(),
                id_includes_recovery_dtbo: false,
                id_includes_extra_dt: id_with_dt,
                original_size: 0,
            };

            let raw = orig.to_bytes().unwrap();
            assert_eq!(read_u32_le(&raw, 40), qcdt.len() as u32);

            let parsed = BootImage::parse(&raw).unwrap();
            assert_eq!(parsed.header_version, 0);
            assert_eq!(parsed.extra_dt, qcdt);
            assert_eq!(parsed.id_includes_extra_dt, id_with_dt);
            assert_eq!(parsed.payload_end_offset(), raw.len());

            let info = parsed.inspect_info();
            assert_eq!(info.extra_dt_size, qcdt.len());
            assert_eq!(info.extra_dt_kind, Some(expected_kind));

            let tmp = TempDir::new().unwrap();
            let manifest = parsed.unpack_to("recovery", tmp.path()).unwrap();
            assert!(manifest.has_extra_dt);
            assert_eq!(fs::read(tmp.path().join(EXTRA_DT_FILENAME)).unwrap(), qcdt);

            let repacked = BootImage::pack_from(tmp.path(), &manifest).unwrap();
            assert_eq!(repacked.to_bytes().unwrap(), raw);
        }
    }
}
