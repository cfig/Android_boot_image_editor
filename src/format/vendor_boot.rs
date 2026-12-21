use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};
use crate::format::avb::{AvbFooterConfig, AvbFooterInspectInfo};
use crate::format::dtb::{pack_dtb_blob, unpack_dtb_blob, DtbEntryManifest, FDT_MAGIC};
use crate::ramdisk::compress::CompressionFormat;
use crate::ramdisk::{pack_ramdisk, unpack_ramdisk, RamdiskManifest};

pub const VENDOR_BOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
pub const VENDOR_BOOT_V3_HEADER_SIZE: usize = 2112;
pub const VENDOR_BOOT_V4_HEADER_SIZE: usize = 2128;
pub const VENDOR_RAMDISK_TABLE_ENTRY_SIZE: usize = 108;

const VENDOR_BOOT_ARGS_SIZE: usize = 2048;
const VENDOR_BOOT_NAME_SIZE: usize = 16;
const VENDOR_RAMDISK_NAME_SIZE: usize = 32;
const VENDOR_RAMDISK_BOARD_ID_LEN: usize = 16;

/// Vendor ramdisk fragment type (AOSP `VENDOR_RAMDISK_TYPE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VendorRamdiskType {
    None,
    Platform,
    Recovery,
    Dlkm,
    Unknown(u32),
}

impl VendorRamdiskType {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Platform,
            2 => Self::Recovery,
            3 => Self::Dlkm,
            other => Self::Unknown(other),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Platform => 1,
            Self::Recovery => 2,
            Self::Dlkm => 3,
            Self::Unknown(v) => v,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Platform => "platform",
            Self::Recovery => "recovery",
            Self::Dlkm => "dlkm",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A single vendor ramdisk fragment (v4 supports multiple fragments via the ramdisk table;
/// v3 uses a single unnamed fragment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorRamdiskFragment {
    pub ramdisk_type: VendorRamdiskType,
    pub name: String,
    pub board_id: [u32; VENDOR_RAMDISK_BOARD_ID_LEN],
    pub data: Vec<u8>,
}

/// Parsed representation of an Android `vendor_boot.img` (v3 or v4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorBootImage {
    pub header_version: u32,
    pub page_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    pub name: String,
    pub cmdline: String,

    /// Ramdisk fragments. For v3 (or v4 without table), contains 0 or 1 fragment.
    /// For v4 with ramdisk table, contains one fragment per table entry.
    pub ramdisks: Vec<VendorRamdiskFragment>,
    pub has_ramdisk_table: bool,

    pub dtb: Vec<u8>,
    pub bootconfig: Vec<u8>,

    pub original_size: u64,
}

/// Serializable metadata for a single unpacked vendor ramdisk fragment in `amg.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorRamdiskFragmentManifest {
    pub dir: String,
    pub ramdisk_type: VendorRamdiskType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "is_zero_board_id")]
    pub board_id: Vec<u32>,
    pub ramdisk: RamdiskManifest,
}

fn is_zero_board_id(v: &[u32]) -> bool {
    v.iter().all(|&x| x == 0)
}

/// Serializable manifest for `vendor_boot` stored in `amg.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorBootManifest {
    pub source_name: String,
    pub header_version: u32,
    pub page_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub tags_addr: u32,
    pub dtb_addr: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default)]
    pub cmdline: String,
    pub has_ramdisk_table: bool,
    pub ramdisks: Vec<VendorRamdiskFragmentManifest>,
    #[serde(default)]
    pub has_dtb: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dtb_entries: Vec<DtbEntryManifest>,
    #[serde(default)]
    pub has_bootconfig: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_vbmeta: Option<crate::format::avb::LinkedVbmeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samsung_trailer: Option<crate::format::SamsungTrailerManifest>,
    pub original_size: u64,
}

/// Read-only inspection info for a single vendor ramdisk fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VendorRamdiskInspectInfo {
    pub index: usize,
    pub ramdisk_type: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub size: usize,
    pub compression: CompressionFormat,
}

/// Read-only inspection report for `amg inspect [--json]` on `vendor_boot.img`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VendorBootInspectInfo {
    pub image_type: &'static str,
    pub header_version: u32,
    pub page_size: u32,
    pub file_size: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub board_name: String,
    pub cmdline: String,
    pub vendor_ramdisk_total_size: usize,
    pub vendor_ramdisks: Vec<VendorRamdiskInspectInfo>,
    pub dtb_size: usize,
    pub bootconfig_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootconfig_preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterInspectInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samsung_trailer: Option<crate::format::SamsungTrailerInspectInfo>,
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

fn slice_section(
    data: &[u8],
    offset: &mut usize,
    size: usize,
    page_size: usize,
    name: &str,
) -> Result<Vec<u8>> {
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

fn append_aligned(out: &mut Vec<u8>, data: &[u8], page_size: usize) {
    if data.is_empty() {
        return;
    }
    out.extend_from_slice(data);
    let aligned = page_align(data.len(), page_size);
    out.resize(out.len() + (aligned - data.len()), 0);
}

fn sanitize_fragment_dir_name(index: usize, name: &str, ramdisk_type: VendorRamdiskType) -> String {
    let suffix: String = if !name.is_empty() {
        name.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    } else {
        ramdisk_type.as_str().to_string()
    };
    format!("ramdisk_{index:02}_{suffix}")
}

impl VendorBootImage {
    /// Parse an Android `vendor_boot.img` (v3 or v4) from raw bytes.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < VENDOR_BOOT_V3_HEADER_SIZE || &data[0..8] != VENDOR_BOOT_MAGIC {
            return Err(AmgError::InvalidImage(
                "missing VNDRBOOT vendor_boot image magic".to_string(),
            ));
        }

        let header_version = read_u32_le(data, 8);
        if header_version != 3 && header_version != 4 {
            return Err(AmgError::InvalidImage(format!(
                "unsupported vendor_boot header version: {header_version}"
            )));
        }

        let min_hdr = if header_version == 4 {
            VENDOR_BOOT_V4_HEADER_SIZE
        } else {
            VENDOR_BOOT_V3_HEADER_SIZE
        };
        if data.len() < min_hdr {
            return Err(AmgError::InvalidImage(format!(
                "vendor_boot v{header_version} header truncated ({} < {min_hdr})",
                data.len()
            )));
        }

        let page_size = read_u32_le(data, 12);
        if page_size < 2048 || !page_size.is_power_of_two() {
            return Err(AmgError::InvalidImage(format!(
                "invalid vendor_boot page_size: {page_size}"
            )));
        }

        let kernel_addr = read_u32_le(data, 16);
        let ramdisk_addr = read_u32_le(data, 20);
        let vendor_ramdisk_size = read_u32_le(data, 24) as usize;
        let cmdline = read_cstr(&data[28..28 + VENDOR_BOOT_ARGS_SIZE]);
        let tags_addr = read_u32_le(data, 2076);
        let name = read_cstr(&data[2080..2080 + VENDOR_BOOT_NAME_SIZE]);
        let header_size = read_u32_le(data, 2096) as usize;
        let dtb_size = read_u32_le(data, 2100) as usize;
        let dtb_addr = read_u64_le(data, 2104);

        let effective_header_size = header_size.max(min_hdr);
        let ps = page_size as usize;
        let mut offset = page_align(effective_header_size, ps);
        if offset > data.len() {
            return Err(AmgError::InvalidImage(format!(
                "vendor_boot image truncated in header pages ({} < {offset})",
                data.len()
            )));
        }

        let (table_size, table_entry_num, table_entry_size, bootconfig_size) =
            if header_version == 4 {
                (
                    read_u32_le(data, 2112) as usize,
                    read_u32_le(data, 2116) as usize,
                    read_u32_le(data, 2120) as usize,
                    read_u32_le(data, 2124) as usize,
                )
            } else {
                (0, 0, 0, 0)
            };

        let vendor_ramdisk_blob = slice_section(
            data,
            &mut offset,
            vendor_ramdisk_size,
            ps,
            "vendor_ramdisk",
        )?;
        let dtb = slice_section(data, &mut offset, dtb_size, ps, "dtb")?;
        let table_bytes = if header_version == 4 {
            slice_section(data, &mut offset, table_size, ps, "vendor_ramdisk_table")?
        } else {
            Vec::new()
        };
        let bootconfig = if header_version == 4 {
            slice_section(data, &mut offset, bootconfig_size, ps, "bootconfig")?
        } else {
            Vec::new()
        };

        let (ramdisks, has_ramdisk_table) = if header_version == 4 && table_entry_num > 0 {
            if table_entry_size < VENDOR_RAMDISK_TABLE_ENTRY_SIZE {
                return Err(AmgError::InvalidImage(format!(
                    "invalid vendor_ramdisk_table_entry_size: {table_entry_size}"
                )));
            }
            let needed = table_entry_num
                .checked_mul(table_entry_size)
                .ok_or_else(|| AmgError::InvalidImage("ramdisk table size overflow".to_string()))?;
            if needed > table_bytes.len() {
                return Err(AmgError::InvalidImage(format!(
                    "truncated vendor_ramdisk_table: need {needed} bytes, got {}",
                    table_bytes.len()
                )));
            }

            let mut fragments = Vec::with_capacity(table_entry_num);
            for i in 0..table_entry_num {
                let entry_buf = &table_bytes[i * table_entry_size..(i + 1) * table_entry_size];
                let frag_size = read_u32_le(entry_buf, 0) as usize;
                let frag_off = read_u32_le(entry_buf, 4) as usize;
                let frag_type = VendorRamdiskType::from_u32(read_u32_le(entry_buf, 8));
                let frag_name = read_cstr(&entry_buf[12..12 + VENDOR_RAMDISK_NAME_SIZE]);
                let mut board_id = [0u32; VENDOR_RAMDISK_BOARD_ID_LEN];
                for (j, slot) in board_id.iter_mut().enumerate() {
                    *slot = read_u32_le(entry_buf, 44 + j * 4);
                }

                let frag_end = frag_off.checked_add(frag_size).ok_or_else(|| {
                    AmgError::InvalidImage(format!("vendor ramdisk fragment {i} offset overflow"))
                })?;
                if frag_end > vendor_ramdisk_blob.len() {
                    return Err(AmgError::InvalidImage(format!(
                        "vendor ramdisk fragment {i} ({frag_off}..{frag_end}) exceeds vendor_ramdisk_size ({})",
                        vendor_ramdisk_blob.len()
                    )));
                }

                fragments.push(VendorRamdiskFragment {
                    ramdisk_type: frag_type,
                    name: frag_name,
                    board_id,
                    data: vendor_ramdisk_blob[frag_off..frag_end].to_vec(),
                });
            }
            (fragments, true)
        } else if !vendor_ramdisk_blob.is_empty() {
            (
                vec![VendorRamdiskFragment {
                    ramdisk_type: VendorRamdiskType::None,
                    name: String::new(),
                    board_id: [0u32; VENDOR_RAMDISK_BOARD_ID_LEN],
                    data: vendor_ramdisk_blob,
                }],
                false,
            )
        } else {
            (Vec::new(), false)
        };

        Ok(Self {
            header_version,
            page_size,
            kernel_addr,
            ramdisk_addr,
            tags_addr,
            dtb_addr,
            name,
            cmdline,
            ramdisks,
            has_ramdisk_table,
            dtb,
            bootconfig,
            original_size: data.len() as u64,
        })
    }

    /// Build a read-only inspection summary for `amg inspect`.
    pub fn inspect_info(&self) -> VendorBootInspectInfo {
        let vendor_ramdisk_total_size: usize = self.ramdisks.iter().map(|r| r.data.len()).sum();
        let vendor_ramdisks = self
            .ramdisks
            .iter()
            .enumerate()
            .map(|(index, frag)| VendorRamdiskInspectInfo {
                index,
                ramdisk_type: frag.ramdisk_type.as_str(),
                name: frag.name.clone(),
                size: frag.data.len(),
                compression: CompressionFormat::detect(&frag.data),
            })
            .collect();

        let bootconfig_preview = if !self.bootconfig.is_empty() {
            let text = String::from_utf8_lossy(&self.bootconfig);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        } else {
            None
        };

        VendorBootInspectInfo {
            image_type: "vendor_boot",
            header_version: self.header_version,
            page_size: self.page_size,
            file_size: self.original_size,
            board_name: self.name.clone(),
            cmdline: self.cmdline.clone(),
            vendor_ramdisk_total_size,
            vendor_ramdisks,
            dtb_size: self.dtb.len(),
            bootconfig_size: self.bootconfig.len(),
            bootconfig_preview,
            avb: None,
            samsung_trailer: None,
        }
    }

    /// Compute the page-aligned byte length of this `vendor_boot` payload (where any trailing
    /// vendor signature such as Samsung `SignerVer03` begins).
    pub fn payload_end_offset(&self) -> usize {
        let ps = self.page_size.max(2048) as usize;
        let hdr_raw = if self.header_version == 4 {
            VENDOR_BOOT_V4_HEADER_SIZE
        } else {
            VENDOR_BOOT_V3_HEADER_SIZE
        };
        let ramdisk_total: usize = self.ramdisks.iter().map(|r| r.data.len()).sum();
        let mut total = page_align(hdr_raw, ps);
        total += page_align(ramdisk_total, ps);
        total += page_align(self.dtb.len(), ps);
        if self.header_version == 4 {
            if self.has_ramdisk_table {
                let table_size = self.ramdisks.len() * VENDOR_RAMDISK_TABLE_ENTRY_SIZE;
                total += page_align(table_size, ps);
            }
            total += page_align(self.bootconfig.len(), ps);
        }
        total
    }

    /// Serialize this `VendorBootImage` into valid AOSP v3 or v4 binary format.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.header_version != 3 && self.header_version != 4 {
            return Err(AmgError::InvalidArgument(format!(
                "unsupported vendor_boot header version: {}",
                self.header_version
            )));
        }
        if self.page_size < 2048 || !self.page_size.is_power_of_two() {
            return Err(AmgError::InvalidArgument(format!(
                "invalid vendor_boot page_size: {}",
                self.page_size
            )));
        }

        let name_bytes = self.name.as_bytes();
        if name_bytes.len() >= VENDOR_BOOT_NAME_SIZE {
            return Err(AmgError::InvalidArgument(format!(
                "vendor_boot board name exceeds {} bytes",
                VENDOR_BOOT_NAME_SIZE - 1
            )));
        }
        let cmd_bytes = self.cmdline.as_bytes();
        if cmd_bytes.len() >= VENDOR_BOOT_ARGS_SIZE {
            return Err(AmgError::InvalidArgument(format!(
                "vendor_boot cmdline exceeds {} bytes",
                VENDOR_BOOT_ARGS_SIZE - 1
            )));
        }

        // Concatenate vendor ramdisk fragments and build v4 table if applicable.
        let mut combined_ramdisk = Vec::new();
        let mut table_bytes = Vec::new();
        let emit_table =
            self.header_version == 4 && (self.has_ramdisk_table || self.ramdisks.len() > 1);

        for frag in &self.ramdisks {
            let offset = u32::try_from(combined_ramdisk.len()).map_err(|_| {
                AmgError::InvalidArgument("vendor_ramdisk exceeds 4 GiB".to_string())
            })?;
            let size = u32::try_from(frag.data.len()).map_err(|_| {
                AmgError::InvalidArgument("vendor_ramdisk fragment exceeds 4 GiB".to_string())
            })?;
            combined_ramdisk.extend_from_slice(&frag.data);

            if emit_table {
                let frag_name_bytes = frag.name.as_bytes();
                if frag_name_bytes.len() >= VENDOR_RAMDISK_NAME_SIZE {
                    return Err(AmgError::InvalidArgument(format!(
                        "vendor ramdisk fragment name '{}' exceeds {} bytes",
                        frag.name,
                        VENDOR_RAMDISK_NAME_SIZE - 1
                    )));
                }
                let mut entry = [0u8; VENDOR_RAMDISK_TABLE_ENTRY_SIZE];
                write_u32_le(&mut entry, 0, size);
                write_u32_le(&mut entry, 4, offset);
                write_u32_le(&mut entry, 8, frag.ramdisk_type.to_u32());
                entry[12..12 + frag_name_bytes.len()].copy_from_slice(frag_name_bytes);
                for (j, &val) in frag.board_id.iter().enumerate() {
                    write_u32_le(&mut entry, 44 + j * 4, val);
                }
                table_bytes.extend_from_slice(&entry);
            }
        }

        let header_size = if self.header_version == 4 {
            VENDOR_BOOT_V4_HEADER_SIZE
        } else {
            VENDOR_BOOT_V3_HEADER_SIZE
        };
        let ps = self.page_size as usize;
        let hdr_padded = page_align(header_size, ps);

        let mut hdr = vec![0u8; hdr_padded];
        hdr[0..8].copy_from_slice(VENDOR_BOOT_MAGIC);
        write_u32_le(&mut hdr, 8, self.header_version);
        write_u32_le(&mut hdr, 12, self.page_size);
        write_u32_le(&mut hdr, 16, self.kernel_addr);
        write_u32_le(&mut hdr, 20, self.ramdisk_addr);
        write_u32_le(&mut hdr, 24, combined_ramdisk.len() as u32);
        hdr[28..28 + cmd_bytes.len()].copy_from_slice(cmd_bytes);
        write_u32_le(&mut hdr, 2076, self.tags_addr);
        hdr[2080..2080 + name_bytes.len()].copy_from_slice(name_bytes);
        write_u32_le(&mut hdr, 2096, header_size as u32);
        write_u32_le(&mut hdr, 2100, self.dtb.len() as u32);
        write_u64_le(&mut hdr, 2104, self.dtb_addr);

        if self.header_version == 4 {
            write_u32_le(&mut hdr, 2112, table_bytes.len() as u32);
            write_u32_le(
                &mut hdr,
                2116,
                if emit_table {
                    self.ramdisks.len() as u32
                } else {
                    0
                },
            );
            write_u32_le(
                &mut hdr,
                2120,
                if emit_table {
                    VENDOR_RAMDISK_TABLE_ENTRY_SIZE as u32
                } else {
                    0
                },
            );
            write_u32_le(&mut hdr, 2124, self.bootconfig.len() as u32);
        }

        let mut out = hdr;
        append_aligned(&mut out, &combined_ramdisk, ps);
        append_aligned(&mut out, &self.dtb, ps);
        if self.header_version == 4 {
            append_aligned(&mut out, &table_bytes, ps);
            append_aligned(&mut out, &self.bootconfig, ps);
        }
        Ok(out)
    }

    /// Unpack this `vendor_boot.img` into `out_dir`.
    pub fn unpack_to(&self, source_name: &str, out_dir: &Path) -> Result<VendorBootManifest> {
        fs::create_dir_all(out_dir)?;

        let single_dir = self.ramdisks.len() == 1;
        let mut ramdisk_manifests = Vec::with_capacity(self.ramdisks.len());
        for (idx, frag) in self.ramdisks.iter().enumerate() {
            let rel_dir = if single_dir {
                "ramdisk".to_string()
            } else {
                sanitize_fragment_dir_name(idx, &frag.name, frag.ramdisk_type)
            };
            let rm = unpack_ramdisk(&frag.data, &out_dir.join(&rel_dir))?;
            ramdisk_manifests.push(VendorRamdiskFragmentManifest {
                dir: rel_dir,
                ramdisk_type: frag.ramdisk_type,
                name: frag.name.clone(),
                board_id: frag.board_id.to_vec(),
                ramdisk: rm,
            });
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
        if !self.bootconfig.is_empty() {
            fs::write(out_dir.join("bootconfig"), &self.bootconfig)?;
        }

        Ok(VendorBootManifest {
            source_name: source_name.to_string(),
            header_version: self.header_version,
            page_size: self.page_size,
            kernel_addr: self.kernel_addr,
            ramdisk_addr: self.ramdisk_addr,
            tags_addr: self.tags_addr,
            dtb_addr: self.dtb_addr,
            name: self.name.clone(),
            cmdline: self.cmdline.clone(),
            has_ramdisk_table: self.has_ramdisk_table,
            ramdisks: ramdisk_manifests,
            has_dtb: !self.dtb.is_empty(),
            dtb_entries,
            has_bootconfig: !self.bootconfig.is_empty(),
            avb: None,
            linked_vbmeta: None,
            samsung_trailer: None,
            original_size: self.original_size,
        })
    }

    /// Reconstruct a `VendorBootImage` from an unpacked directory and its `VendorBootManifest`.
    pub fn pack_from(dir: &Path, manifest: &VendorBootManifest) -> Result<Self> {
        let mut ramdisks = Vec::with_capacity(manifest.ramdisks.len());
        for frag in &manifest.ramdisks {
            let data = pack_ramdisk(&dir.join(&frag.dir), &frag.ramdisk)?;
            let mut board_id = [0u32; VENDOR_RAMDISK_BOARD_ID_LEN];
            for (dst, &src) in board_id.iter_mut().zip(frag.board_id.iter()) {
                *dst = src;
            }
            ramdisks.push(VendorRamdiskFragment {
                ramdisk_type: frag.ramdisk_type,
                name: frag.name.clone(),
                board_id,
                data,
            });
        }

        let dtb_path = dir.join("dtb");
        let dtb = if !manifest.dtb_entries.is_empty() {
            pack_dtb_blob(dir, &manifest.dtb_entries)?
        } else if manifest.has_dtb || dtb_path.exists() {
            fs::read(&dtb_path)?
        } else {
            Vec::new()
        };

        let bc_path = dir.join("bootconfig");
        let bootconfig = if manifest.has_bootconfig || bc_path.exists() {
            fs::read(&bc_path)?
        } else {
            Vec::new()
        };

        Ok(Self {
            header_version: manifest.header_version,
            page_size: manifest.page_size,
            kernel_addr: manifest.kernel_addr,
            ramdisk_addr: manifest.ramdisk_addr,
            tags_addr: manifest.tags_addr,
            dtb_addr: manifest.dtb_addr,
            name: manifest.name.clone(),
            cmdline: manifest.cmdline.clone(),
            ramdisks,
            has_ramdisk_table: manifest.has_ramdisk_table,
            dtb,
            bootconfig,
            original_size: manifest.original_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ramdisk::compress::compress;
    use crate::ramdisk::cpio::{write_cpio, CpioEntry, S_IFREG};
    use tempfile::TempDir;

    fn make_ramdisk(file_name: &str, content: &[u8], fmt: CompressionFormat) -> Vec<u8> {
        let entries = vec![CpioEntry {
            path: file_name.to_string(),
            ino: 1,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: content.to_vec(),
        }];
        compress(&write_cpio(&entries).unwrap(), fmt).unwrap()
    }

    #[test]
    fn vendor_boot_v3_roundtrip_with_2048_page_size() {
        // page_size = 2048 exercises multi-page header alignment (2112 bytes -> 2 pages = 4096).
        let v3 = VendorBootImage {
            header_version: 3,
            page_size: 2048,
            kernel_addr: 0x0000_8000,
            ramdisk_addr: 0x0100_0000,
            tags_addr: 0x0000_0100,
            dtb_addr: 0x01F0_0000,
            name: "pixel_v3".to_string(),
            cmdline: "androidboot.hardware=redfin".to_string(),
            ramdisks: vec![VendorRamdiskFragment {
                ramdisk_type: VendorRamdiskType::None,
                name: String::new(),
                board_id: [0u32; 16],
                data: make_ramdisk("fstab.redfin", b"/dev/block/by-name/vendor\n", CompressionFormat::Lz4Legacy),
            }],
            has_ramdisk_table: false,
            dtb: b"\xd0\x0d\xfe\xedDTB_V3".to_vec(),
            bootconfig: Vec::new(),
            original_size: 0,
        };

        let bytes = v3.to_bytes().unwrap();
        let parsed = VendorBootImage::parse(&bytes).unwrap();
        assert_eq!(parsed.header_version, 3);
        assert_eq!(parsed.page_size, 2048);
        assert_eq!(parsed.name, "pixel_v3");
        assert_eq!(parsed.cmdline, "androidboot.hardware=redfin");
        assert_eq!(parsed.ramdisks.len(), 1);
        assert_eq!(parsed.dtb, b"\xd0\x0d\xfe\xedDTB_V3");

        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let manifest = parsed.unpack_to("vendor_boot", &out_dir).unwrap();
        assert!(out_dir.join("ramdisk/fstab.redfin").exists());
        assert!(out_dir.join("dtb").exists());

        let repacked = VendorBootImage::pack_from(&out_dir, &manifest).unwrap();
        let reparsed = VendorBootImage::parse(&repacked.to_bytes().unwrap()).unwrap();
        assert_eq!(reparsed.ramdisks.len(), 1);
        assert_eq!(reparsed.dtb, v3.dtb);
    }

    #[test]
    fn vendor_boot_v4_multi_ramdisk_table_and_bootconfig_roundtrip() {
        let mut board_id_dlkm = [0u32; 16];
        board_id_dlkm[0] = 0x1234_5678;
        board_id_dlkm[1] = 0xABCD_0001;

        let v4 = VendorBootImage {
            header_version: 4,
            page_size: 4096,
            kernel_addr: 0x0000_8000,
            ramdisk_addr: 0x0100_0000,
            tags_addr: 0x0000_0100,
            dtb_addr: 0x01F0_0000,
            name: "gki_v4".to_string(),
            cmdline: "console=ttyS0".to_string(),
            ramdisks: vec![
                VendorRamdiskFragment {
                    ramdisk_type: VendorRamdiskType::Platform,
                    name: "platform".to_string(),
                    board_id: [0u32; 16],
                    data: make_ramdisk("first_stage_ramdisk/fstab", b"platform_fstab\n", CompressionFormat::Lz4Legacy),
                },
                VendorRamdiskFragment {
                    ramdisk_type: VendorRamdiskType::Dlkm,
                    name: "dlkm".to_string(),
                    board_id: board_id_dlkm,
                    data: make_ramdisk("lib/modules/foo.ko", b"FAKE_KO_BYTES", CompressionFormat::Gzip),
                },
            ],
            has_ramdisk_table: true,
            dtb: b"\xd0\x0d\xfe\xedDTB_V4".to_vec(),
            bootconfig: b"androidboot.hardware = \"panther\"\nandroidboot.selinux = \"permissive\"\n".to_vec(),
            original_size: 0,
        };

        let bytes = v4.to_bytes().unwrap();
        let parsed = VendorBootImage::parse(&bytes).unwrap();
        assert_eq!(parsed.header_version, 4);
        assert!(parsed.has_ramdisk_table);
        assert_eq!(parsed.ramdisks.len(), 2);
        assert_eq!(parsed.ramdisks[0].ramdisk_type, VendorRamdiskType::Platform);
        assert_eq!(parsed.ramdisks[0].name, "platform");
        assert_eq!(parsed.ramdisks[1].ramdisk_type, VendorRamdiskType::Dlkm);
        assert_eq!(parsed.ramdisks[1].name, "dlkm");
        assert_eq!(parsed.ramdisks[1].board_id, board_id_dlkm);
        assert_eq!(parsed.bootconfig, v4.bootconfig);

        // Unpack -> edit bootconfig & dlkm ramdisk -> pack -> re-parse
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let manifest = parsed.unpack_to("vendor_boot", &out_dir).unwrap();
        assert!(out_dir.join("ramdisk_00_platform/first_stage_ramdisk/fstab").exists());
        assert!(out_dir.join("ramdisk_01_dlkm/lib/modules/foo.ko").exists());
        assert!(out_dir.join("bootconfig").exists());

        fs::write(
            out_dir.join("bootconfig"),
            b"androidboot.hardware = \"panther\"\nandroidboot.debuggable = \"1\"\n",
        )
        .unwrap();
        fs::write(
            out_dir.join("ramdisk_01_dlkm/lib/modules/foo.ko"),
            b"PATCHED_KO_BYTES_LONGER",
        )
        .unwrap();

        let repacked = VendorBootImage::pack_from(&out_dir, &manifest).unwrap();
        let repacked_bytes = repacked.to_bytes().unwrap();
        let reparsed = VendorBootImage::parse(&repacked_bytes).unwrap();

        assert_eq!(reparsed.ramdisks.len(), 2);
        assert_eq!(reparsed.ramdisks[1].board_id, board_id_dlkm);
        assert_eq!(
            reparsed.bootconfig,
            b"androidboot.hardware = \"panther\"\nandroidboot.debuggable = \"1\"\n"
        );

        let info = reparsed.inspect_info();
        assert_eq!(info.image_type, "vendor_boot");
        assert_eq!(info.vendor_ramdisks.len(), 2);
        assert_eq!(info.vendor_ramdisks[0].compression, CompressionFormat::Lz4Legacy);
        assert_eq!(info.vendor_ramdisks[1].compression, CompressionFormat::Gzip);
    }
}
