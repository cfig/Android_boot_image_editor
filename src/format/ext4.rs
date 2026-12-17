//! Read-only Android ext4 filesystem image detection and superblock/AVB inspection.
//!
//! Full ext4 unpack/repack (including AVB dm-verity hashtree and FEC regeneration) is
//! planned for Phase 3; this module enables `amg inspect` to recognize raw ext4 partition
//! images (such as `system_dlkm.img` / `vendor_dlkm.img`) and report their superblock and
//! AVB footer metadata cleanly.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;

use crate::error::{AmgError, Result};
use crate::format::avb::{
    inspect_avb_footer, inspect_avb_footer_from_vbmeta, AvbDescriptor, AvbFooter,
    AvbFooterInspectInfo, VbmetaImage, AVB_FOOTER_SIZE, AVB_MAGIC,
};
use crate::format::boot::BOOT_MAGIC;
use crate::format::dtb::FDT_MAGIC;
use crate::format::dtbo::DTBO_MAGIC;
use crate::format::payload::PAYLOAD_MAGIC;
use crate::format::sparse::SPARSE_MAGIC;
use crate::format::vendor_boot::VENDOR_BOOT_MAGIC;

/// Byte offset of the primary ext2/ext3/ext4 superblock.
pub const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
/// Standard ext4 superblock length.
pub const EXT4_SUPERBLOCK_SIZE: usize = 1024;
/// Little-endian ext2/ext3/ext4 superblock magic (`0xEF53` at offset `1024 + 0x38`).
pub const EXT4_MAGIC: [u8; 2] = [0x53, 0xEF];
/// `EXT4_FEATURE_INCOMPAT_64BIT` flag in `s_feature_incompat` (offset `0x60`).
const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
/// Sanity upper bound for reading an embedded AVB vbmeta struct from an ext4 image.
const MAX_VBMETA_READ_SIZE: u64 = 16 * 1024 * 1024;

/// Check whether `data` starts with a valid ext2/ext3/ext4 superblock at offset 1024.
pub fn has_ext4_magic(data: &[u8]) -> bool {
    if data.len() < EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE {
        return false;
    }
    let sb = &data[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];
    if sb[0x38..0x3A] != EXT4_MAGIC {
        return false;
    }
    let log_block_size = u32::from_le_bytes(sb[0x18..0x1C].try_into().unwrap());
    let blocks_lo = u32::from_le_bytes(sb[0x04..0x08].try_into().unwrap());
    // Valid ext4 block sizes are 1 KiB..=64 KiB (log_block_size in 0..=6).
    log_block_size <= 6 && blocks_lo > 0
}

fn has_higher_priority_magic(head: &[u8]) -> bool {
    head.starts_with(BOOT_MAGIC)
        || head.starts_with(VENDOR_BOOT_MAGIC)
        || head.starts_with(AVB_MAGIC)
        || head.starts_with(&DTBO_MAGIC)
        || head.starts_with(&FDT_MAGIC)
        || head.starts_with(&PAYLOAD_MAGIC)
        || head.starts_with(&SPARSE_MAGIC)
}

/// Streaming check for whether `path` is a raw ext2/ext3/ext4 image without reading the whole file.
/// Rejects images whose leading bytes match higher-priority Android formats (matching
/// `detect_image_kind_with_path` precedence).
pub fn is_ext4_file(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    if file.metadata()?.len() < (EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE) as u64 {
        return Ok(false);
    }
    let mut head = [0u8; EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];
    file.read_exact(&mut head)?;
    if has_higher_priority_magic(&head) {
        return Ok(false);
    }
    Ok(has_ext4_magic(&head))
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn format_uuid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Read-only inspection report for raw ext4 partition images (`amg inspect [--json]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ext4InspectInfo {
    pub image_type: &'static str,
    pub file_size: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub volume_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_mounted: String,
    pub uuid: String,
    pub block_size: u32,
    pub blocks_count: u64,
    pub free_blocks_count: u64,
    pub inodes_count: u32,
    pub free_inodes_count: u32,
    pub filesystem_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterInspectInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashtree_root_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashtree_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fec_size: Option<u64>,
}

fn build_ext4_inspect_info(
    sb: &[u8],
    file_size: u64,
    avb: Option<AvbFooterInspectInfo>,
    hashtree_root_digest: Option<String>,
    hashtree_size: Option<u64>,
    fec_size: Option<u64>,
) -> Ext4InspectInfo {
    let inodes_count = read_u32_le(sb, 0x00);
    let blocks_lo = read_u32_le(sb, 0x04);
    let free_blocks_lo = read_u32_le(sb, 0x0C);
    let free_inodes_count = read_u32_le(sb, 0x10);
    let log_block_size = read_u32_le(sb, 0x18);
    let feature_incompat = read_u32_le(sb, 0x60);

    let (blocks_count, free_blocks_count) = if feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT != 0 {
        let blocks_hi = read_u32_le(sb, 0x150);
        let free_blocks_hi = read_u32_le(sb, 0x158);
        (
            u64::from(blocks_lo) | (u64::from(blocks_hi) << 32),
            u64::from(free_blocks_lo) | (u64::from(free_blocks_hi) << 32),
        )
    } else {
        (u64::from(blocks_lo), u64::from(free_blocks_lo))
    };

    let block_size = 1024u32 << log_block_size;
    let filesystem_size = blocks_count.saturating_mul(u64::from(block_size));
    let uuid = format_uuid(&sb[0x68..0x78]);
    let volume_name = read_cstr(&sb[0x78..0x88]);
    let last_mounted = read_cstr(&sb[0x88..0xC8]);

    Ext4InspectInfo {
        image_type: "ext4",
        file_size,
        volume_name,
        last_mounted,
        uuid,
        block_size,
        blocks_count,
        free_blocks_count,
        inodes_count,
        free_inodes_count,
        filesystem_size,
        avb,
        hashtree_root_digest,
        hashtree_size,
        fec_size,
    }
}

fn hashtree_from_vbmeta(vb: &VbmetaImage) -> (Option<String>, Option<u64>, Option<u64>) {
    for desc in &vb.descriptors {
        if let AvbDescriptor::Hashtree(ht) = desc {
            return (
                Some(hex::encode(&ht.root_digest)),
                Some(ht.tree_size),
                Some(ht.fec_size),
            );
        }
    }
    (None, None, None)
}

/// Streaming inspection of an ext4 image file: reads only the 2 KiB header and optional
/// trailing AVB footer + vbmeta struct, avoiding loading multi-GB images into RAM.
pub fn inspect_ext4_file(path: &Path) -> Result<Ext4InspectInfo> {
    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();
    if file_size < (EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE) as u64 {
        return Err(AmgError::InvalidImage(
            "not a valid ext4 filesystem image".to_string(),
        ));
    }

    let mut head = [0u8; EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];
    file.read_exact(&mut head)?;
    if !has_ext4_magic(&head) {
        return Err(AmgError::InvalidImage(
            "not a valid ext4 filesystem image".to_string(),
        ));
    }
    let sb = &head[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];

    let mut avb = None;
    let mut hashtree = (None, None, None);

    if file_size >= AVB_FOOTER_SIZE as u64 {
        let mut footer_buf = [0u8; AVB_FOOTER_SIZE];
        file.seek(SeekFrom::Start(file_size - AVB_FOOTER_SIZE as u64))?;
        file.read_exact(&mut footer_buf)?;
        if let Some(footer_res) = AvbFooter::parse_from_tail_bytes(&footer_buf, file_size) {
            let footer = footer_res?;
            if footer.vbmeta_size > MAX_VBMETA_READ_SIZE {
                return Err(AmgError::Avb(format!(
                    "AVB vbmeta size {} exceeds safety limit",
                    footer.vbmeta_size
                )));
            }
            let mut vb_bytes = vec![0u8; footer.vbmeta_size as usize];
            file.seek(SeekFrom::Start(footer.vbmeta_offset))?;
            file.read_exact(&mut vb_bytes)?;
            let vb = VbmetaImage::parse(&vb_bytes)?;
            hashtree = hashtree_from_vbmeta(&vb);
            avb = Some(inspect_avb_footer_from_vbmeta(&footer, &vb));
        }
    }

    Ok(build_ext4_inspect_info(
        sb, file_size, avb, hashtree.0, hashtree.1, hashtree.2,
    ))
}

/// Parse ext4 superblock and optional trailing AVB footer from raw image bytes.
pub fn inspect_ext4_bytes(data: &[u8]) -> Result<Ext4InspectInfo> {
    if !has_ext4_magic(data) {
        return Err(AmgError::InvalidImage(
            "not a valid ext4 filesystem image".to_string(),
        ));
    }
    let sb = &data[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];
    let avb = inspect_avb_footer(data)?;
    let (hashtree_root_digest, hashtree_size, fec_size) = extract_hashtree_summary(data);
    Ok(build_ext4_inspect_info(
        sb,
        data.len() as u64,
        avb,
        hashtree_root_digest,
        hashtree_size,
        fec_size,
    ))
}

fn extract_hashtree_summary(data: &[u8]) -> (Option<String>, Option<u64>, Option<u64>) {
    let Some(Ok(footer)) = AvbFooter::parse_from_image(data) else {
        return (None, None, None);
    };
    let start = footer.vbmeta_offset as usize;
    let end = start.saturating_add(footer.vbmeta_size as usize);
    if end > data.len() {
        return (None, None, None);
    }
    let Ok(vb) = VbmetaImage::parse(&data[start..end]) else {
        return (None, None, None);
    };
    hashtree_from_vbmeta(&vb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/189:
    /// Verify raw ext4 superblock detection and streaming/in-memory metadata extraction.
    #[test]
    fn issue_189_ext4_detect_and_inspect_superblock() {
        let mut img = vec![0u8; 4096];
        let sb = &mut img[EXT4_SUPERBLOCK_OFFSET..EXT4_SUPERBLOCK_OFFSET + EXT4_SUPERBLOCK_SIZE];
        sb[0x00..0x04].copy_from_slice(&128u32.to_le_bytes()); // inodes_count
        sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes()); // blocks_count
        sb[0x0C..0x10].copy_from_slice(&10u32.to_le_bytes()); // free_blocks_count
        sb[0x10..0x14].copy_from_slice(&100u32.to_le_bytes()); // free_inodes_count
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // log_block_size -> 4096
        sb[0x38..0x3A].copy_from_slice(&EXT4_MAGIC);
        sb[0x78..0x83].copy_from_slice(b"system_dlkm");
        sb[0x88..0x94].copy_from_slice(b"/system_dlkm");

        assert!(has_ext4_magic(&img));
        let info = inspect_ext4_bytes(&img).unwrap();
        assert_eq!(info.image_type, "ext4");
        assert_eq!(info.block_size, 4096);
        assert_eq!(info.blocks_count, 64);
        assert_eq!(info.filesystem_size, 64 * 4096);
        assert_eq!(info.volume_name, "system_dlkm");
        assert_eq!(info.last_mounted, "/system_dlkm");
        assert!(info.avb.is_none());

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("system_dlkm.img");
        fs::write(&path, &img).unwrap();
        assert!(is_ext4_file(&path).unwrap());
        let file_info = inspect_ext4_file(&path).unwrap();
        assert_eq!(file_info, info);

        // Higher-priority leading magic (e.g. ANDROID! boot header) must not be misidentified as ext4
        let mut boot_like = img.clone();
        boot_like[0..8].copy_from_slice(BOOT_MAGIC);
        let boot_path = tmp.path().join("boot.img");
        fs::write(&boot_path, &boot_like).unwrap();
        assert!(!is_ext4_file(&boot_path).unwrap());
    }
}
