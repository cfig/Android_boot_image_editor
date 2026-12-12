//! Android `/misc` partition image parser, inspector, and lossless repacker.
//!
//! Covers standard AOSP `/misc` regions:
//! - Offset `0x0000` (2048 B): `bootloader_message` (BCB: command, status, recovery, stage)
//! - Offset `0x0800` (32 B): AOSP `bootloader_control` (A/B slot metadata, magic `0x42414342`, CRC32)
//! - Offset `0x1000` (32 B): Legacy `MiscBootControl` (magic `00 41 42 42`)
//! - Offset `0x8000` (64 B): `misc_virtual_ab_message` (magic `B0 0A 74 56`)

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};

/// Minimum size of a valid Android `/misc` image (one 2 KiB `bootloader_message`).
pub const MISC_MIN_SIZE: usize = 2048;

/// Offset and magic of AOSP `bootloader_control` inside `bootloader_message_ab.slot_suffix`.
pub const BOOT_CTRL_OFFSET: usize = 2048;
pub const BOOT_CTRL_SIZE: usize = 32;
pub const BOOT_CTRL_MAGIC: [u8; 4] = [0x42, 0x43, 0x41, 0x42]; // 0x42414342 LE ("BCAB")

/// Offset and magic of legacy `MiscBootControl` (4 KiB vendor area).
pub const MISC_BOOT_CTRL_OFFSET: usize = 4096;
pub const MISC_BOOT_CTRL_SIZE: usize = 32;
pub const MISC_BOOT_CTRL_MAGIC: [u8; 4] = [0x00, 0x41, 0x42, 0x42];

/// Offset and magic of `misc_virtual_ab_message` (32 KiB system space).
pub const VIRTUAL_AB_OFFSET: usize = 32 * 1024;
pub const VIRTUAL_AB_SIZE: usize = 64;
pub const VIRTUAL_AB_MAGIC: [u8; 4] = [0xB0, 0x0A, 0x74, 0x56]; // 0x56740AB0 LE

const KNOWN_BCB_COMMANDS: &[&str] = &[
    "boot-recovery",
    "bootonce-bootloader",
    "boot-fastboot",
    "boot-quiescent",
    "boot-normal",
];

/// Standard 2 KiB `bootloader_message` (BCB) at offset 0 of `/misc`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootloaderMessage {
    pub command: String,
    pub status: String,
    pub recovery: String,
    pub stage: String,
}

/// Per-slot 2-byte metadata inside AOSP `bootloader_control` (offset 0x800).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootCtrlSlotMetadata {
    pub priority: u8,
    pub tries_remaining: u8,
    pub successful_boot: bool,
    pub verity_corrupted: bool,
    #[serde(default)]
    pub reserved: u8,
}

/// Standard AOSP 32-byte `bootloader_control` at offset `0x0800`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootloaderControl {
    pub slot_suffix: String,
    pub version: u8,
    pub nb_slot: u8,
    pub recovery_tries_remaining: u8,
    pub merge_status: u8,
    pub slot_info: Vec<BootCtrlSlotMetadata>,
    pub crc32_le: u32,
    pub crc32_valid: bool,
}

/// Per-slot 5-byte metadata inside legacy `MiscBootControl` (offset 0x1000).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiscSlotMetadata {
    pub priority: u8,
    pub tries_remaining: u8,
    pub successful_boot: u8,
    pub verity_corrupted: u8,
    pub reserved: u8,
}

/// Legacy 32-byte `MiscBootControl` at offset `0x1000`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiscBootControl {
    pub version: u8,
    pub recovery_tries_remaining: u8,
    pub slot_info: Vec<MiscSlotMetadata>,
}

/// 64-byte `misc_virtual_ab_message` at offset `0x8000`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualAbMessage {
    pub version: u8,
    pub merge_status: u8,
    pub merge_status_name: String,
    pub source_slot: u8,
}

impl VirtualAbMessage {
    pub fn merge_status_str(status: u8) -> &'static str {
        match status {
            0 => "NONE",
            1 => "UNKNOWN",
            2 => "SNAPSHOTTED",
            3 => "MERGING",
            4 => "CANCELLED",
            _ => "INVALID",
        }
    }
}

/// Parsed Android `/misc` partition image.
#[derive(Debug, Clone)]
pub struct MiscImage {
    pub raw: Vec<u8>,
    pub bcb: BootloaderMessage,
    pub bootloader_control: Option<BootloaderControl>,
    pub misc_boot_control: Option<MiscBootControl>,
    pub virtual_ab: Option<VirtualAbMessage>,
}

/// JSON manifest written to `amg.json` when unpacking `misc.img`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiscManifest {
    pub source_name: String,
    pub original_size: usize,
    pub base_file: String,
    pub bcb: BootloaderMessage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootloader_control: Option<BootloaderControl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub misc_boot_control: Option<MiscBootControl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ab: Option<VirtualAbMessage>,
}

/// Structured summary returned by `amg inspect <misc.img>`.
#[derive(Debug, Clone, Serialize)]
pub struct MiscInspectInfo {
    pub format: String,
    pub size: usize,
    pub bcb: BootloaderMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootloader_control: Option<BootloaderControl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub misc_boot_control: Option<MiscBootControl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_ab: Option<VirtualAbMessage>,
}

/// Check if raw bytes contain recognizable `/misc` structures (independent of filename).
pub fn has_misc_magic(data: &[u8]) -> bool {
    if data.len() < MISC_MIN_SIZE {
        return false;
    }
    if data.len() >= BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE
        && data[BOOT_CTRL_OFFSET + 4..BOOT_CTRL_OFFSET + 8] == BOOT_CTRL_MAGIC
    {
        return true;
    }
    if data.len() >= MISC_BOOT_CTRL_OFFSET + MISC_BOOT_CTRL_SIZE
        && data[MISC_BOOT_CTRL_OFFSET..MISC_BOOT_CTRL_OFFSET + 4] == MISC_BOOT_CTRL_MAGIC
    {
        return true;
    }
    if data.len() >= VIRTUAL_AB_OFFSET + VIRTUAL_AB_SIZE
        && data[VIRTUAL_AB_OFFSET + 1..VIRTUAL_AB_OFFSET + 5] == VIRTUAL_AB_MAGIC
    {
        return true;
    }
    let cmd = read_c_string(&data[0..32]);
    KNOWN_BCB_COMMANDS.contains(&cmd.as_str())
}

/// Named BCB preset entry written to `misc_samples.json` during `amg unpack misc.img`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiscBcbSample {
    pub name: String,
    pub bcb: BootloaderMessage,
}

impl BootloaderMessage {
    /// Common Android BCB presets for quick copy-paste into `amg.json`.
    pub fn samples() -> Vec<MiscBcbSample> {
        let mk = |name: &str, command: &str, recovery: &str| MiscBcbSample {
            name: name.to_string(),
            bcb: BootloaderMessage {
                command: command.to_string(),
                status: String::new(),
                recovery: recovery.to_string(),
                stage: String::new(),
            },
        };
        vec![
            mk("reboot_bootloader", "bootonce-bootloader", ""),
            mk("reboot_fastboot", "boot-fastboot", ""),
            mk(
                "reboot_fastboot_recovery",
                "boot-recovery",
                "recovery\n--fastboot\n",
            ),
            mk("reboot_quiescent", "boot-quiescent", ""),
            mk("reboot_recovery", "boot-recovery", "recovery\n"),
            mk(
                "reboot_ota",
                "boot-recovery",
                "recovery\n--update_package=/cache/update.zip\n--security\n",
            ),
            mk(
                "reboot_wipe_data",
                "boot-recovery",
                "recovery\n--wipe_data\n--reason=convert_fbe\n--locale=en_US\n",
            ),
            mk(
                "reboot_wipe_ab",
                "boot-recovery",
                "recovery\n--wipe_ab\n--wipe_package_size=1024\n--locale=en_US\n",
            ),
            mk(
                "reboot_rescue_party",
                "boot-recovery",
                "recovery\n--prompt_and_wipe_data\n--reason=RescueParty\n--locale=en_US\n",
            ),
        ]
    }
}

impl MiscImage {
    /// Parse a `/misc` partition image from raw bytes.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < MISC_MIN_SIZE {
            return Err(AmgError::InvalidImage(format!(
                "misc image too small: {} bytes (need at least {MISC_MIN_SIZE})",
                data.len()
            )));
        }

        let bcb = BootloaderMessage {
            command: read_c_string(&data[0..32]),
            status: read_c_string(&data[32..64]),
            recovery: read_c_string(&data[64..832]),
            stage: read_c_string(&data[832..864]),
        };

        let bootloader_control = parse_bootloader_control(data);
        let misc_boot_control = parse_misc_boot_control(data);
        let virtual_ab = parse_virtual_ab(data);

        Ok(Self {
            raw: data.to_vec(),
            bcb,
            bootloader_control,
            misc_boot_control,
            virtual_ab,
        })
    }

    pub fn inspect_info(&self) -> MiscInspectInfo {
        MiscInspectInfo {
            format: "misc".to_string(),
            size: self.raw.len(),
            bcb: self.bcb.clone(),
            bootloader_control: self.bootloader_control.clone(),
            misc_boot_control: self.misc_boot_control.clone(),
            virtual_ab: self.virtual_ab.clone(),
        }
    }

    /// Unpack `misc.img` into `out_dir`, writing `misc.bin` (raw base for lossless roundtrip),
    /// `misc_samples.json` (common BCB presets), and returning `MiscManifest` for `amg.json`.
    pub fn unpack_to(&self, source_name: &str, out_dir: &Path) -> Result<MiscManifest> {
        fs::create_dir_all(out_dir)?;
        let base_file = "misc.bin".to_string();
        fs::write(out_dir.join(&base_file), &self.raw)?;

        let samples_json = serde_json::to_string_pretty(&BootloaderMessage::samples())
            .map_err(|e| AmgError::InvalidImage(format!("failed to serialize misc samples: {e}")))?;
        fs::write(out_dir.join("misc_samples.json"), samples_json)?;

        Ok(MiscManifest {
            source_name: source_name.to_string(),
            original_size: self.raw.len(),
            base_file,
            bcb: self.bcb.clone(),
            bootloader_control: self.bootloader_control.clone(),
            misc_boot_control: self.misc_boot_control.clone(),
            virtual_ab: self.virtual_ab.clone(),
        })
    }

    /// Repack `misc.img` from `dir` and `manifest`, preserving all untouched regions
    /// from `misc.bin` and applying any edits made to `amg.json`.
    pub fn pack_from(dir: &Path, manifest: &MiscManifest) -> Result<Vec<u8>> {
        let base_path = dir.join(&manifest.base_file);
        let mut buf = if base_path.is_file() {
            fs::read(&base_path)?
        } else {
            vec![0u8; manifest.original_size.max(MISC_MIN_SIZE)]
        };

        if buf.len() < MISC_MIN_SIZE {
            buf.resize(MISC_MIN_SIZE, 0);
        }

        // Overlay BCB fields (only overwrite a field if its decoded string changed, so any
        // non-zero trailing bytes after NUL in an unmodified field remain 100% lossless).
        overlay_c_string(&mut buf[0..32], &manifest.bcb.command)?;
        overlay_c_string(&mut buf[32..64], &manifest.bcb.status)?;
        overlay_c_string(&mut buf[64..832], &manifest.bcb.recovery)?;
        overlay_c_string(&mut buf[832..864], &manifest.bcb.stage)?;

        // Overlay AOSP bootloader_control if present.
        if let Some(bc) = &manifest.bootloader_control {
            if buf.len() < BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE {
                buf.resize(BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE, 0);
            }
            let current = parse_bootloader_control(&buf);
            if current.as_ref() != Some(bc) {
                write_bootloader_control(&mut buf[BOOT_CTRL_OFFSET..BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE], bc)?;
            }
        }

        // Overlay legacy MiscBootControl if present.
        if let Some(mbc) = &manifest.misc_boot_control {
            if buf.len() < MISC_BOOT_CTRL_OFFSET + MISC_BOOT_CTRL_SIZE {
                buf.resize(MISC_BOOT_CTRL_OFFSET + MISC_BOOT_CTRL_SIZE, 0);
            }
            let current = parse_misc_boot_control(&buf);
            if current.as_ref() != Some(mbc) {
                write_misc_boot_control(
                    &mut buf[MISC_BOOT_CTRL_OFFSET..MISC_BOOT_CTRL_OFFSET + MISC_BOOT_CTRL_SIZE],
                    mbc,
                );
            }
        }

        // Overlay VirtualABMessage if present.
        if let Some(vab) = &manifest.virtual_ab {
            if buf.len() < VIRTUAL_AB_OFFSET + VIRTUAL_AB_SIZE {
                buf.resize(VIRTUAL_AB_OFFSET + VIRTUAL_AB_SIZE, 0);
            }
            let current = parse_virtual_ab(&buf);
            if current.as_ref() != Some(vab) {
                buf[VIRTUAL_AB_OFFSET] = vab.version;
                buf[VIRTUAL_AB_OFFSET + 1..VIRTUAL_AB_OFFSET + 5].copy_from_slice(&VIRTUAL_AB_MAGIC);
                buf[VIRTUAL_AB_OFFSET + 5] = vab.merge_status;
                buf[VIRTUAL_AB_OFFSET + 6] = vab.source_slot;
            }
        }

        Ok(buf)
    }
}

fn read_c_string(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn overlay_c_string(slot: &mut [u8], new_val: &str) -> Result<()> {
    if read_c_string(slot) == new_val {
        return Ok(());
    }
    let bytes = new_val.as_bytes();
    if bytes.len() >= slot.len() {
        return Err(AmgError::InvalidArgument(format!(
            "misc BCB string too long ({} bytes, max {})",
            bytes.len(),
            slot.len() - 1
        )));
    }
    slot.fill(0);
    slot[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn parse_bootloader_control(data: &[u8]) -> Option<BootloaderControl> {
    if data.len() < BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE {
        return None;
    }
    let blk = &data[BOOT_CTRL_OFFSET..BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE];
    if blk[4..8] != BOOT_CTRL_MAGIC {
        return None;
    }
    let slot_suffix = read_c_string(&blk[0..4]);
    let version = blk[8];
    let flags_lo = blk[9];
    let flags_hi = blk[10];
    let nb_slot = flags_lo & 0x07;
    let recovery_tries_remaining = (flags_lo >> 3) & 0x07;
    let merge_status = ((flags_lo >> 6) & 0x03) | ((flags_hi & 0x01) << 2);

    let mut slot_info = Vec::with_capacity(4);
    for i in 0..4 {
        let b0 = blk[12 + i * 2];
        let b1 = blk[12 + i * 2 + 1];
        slot_info.push(BootCtrlSlotMetadata {
            priority: b0 & 0x0F,
            tries_remaining: (b0 >> 4) & 0x07,
            successful_boot: (b0 & 0x80) != 0,
            verity_corrupted: (b1 & 0x01) != 0,
            reserved: (b1 >> 1) & 0x7F,
        });
    }

    let crc32_le = u32::from_le_bytes(blk[28..32].try_into().unwrap());
    let computed = crc32_ieee(&blk[0..28]);

    Some(BootloaderControl {
        slot_suffix,
        version,
        nb_slot,
        recovery_tries_remaining,
        merge_status,
        slot_info,
        crc32_le,
        crc32_valid: crc32_le == computed,
    })
}

fn write_bootloader_control(blk: &mut [u8], bc: &BootloaderControl) -> Result<()> {
    let suffix_bytes = bc.slot_suffix.as_bytes();
    if suffix_bytes.len() > 4 {
        return Err(AmgError::InvalidArgument(
            "bootloader_control slot_suffix exceeds 4 bytes".to_string(),
        ));
    }
    blk[0..4].fill(0);
    blk[..suffix_bytes.len()].copy_from_slice(suffix_bytes);
    blk[4..8].copy_from_slice(&BOOT_CTRL_MAGIC);
    blk[8] = bc.version;
    blk[9] = (bc.nb_slot & 0x07)
        | ((bc.recovery_tries_remaining & 0x07) << 3)
        | ((bc.merge_status & 0x03) << 6);
    blk[10] = (blk[10] & !0x01) | ((bc.merge_status >> 2) & 0x01);

    for (i, slot) in bc.slot_info.iter().take(4).enumerate() {
        blk[12 + i * 2] = (slot.priority & 0x0F)
            | ((slot.tries_remaining & 0x07) << 4)
            | (if slot.successful_boot { 0x80 } else { 0 });
        blk[12 + i * 2 + 1] =
            (if slot.verity_corrupted { 0x01 } else { 0 }) | ((slot.reserved & 0x7F) << 1);
    }

    let crc = crc32_ieee(&blk[0..28]);
    blk[28..32].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

fn parse_misc_boot_control(data: &[u8]) -> Option<MiscBootControl> {
    if data.len() < MISC_BOOT_CTRL_OFFSET + MISC_BOOT_CTRL_SIZE {
        return None;
    }
    let blk = &data[MISC_BOOT_CTRL_OFFSET..MISC_BOOT_CTRL_OFFSET + MISC_BOOT_CTRL_SIZE];
    if blk[0..4] != MISC_BOOT_CTRL_MAGIC {
        return None;
    }
    let mut slot_info = Vec::with_capacity(2);
    for i in 0..2 {
        let base = 6 + i * 5;
        slot_info.push(MiscSlotMetadata {
            priority: blk[base],
            tries_remaining: blk[base + 1],
            successful_boot: blk[base + 2],
            verity_corrupted: blk[base + 3],
            reserved: blk[base + 4],
        });
    }
    Some(MiscBootControl {
        version: blk[4],
        recovery_tries_remaining: blk[5],
        slot_info,
    })
}

fn write_misc_boot_control(blk: &mut [u8], mbc: &MiscBootControl) {
    blk[0..4].copy_from_slice(&MISC_BOOT_CTRL_MAGIC);
    blk[4] = mbc.version;
    blk[5] = mbc.recovery_tries_remaining;
    for (i, slot) in mbc.slot_info.iter().take(2).enumerate() {
        let base = 6 + i * 5;
        blk[base] = slot.priority;
        blk[base + 1] = slot.tries_remaining;
        blk[base + 2] = slot.successful_boot;
        blk[base + 3] = slot.verity_corrupted;
        blk[base + 4] = slot.reserved;
    }
}

fn parse_virtual_ab(data: &[u8]) -> Option<VirtualAbMessage> {
    if data.len() < VIRTUAL_AB_OFFSET + VIRTUAL_AB_SIZE {
        return None;
    }
    let blk = &data[VIRTUAL_AB_OFFSET..VIRTUAL_AB_OFFSET + VIRTUAL_AB_SIZE];
    if blk[1..5] != VIRTUAL_AB_MAGIC {
        return None;
    }
    let merge_status = blk[5];
    Some(VirtualAbMessage {
        version: blk[0],
        merge_status,
        merge_status_name: VirtualAbMessage::merge_status_str(merge_status).to_string(),
        source_slot: blk[6],
    })
}

/// Standard IEEE 802.3 CRC-32 (little-endian polynomial `0xEDB88320`) used by AOSP `bootloader_control`.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn build_sample_misc() -> Vec<u8> {
        let mut buf = vec![0u8; 64 * 1024];

        // BCB at offset 0
        buf[0..13].copy_from_slice(b"boot-recovery");
        buf[64..86].copy_from_slice(b"recovery\n--wipe_data\n\0");
        buf[832..835].copy_from_slice(b"1/3");

        // AOSP bootloader_control at offset 0x800
        let bc = BootloaderControl {
            slot_suffix: "_a".to_string(),
            version: 1,
            nb_slot: 2,
            recovery_tries_remaining: 3,
            merge_status: 0,
            slot_info: vec![
                BootCtrlSlotMetadata {
                    priority: 15,
                    tries_remaining: 6,
                    successful_boot: true,
                    verity_corrupted: false,
                    reserved: 0,
                },
                BootCtrlSlotMetadata {
                    priority: 14,
                    tries_remaining: 7,
                    successful_boot: false,
                    verity_corrupted: false,
                    reserved: 0,
                },
                BootCtrlSlotMetadata::default(),
                BootCtrlSlotMetadata::default(),
            ],
            crc32_le: 0,
            crc32_valid: true,
        };
        write_bootloader_control(&mut buf[BOOT_CTRL_OFFSET..BOOT_CTRL_OFFSET + BOOT_CTRL_SIZE], &bc)
            .unwrap();

        // VirtualAB at offset 0x8000
        buf[VIRTUAL_AB_OFFSET] = 2;
        buf[VIRTUAL_AB_OFFSET + 1..VIRTUAL_AB_OFFSET + 5].copy_from_slice(&VIRTUAL_AB_MAGIC);
        buf[VIRTUAL_AB_OFFSET + 5] = 2; // SNAPSHOTTED
        buf[VIRTUAL_AB_OFFSET + 6] = 0;

        // Vendor-specific bytes in untouched region to verify lossless preservation
        buf[12 * 1024..12 * 1024 + 8].copy_from_slice(b"VENDDATA");
        buf
    }

    #[test]
    fn misc_parse_unpack_edit_and_zero_diff_repack() {
        let orig = build_sample_misc();
        assert!(has_misc_magic(&orig));

        let parsed = MiscImage::parse(&orig).unwrap();
        assert_eq!(parsed.bcb.command, "boot-recovery");
        assert_eq!(parsed.bcb.recovery, "recovery\n--wipe_data\n");
        assert_eq!(parsed.bcb.stage, "1/3");

        let bc = parsed.bootloader_control.as_ref().unwrap();
        assert_eq!(bc.slot_suffix, "_a");
        assert_eq!(bc.nb_slot, 2);
        assert!(bc.crc32_valid);
        assert_eq!(bc.slot_info[0].priority, 15);
        assert!(bc.slot_info[0].successful_boot);

        let vab = parsed.virtual_ab.as_ref().unwrap();
        assert_eq!(vab.merge_status_name, "SNAPSHOTTED");

        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let manifest = parsed.unpack_to("misc.img", &out_dir).unwrap();

        // Unmodified repack must be 0-byte diff.
        let repacked = MiscImage::pack_from(&out_dir, &manifest).unwrap();
        assert_eq!(repacked, orig);

        // Edit command and bootloader_control slot_suffix, then repack.
        let mut edited = manifest.clone();
        edited.bcb.command = "bootonce-bootloader".to_string();
        edited.bootloader_control.as_mut().unwrap().slot_suffix = "_b".to_string();
        let edited_bytes = MiscImage::pack_from(&out_dir, &edited).unwrap();
        let reparsed = MiscImage::parse(&edited_bytes).unwrap();
        assert_eq!(reparsed.bcb.command, "bootonce-bootloader");
        assert_eq!(
            reparsed.bootloader_control.as_ref().unwrap().slot_suffix,
            "_b"
        );
        assert!(reparsed.bootloader_control.as_ref().unwrap().crc32_valid);
        assert_eq!(&edited_bytes[12 * 1024..12 * 1024 + 8], b"VENDDATA");
    }
}
