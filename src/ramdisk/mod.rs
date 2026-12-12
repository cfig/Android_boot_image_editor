//! Pure-Rust compression and CPIO (`newc`) ramdisk engine.
#![allow(dead_code)]

pub mod compress;
pub mod cpio;

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ramdisk::compress::{compress, decompress, CompressionFormat};
use crate::ramdisk::cpio::{
    collect_entries_with_breaks, extract_entries_with_raw, parse_cpio_archive,
    write_cpio_with_options, CpioEntryMeta, CpioTrailerBreak, CpioWriteOptions,
};

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Metadata describing an unpacked ramdisk (stored in `amg.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamdiskManifest {
    pub compression: CompressionFormat,
    #[serde(default, skip_serializing_if = "is_false")]
    pub uppercase_hex: bool,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub pad_block_size: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub trailing_nul_bytes: usize,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub trailer_ino: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub trailer_mode: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trailer_breaks: Vec<CpioTrailerBreak>,
    pub entries: Vec<CpioEntryMeta>,
}

/// Decompress and extract a ramdisk payload into `out_dir`, returning its `RamdiskManifest`.
pub fn unpack_ramdisk(compressed_data: &[u8], out_dir: &Path) -> Result<RamdiskManifest> {
    let (compression, raw_cpio) = decompress(compressed_data)?;
    let parsed = parse_cpio_archive(&raw_cpio)?;
    let entry_metas = extract_entries_with_raw(&parsed.entries, &parsed.raw_paths, out_dir)?;
    Ok(RamdiskManifest {
        compression,
        uppercase_hex: parsed.options.uppercase_hex,
        pad_block_size: parsed.options.pad_block_size,
        trailing_nul_bytes: parsed.options.trailing_nul_bytes,
        trailer_ino: parsed.options.trailer_ino,
        trailer_mode: parsed.options.trailer_mode,
        trailer_breaks: parsed.options.trailer_breaks,
        entries: entry_metas,
    })
}

/// Repack `ramdisk_dir` using `manifest` (preserving permissions/symlinks/device nodes
/// and exact CPIO wire layout) and re-compress using `manifest.compression`.
pub fn pack_ramdisk(ramdisk_dir: &Path, manifest: &RamdiskManifest) -> Result<Vec<u8>> {
    let (entries, adjusted_breaks) =
        collect_entries_with_breaks(ramdisk_dir, &manifest.entries, &manifest.trailer_breaks)?;
    let options = CpioWriteOptions {
        uppercase_hex: manifest.uppercase_hex,
        pad_block_size: manifest.pad_block_size,
        trailing_nul_bytes: manifest.trailing_nul_bytes,
        trailer_ino: manifest.trailer_ino,
        trailer_mode: manifest.trailer_mode,
        trailer_breaks: adjusted_breaks,
    };
    let raw_cpio = write_cpio_with_options(&entries, &options)?;
    compress(&raw_cpio, manifest.compression)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ramdisk::cpio::{parse_cpio, write_cpio, CpioEntry, S_IFCHR, S_IFDIR, S_IFLNK, S_IFREG};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn full_ramdisk_unpack_and_repack_all_compressions() {
        let base_entries = vec![
            CpioEntry {
                path: "etc".to_string(),
                ino: 10,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                nlink: 2,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
            CpioEntry {
                path: "etc/fstab".to_string(),
                ino: 11,
                mode: S_IFREG | 0o640,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"/dev/block/boot /boot emmc defaults defaults\n".to_vec(),
            },
            CpioEntry {
                path: "init".to_string(),
                ino: 12,
                mode: S_IFLNK | 0o777,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"/system/bin/init".to_vec(),
            },
        ];

        let raw_cpio = write_cpio(&base_entries).unwrap();

        for fmt in [
            CompressionFormat::Raw,
            CompressionFormat::Gzip,
            CompressionFormat::Lz4,
            CompressionFormat::Lz4Legacy,
            CompressionFormat::Xz,
            CompressionFormat::Zstd,
        ] {
            let compressed = compress(&raw_cpio, fmt).unwrap();

            let tmp = TempDir::new().unwrap();
            let dir = tmp.path().join("ramdisk");
            let manifest = unpack_ramdisk(&compressed, &dir).unwrap();
            assert_eq!(manifest.compression, fmt);
            assert_eq!(
                fs::read_to_string(dir.join("etc/fstab")).unwrap(),
                "/dev/block/boot /boot emmc defaults defaults\n"
            );

            // Roundtrip JSON serialization of manifest (as amg.json will do in Step 1.3).
            let json = serde_json::to_string_pretty(&manifest).unwrap();
            let manifest_reloaded: RamdiskManifest = serde_json::from_str(&json).unwrap();
            assert_eq!(manifest_reloaded, manifest);

            // Repack and verify decompressed CPIO contents match.
            let repacked = pack_ramdisk(&dir, &manifest_reloaded).unwrap();
            let (repacked_fmt, repacked_cpio) = decompress(&repacked).unwrap();
            assert_eq!(repacked_fmt, fmt);
            assert_eq!(repacked_cpio, raw_cpio);

            let repacked_entries = parse_cpio(&repacked_cpio).unwrap();
            assert_eq!(repacked_entries.len(), 3);
            assert_eq!(repacked_entries[1].path, "etc/fstab");
            assert_eq!(repacked_entries[1].mode, S_IFREG | 0o640);
            assert_eq!(repacked_entries[2].path, "init");
            assert_eq!(repacked_entries[2].data, b"/system/bin/init");
        }
    }

    #[test]
    fn lossless_zero_diff_init_boot_cpio_and_lz4_legacy() {
        // Simulate real Android init_boot CPIO quirks:
        // non-alphabetical order, duplicate `dev` dir, custom ino/nlink, char device,
        // concatenated TRAILER!!!, and 512-byte trailing block padding.
        let entries = vec![
            CpioEntry {
                path: "system".to_string(),
                ino: 77,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                nlink: 4,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
            CpioEntry {
                path: "dev".to_string(),
                ino: 42,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                nlink: 2,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
            CpioEntry {
                path: "dev/console".to_string(),
                ino: 43,
                mode: S_IFCHR | 0o600,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 5,
                rdevminor: 1,
                data: Vec::new(),
            },
            // Duplicate `dev` entry as seen in AOSP init_boot ramdisks
            CpioEntry {
                path: "dev".to_string(),
                ino: 100,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                nlink: 2,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
            CpioEntry {
                path: "init".to_string(),
                ino: 101,
                mode: S_IFREG | 0o750,
                uid: 0,
                gid: 2000,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"#!/system/bin/sh\necho init_boot\n".to_vec(),
            },
        ];

        let opts = CpioWriteOptions {
            uppercase_hex: false,
            pad_block_size: 512,
            trailing_nul_bytes: 0,
            trailer_ino: 0x0004_9404,
            trailer_mode: 0x0000_01ed,
            trailer_breaks: vec![CpioTrailerBreak {
                after_entry_index: 3,
                pad_bytes: 16,
                ino: 0,
                mode: 0,
            }],
        };
        let orig_cpio = write_cpio_with_options(&entries, &opts).unwrap();
        assert_eq!(orig_cpio.len() % 512, 0);

        let orig_lz4 = compress(&orig_cpio, CompressionFormat::Lz4Legacy).unwrap();

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("root");
        let manifest = unpack_ramdisk(&orig_lz4, &dir).unwrap();
        let manifest_json = serde_json::to_string_pretty(&manifest).unwrap();
        let manifest_reloaded: RamdiskManifest = serde_json::from_str(&manifest_json).unwrap();

        let repacked_lz4 = pack_ramdisk(&dir, &manifest_reloaded).unwrap();
        assert_eq!(
            repacked_lz4, orig_lz4,
            "unmodified init_boot LZ4-legacy ramdisk must repack with 0-byte diff"
        );
    }
}
