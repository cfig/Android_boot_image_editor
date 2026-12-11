//! Pure-Rust compression and CPIO (`newc`) ramdisk engine.
#![allow(dead_code)]

pub mod compress;
pub mod cpio;

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ramdisk::compress::{compress, decompress, CompressionFormat};
use crate::ramdisk::cpio::{collect_entries, extract_entries, parse_cpio, write_cpio, CpioEntryMeta};

/// Metadata describing an unpacked ramdisk (stored in `amg.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamdiskManifest {
    pub compression: CompressionFormat,
    pub entries: Vec<CpioEntryMeta>,
}

/// Decompress and extract a ramdisk payload into `out_dir`, returning its `RamdiskManifest`.
pub fn unpack_ramdisk(compressed_data: &[u8], out_dir: &Path) -> Result<RamdiskManifest> {
    let (compression, raw_cpio) = decompress(compressed_data)?;
    let entries = parse_cpio(&raw_cpio)?;
    let entry_metas = extract_entries(&entries, out_dir)?;
    Ok(RamdiskManifest {
        compression,
        entries: entry_metas,
    })
}

/// Repack `ramdisk_dir` using `manifest` (preserving permissions/symlinks/device nodes)
/// and re-compress using `manifest.compression`.
pub fn pack_ramdisk(ramdisk_dir: &Path, manifest: &RamdiskManifest) -> Result<Vec<u8>> {
    let entries = collect_entries(ramdisk_dir, &manifest.entries)?;
    let raw_cpio = write_cpio(&entries)?;
    compress(&raw_cpio, manifest.compression)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ramdisk::cpio::{CpioEntry, S_IFDIR, S_IFLNK, S_IFREG};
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

            let repacked_entries = parse_cpio(&repacked_cpio).unwrap();
            assert_eq!(repacked_entries.len(), 3);
            assert_eq!(repacked_entries[1].path, "etc/fstab");
            assert_eq!(repacked_entries[1].mode, S_IFREG | 0o640);
            assert_eq!(repacked_entries[2].path, "init");
            assert_eq!(repacked_entries[2].data, b"/system/bin/init");
        }
    }
}
