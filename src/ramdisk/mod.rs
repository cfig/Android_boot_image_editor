//! Pure-Rust compression and CPIO (`newc`) ramdisk engine.
#![allow(dead_code)]

pub mod compress;
pub mod cpio;

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ramdisk::compress::{
    compress, compress_gzip_level, compress_gzip_with_host_gnu, compress_lz4_legacy_level,
    compress_lzma_with_params, compress_xz_with_host, compress_xz_with_options, decompress,
    detect_gzip_encoder, detect_lz4_legacy_level, detect_lzma_header, detect_xz_check,
    detect_xz_preset, CompressionFormat, GzipEncoder, LzmaHeaderParams, XzCheck,
};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_encoder: Option<GzipEncoder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lz4_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xz_check: Option<XzCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xz_preset: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzma_params: Option<LzmaHeaderParams>,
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
    let (gzip_encoder, gzip_level) = if compression == CompressionFormat::Gzip {
        detect_gzip_encoder(compressed_data)
    } else {
        (None, None)
    };
    let lz4_level = if compression == CompressionFormat::Lz4Legacy {
        detect_lz4_legacy_level(compressed_data, &raw_cpio)
    } else {
        None
    };
    let (xz_check, xz_preset) = if compression == CompressionFormat::Xz {
        (
            detect_xz_check(compressed_data),
            detect_xz_preset(compressed_data),
        )
    } else {
        (None, None)
    };
    let lzma_params = if compression == CompressionFormat::Lzma {
        detect_lzma_header(compressed_data)
    } else {
        None
    };
    let parsed = parse_cpio_archive(&raw_cpio)?;
    let entry_metas = extract_entries_with_raw(&parsed.entries, &parsed.raw_paths, out_dir)?;
    Ok(RamdiskManifest {
        compression,
        gzip_encoder,
        gzip_level,
        lz4_level,
        xz_check,
        xz_preset,
        lzma_params,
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
    if manifest.compression == CompressionFormat::Gzip {
        let level = manifest.gzip_level.unwrap_or(6);
        if manifest.gzip_encoder == Some(GzipEncoder::GnuGzip) {
            if let Some(gnu_bytes) = compress_gzip_with_host_gnu(&raw_cpio, level)? {
                tracing::info!(
                    "Ramdisk compression: gzip (using host GNU gzip -n -{level} to match original)"
                );
                return Ok(gnu_bytes);
            }
            tracing::warn!(
                "Host `gzip` not found; falling back to built-in zlib (level={level}, mtime=0, OS=Unix)."
            );
            return compress_gzip_level(&raw_cpio, level);
        }
        tracing::info!("Ramdisk compression: gzip");
        return compress_gzip_level(&raw_cpio, level);
    }
    if manifest.compression == CompressionFormat::Lz4Legacy {
        if let Some(level) = manifest.lz4_level {
            return compress_lz4_legacy_level(&raw_cpio, level);
        }
    }
    if manifest.compression == CompressionFormat::Xz {
        let check = manifest.xz_check.unwrap_or(XzCheck::Crc32);
        let preset = manifest.xz_preset.unwrap_or(6);
        if let Some(host_xz) = compress_xz_with_host(&raw_cpio, check, preset)? {
            tracing::info!(
                "Ramdisk compression: xz (xz -T1 -{preset} --check={})",
                check.as_cli_name()
            );
            return Ok(host_xz);
        }
        tracing::warn!(
            "host `xz` not found; falling back to lzma-rust2 (preset={preset}, check={}).",
            check.as_cli_name()
        );
        return compress_xz_with_options(&raw_cpio, check, preset);
    }
    if manifest.compression == CompressionFormat::Lzma {
        if let Some(params) = manifest.lzma_params {
            return compress_lzma_with_params(&raw_cpio, params);
        }
    }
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
            CompressionFormat::Lzma,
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

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/179
    #[test]
    fn issue_179_gzip_ramdisk_repack_edit_and_restore_zero_diff() {
        let entries = vec![
            CpioEntry {
                path: "sbin".to_string(),
                ino: 1,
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
                path: "sbin/recovery".to_string(),
                ino: 2,
                mode: S_IFREG | 0o750,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"original recovery binary payload repeated repeated repeated\n".to_vec(),
            },
        ];

        let orig_cpio = write_cpio(&entries).unwrap();
        let orig_gz = compress(&orig_cpio, CompressionFormat::Gzip).unwrap();

        // Verify AOSP minigzip / ZipHelper.minigzip 10-byte gzip header:
        // ID1=0x1f, ID2=0x8b, CM=0x08, FLG=0x00, MTIME=0, XFL=0x00, OS=0x03 (Unix).
        assert_eq!(
            &orig_gz[..10],
            &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03]
        );

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("root");
        let manifest = unpack_ramdisk(&orig_gz, &dir).unwrap();

        // 1. Fresh rebuild from unpacked tree must match both CPIO and gzip byte-for-byte.
        let repacked_gz = pack_ramdisk(&dir, &manifest).unwrap();
        let (_, repacked_cpio) = decompress(&repacked_gz).unwrap();
        assert_eq!(repacked_cpio, orig_cpio);
        assert_eq!(repacked_gz, orig_gz);

        // 2. Control: modify regular file, pack, verify edit is present in newly compressed stream.
        let file_path = dir.join("sbin/recovery");
        let orig_file = fs::read(&file_path).unwrap();
        let edited_bytes = b"edited recovery binary payload!\n";
        fs::write(&file_path, edited_bytes).unwrap();
        let edited_gz = pack_ramdisk(&dir, &manifest).unwrap();
        assert_ne!(edited_gz, orig_gz);
        let (_, edited_cpio) = decompress(&edited_gz).unwrap();
        let edited_entries = parse_cpio(&edited_cpio).unwrap();
        assert_eq!(edited_entries[1].data, edited_bytes);

        // 3. Restore original file contents, repack, and confirm byte-for-byte gzip identity again.
        fs::write(&file_path, &orig_file).unwrap();
        let restored_gz = pack_ramdisk(&dir, &manifest).unwrap();
        assert_eq!(restored_gz, orig_gz);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/180
    #[test]
    fn issue_180_lzma_ramdisk_unpack_and_pack_roundtrip() {
        let entries = vec![
            CpioEntry {
                path: "sbin".to_string(),
                ino: 1,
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
                path: "sbin/recovery".to_string(),
                ino: 2,
                mode: S_IFREG | 0o755,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"TWRP LZMA-compressed ramdisk payload\n".to_vec(),
            },
        ];

        let orig_cpio = write_cpio(&entries).unwrap();
        let orig_lzma = compress(&orig_cpio, CompressionFormat::Lzma).unwrap();
        assert_eq!(orig_lzma[0], 0x5D);
        assert_eq!(CompressionFormat::detect(&orig_lzma), CompressionFormat::Lzma);

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("root");
        let manifest = unpack_ramdisk(&orig_lzma, &dir).unwrap();
        assert_eq!(manifest.compression, CompressionFormat::Lzma);
        assert_eq!(
            fs::read(dir.join("sbin/recovery")).unwrap(),
            b"TWRP LZMA-compressed ramdisk payload\n"
        );

        let repacked_lzma = pack_ramdisk(&dir, &manifest).unwrap();
        assert_eq!(
            CompressionFormat::detect(&repacked_lzma),
            CompressionFormat::Lzma
        );
        let (fmt, repacked_cpio) = decompress(&repacked_lzma).unwrap();
        assert_eq!(fmt, CompressionFormat::Lzma);
        assert_eq!(repacked_cpio, orig_cpio);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/187:
    /// Detect LZ4 legacy fast mode (`lz4 -l -1` / `LZ4_compress_default`) during unpack,
    /// record `lz4_level: 1` in `RamdiskManifest`, and reproduce the exact compressed stream
    /// through genuine CPIO reconstruction + recompression after edit & restore.
    #[test]
    fn issue_187_lz4_legacy_fast_level_1_detection_and_roundtrip() {
        // Construct a payload large enough that LZ4 fast (-1) and LZ4 HC (-12) differ in bytes.
        let mut blob = Vec::new();
        for i in 0..400u32 {
            blob.extend_from_slice(
                format!("vendor.ramdisk.prop.{i:03}=alpha-beta-gamma-{:02}\n", i % 17).as_bytes(),
            );
        }
        let entries = vec![CpioEntry {
            path: "default.prop".to_string(),
            ino: 42,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: blob.clone(),
        }];
        let orig_cpio = write_cpio(&entries).unwrap();
        let orig_fast_lz4 = compress_lz4_legacy_level(&orig_cpio, 1).unwrap();
        let orig_hc12_lz4 = compress_lz4_legacy_level(&orig_cpio, 12).unwrap();
        assert_ne!(
            orig_fast_lz4, orig_hc12_lz4,
            "test payload must distinguish LZ4 fast (-1) from HC (-12)"
        );

        let tmp = TempDir::new().unwrap();
        let fast_dir = tmp.path().join("fast");
        let manifest_fast = unpack_ramdisk(&orig_fast_lz4, &fast_dir).unwrap();
        assert_eq!(manifest_fast.compression, CompressionFormat::Lz4Legacy);
        assert_eq!(manifest_fast.lz4_level, Some(1));

        // Edit file -> genuinely rebuilt CPIO & LZ4 change.
        let mut edited = blob.clone();
        edited.extend_from_slice(b"edited=1\n");
        fs::write(fast_dir.join("default.prop"), &edited).unwrap();
        let edited_lz4 = pack_ramdisk(&fast_dir, &manifest_fast).unwrap();
        assert_ne!(edited_lz4, orig_fast_lz4);

        // Restore file -> genuinely rebuilt CPIO & LZ4 match original byte-for-byte.
        fs::write(fast_dir.join("default.prop"), &blob).unwrap();
        let restored_lz4 = pack_ramdisk(&fast_dir, &manifest_fast).unwrap();
        assert_eq!(restored_lz4, orig_fast_lz4);

        // HC-12 stream keeps default `lz4_level: None` and reproduces HC-12 byte-for-byte.
        let hc_dir = tmp.path().join("hc12");
        let manifest_hc = unpack_ramdisk(&orig_hc12_lz4, &hc_dir).unwrap();
        assert_eq!(manifest_hc.lz4_level, None);
        assert_eq!(pack_ramdisk(&hc_dir, &manifest_hc).unwrap(), orig_hc12_lz4);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/117:
    /// Linux kernel's XZ Embedded decoder only supports `CRC32` (and `NONE`), not `CRC64`.
    /// Verify `compress(..., Xz)` defaults to `CRC32`, `unpack_ramdisk` records the original
    /// `xz_check` (including `none`, `crc32`, `crc64`, `sha256`), and `pack_ramdisk` preserves it.
    #[test]
    fn issue_117_xz_check_detection_preservation_and_crc32_default() {
        let entries = vec![CpioEntry {
            path: "default.prop".to_string(),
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
            data: b"ro.debuggable=1\n".repeat(128),
        }];
        let orig_cpio = write_cpio(&entries).unwrap();

        // Default `compress(..., Xz)` must emit CRC32 for Linux kernel compatibility.
        let default_xz = compress(&orig_cpio, CompressionFormat::Xz).unwrap();
        assert_eq!(detect_xz_check(&default_xz), Some(XzCheck::Crc32));

        let tmp = TempDir::new().unwrap();
        for check in [
            XzCheck::None,
            XzCheck::Crc32,
            XzCheck::Crc64,
            XzCheck::Sha256,
        ] {
            let orig_xz = compress_xz_with_options(&orig_cpio, check, 6).unwrap();
            assert_eq!(detect_xz_check(&orig_xz), Some(check));
            assert_eq!(detect_xz_preset(&orig_xz), None);

            let dir = tmp.path().join(format!("xz_{check:?}"));
            let manifest = unpack_ramdisk(&orig_xz, &dir).unwrap();
            assert_eq!(manifest.compression, CompressionFormat::Xz);
            assert_eq!(manifest.xz_check, Some(check));
            assert_eq!(manifest.xz_preset, None);

            // Roundtrip through JSON manifest (amg.json) and verify check type is preserved.
            let json = serde_json::to_string(&manifest).unwrap();
            let reloaded: RamdiskManifest = serde_json::from_str(&json).unwrap();
            assert_eq!(reloaded.xz_check, Some(check));

            let repacked = pack_ramdisk(&dir, &reloaded).unwrap();
            assert_eq!(detect_xz_check(&repacked), Some(check));
            assert_eq!(detect_xz_preset(&repacked), None);
            assert_eq!(decompress(&repacked).unwrap().1, orig_cpio);
        }

        // Preset 8 (32 MiB LZMA2 dictionary, as in LineageOS Mi 5 gemini recovery.img)
        // must be detected, persisted as `xz_preset: Some(8)`, and preserved on repack.
        let orig_xz8 = compress_xz_with_host(&orig_cpio, XzCheck::Crc32, 8)
            .unwrap()
            .unwrap_or_else(|| compress_xz_with_options(&orig_cpio, XzCheck::Crc32, 8).unwrap());
        assert_eq!(detect_xz_check(&orig_xz8), Some(XzCheck::Crc32));
        assert_eq!(detect_xz_preset(&orig_xz8), Some(8));
        let dir8 = tmp.path().join("xz_preset8");
        let manifest8 = unpack_ramdisk(&orig_xz8, &dir8).unwrap();
        assert_eq!(manifest8.xz_check, Some(XzCheck::Crc32));
        assert_eq!(manifest8.xz_preset, Some(8));
        let repacked8 = pack_ramdisk(&dir8, &manifest8).unwrap();
        assert_eq!(detect_xz_preset(&repacked8), Some(8));
        assert_eq!(repacked8, orig_xz8);

        // Legacy/hand-written manifest omitting `xz_check` defaults to CRC32.
        let dir_default = tmp.path().join("xz_omitted");
        let mut manifest_omitted = unpack_ramdisk(&default_xz, &dir_default).unwrap();
        manifest_omitted.xz_check = None;
        let repacked_default = pack_ramdisk(&dir_default, &manifest_omitted).unwrap();
        assert_eq!(detect_xz_check(&repacked_default), Some(XzCheck::Crc32));
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/181:
    /// Verify `unpack_ramdisk` / `pack_ramdisk` preserve the 13-byte LZMA-Alone header
    /// parameters (`dict_size`, `lc`/`lp`/`pb`, and known vs streaming uncompressed size),
    /// and update the header's known uncompressed size when ramdisk contents are edited.
    #[test]
    fn issue_181_lzma_header_params_dict_lclppb_and_known_size_preserved() {
        let entries = vec![CpioEntry {
            path: "default.prop".to_string(),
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
            data: b"ro.debuggable=1\n".repeat(64),
        }];
        let orig_cpio = write_cpio(&entries).unwrap();
        let tmp = TempDir::new().unwrap();

        let cases = [
            // Non-8MiB dict (16 MiB), non-default lc/lp/pb, known uncompressed size
            LzmaHeaderParams {
                dict_size: 16 * 1024 * 1024,
                lc: 2,
                lp: 1,
                pb: 1,
                known_size: true,
            },
            // Non-8MiB dict (4 MiB), default lc/lp/pb, streaming unknown size (u64::MAX)
            LzmaHeaderParams {
                dict_size: 4 * 1024 * 1024,
                lc: 3,
                lp: 0,
                pb: 2,
                known_size: false,
            },
        ];

        for (idx, params) in cases.into_iter().enumerate() {
            let orig_lzma = compress_lzma_with_params(&orig_cpio, params).unwrap();
            assert_eq!(detect_lzma_header(&orig_lzma), Some(params));

            let dir = tmp.path().join(format!("lzma_case_{idx}"));
            let manifest = unpack_ramdisk(&orig_lzma, &dir).unwrap();
            assert_eq!(manifest.compression, CompressionFormat::Lzma);
            assert_eq!(manifest.lzma_params, Some(params));

            let json = serde_json::to_string(&manifest).unwrap();
            let reloaded: RamdiskManifest = serde_json::from_str(&json).unwrap();
            assert_eq!(reloaded.lzma_params, Some(params));

            let repacked = pack_ramdisk(&dir, &reloaded).unwrap();
            assert_eq!(&repacked[..13], &orig_lzma[..13]);
            assert_eq!(repacked, orig_lzma);

            // Edit file -> known_size header must reflect the new uncompressed CPIO length,
            // while streaming header stays u64::MAX.
            let edited_content = b"ro.debuggable=1\n# edited line\n".repeat(80);
            fs::write(dir.join("default.prop"), &edited_content).unwrap();
            let edited_lzma = pack_ramdisk(&dir, &reloaded).unwrap();
            let (_, edited_cpio) = decompress(&edited_lzma).unwrap();
            assert_ne!(edited_cpio.len(), orig_cpio.len());
            assert_eq!(detect_lzma_header(&edited_lzma), Some(params));
            let hdr_size = u64::from_le_bytes(edited_lzma[5..13].try_into().unwrap());
            if params.known_size {
                assert_eq!(hdr_size, edited_cpio.len() as u64);
            } else {
                assert_eq!(hdr_size, u64::MAX);
            }
        }
    }
}
