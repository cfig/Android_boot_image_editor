//! Android DTBO (`dt_table_header`, magic `0xD7B7AB1E`) parser, inspector,
//! unpacker, and lossless repacker with AVB 2.0 footer support.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AmgError, Result};
use crate::format::avb::{AvbFooterConfig, AvbFooterInspectInfo};
use crate::format::dtb::{compile_dts_with_dtc, decompile_dtb, FDT_MAGIC};

/// Big-endian DTBO table header magic (`0xD7B7AB1E`).
pub const DTBO_MAGIC: [u8; 4] = [0xD7, 0xB7, 0xAB, 0x1E];
pub const DTBO_HEADER_SIZE: usize = 32;
pub const DTBO_ENTRY_SIZE: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtboEntry {
    pub dt_size: u32,
    pub dt_offset: u32,
    pub id: u32,
    pub rev: u32,
    pub custom: [u32; 4],
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DtboImage {
    pub total_size: u32,
    pub header_size: u32,
    pub dt_entry_size: u32,
    pub dt_entries_offset: u32,
    pub page_size: u32,
    pub version: u32,
    pub entries: Vec<DtboEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboEntryManifest {
    pub index: usize,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dts_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dts_sha256: Option<String>,
    pub id: u32,
    pub rev: u32,
    pub custom: [u32; 4],
    pub original_offset: u32,
    pub original_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtboManifest {
    pub source_name: String,
    pub version: u32,
    pub page_size: u32,
    pub header_size: u32,
    pub dt_entry_size: u32,
    pub dt_entries_offset: u32,
    pub original_total_size: u32,
    pub entries: Vec<DtboEntryManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterConfig>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DtboEntryInspectInfo {
    pub index: usize,
    pub id: u32,
    pub rev: u32,
    pub custom: [u32; 4],
    pub dt_offset: u32,
    pub dt_size: u32,
    pub valid_fdt: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DtboInspectInfo {
    pub format: String,
    pub version: u32,
    pub page_size: u32,
    pub total_size: u32,
    pub entry_count: usize,
    pub entries: Vec<DtboEntryInspectInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avb: Option<AvbFooterInspectInfo>,
}

fn read_be_u32(data: &[u8], offset: usize) -> Result<u32> {
    let slice = data.get(offset..offset + 4).ok_or_else(|| {
        AmgError::InvalidImage(format!("dtbo truncated at offset {offset}"))
    })?;
    Ok(u32::from_be_bytes(slice.try_into().unwrap()))
}

impl DtboImage {
    /// Parse an Android `dtbo.img` (ignores any trailing AVB footer/padding beyond `total_size`).
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < DTBO_HEADER_SIZE || data[0..4] != DTBO_MAGIC {
            return Err(AmgError::InvalidImage(
                "missing DTBO magic (0xD7B7AB1E)".to_string(),
            ));
        }

        let total_size = read_be_u32(data, 4)?;
        let header_size = read_be_u32(data, 8)?;
        let dt_entry_size = read_be_u32(data, 12)?;
        let dt_entry_count = read_be_u32(data, 16)?;
        let dt_entries_offset = read_be_u32(data, 20)?;
        let page_size = read_be_u32(data, 24)?;
        let version = read_be_u32(data, 28)?;

        if (header_size as usize) < DTBO_HEADER_SIZE {
            return Err(AmgError::InvalidImage(format!(
                "invalid DTBO header_size: {header_size}"
            )));
        }
        if (dt_entry_size as usize) < DTBO_ENTRY_SIZE {
            return Err(AmgError::InvalidImage(format!(
                "invalid DTBO dt_entry_size: {dt_entry_size}"
            )));
        }
        if (total_size as usize) > data.len() {
            return Err(AmgError::InvalidImage(format!(
                "DTBO total_size ({total_size}) exceeds image length ({})",
                data.len()
            )));
        }

        let mut entries = Vec::with_capacity(dt_entry_count as usize);
        for i in 0..dt_entry_count as usize {
            let entry_off = dt_entries_offset as usize + i * dt_entry_size as usize;
            if entry_off + DTBO_ENTRY_SIZE > data.len() {
                return Err(AmgError::InvalidImage(format!(
                    "DTBO entry #{i} exceeds image length"
                )));
            }
            let dt_size = read_be_u32(data, entry_off)?;
            let dt_offset = read_be_u32(data, entry_off + 4)?;
            let id = read_be_u32(data, entry_off + 8)?;
            let rev = read_be_u32(data, entry_off + 12)?;
            let custom = [
                read_be_u32(data, entry_off + 16)?,
                read_be_u32(data, entry_off + 20)?,
                read_be_u32(data, entry_off + 24)?,
                read_be_u32(data, entry_off + 28)?,
            ];

            let start = dt_offset as usize;
            let end = start.checked_add(dt_size as usize).ok_or_else(|| {
                AmgError::InvalidImage(format!("DTBO entry #{i} offset+size overflow"))
            })?;
            if end > data.len() {
                return Err(AmgError::InvalidImage(format!(
                    "DTBO entry #{i} blob ({start}..{end}) exceeds image length ({})",
                    data.len()
                )));
            }

            entries.push(DtboEntry {
                dt_size,
                dt_offset,
                id,
                rev,
                custom,
                data: data[start..end].to_vec(),
            });
        }

        Ok(Self {
            total_size,
            header_size,
            dt_entry_size,
            dt_entries_offset,
            page_size,
            version,
            entries,
        })
    }

    pub fn inspect_info(&self) -> DtboInspectInfo {
        DtboInspectInfo {
            format: "dtbo".to_string(),
            version: self.version,
            page_size: self.page_size,
            total_size: self.total_size,
            entry_count: self.entries.len(),
            entries: self
                .entries
                .iter()
                .enumerate()
                .map(|(index, e)| DtboEntryInspectInfo {
                    index,
                    id: e.id,
                    rev: e.rev,
                    custom: e.custom,
                    dt_offset: e.dt_offset,
                    dt_size: e.dt_size,
                    valid_fdt: e.data.len() >= 4 && e.data[0..4] == FDT_MAGIC,
                })
                .collect(),
            avb: None,
        }
    }

    /// Unpack each DTBO entry blob to `<out_dir>/dtbo.<idx>.dtb` (and `.dts` for valid FDTs).
    pub fn unpack_to(&self, source_name: &str, out_dir: &Path) -> Result<DtboManifest> {
        fs::create_dir_all(out_dir)?;
        let mut entry_manifests = Vec::with_capacity(self.entries.len());

        for (index, entry) in self.entries.iter().enumerate() {
            let file = format!("dtbo.{index}.dtb");
            fs::write(out_dir.join(&file), &entry.data)?;

            let mut dts_file = None;
            let mut dts_sha256 = None;
            if entry.data.len() >= 4 && entry.data[0..4] == FDT_MAGIC {
                if let Ok(dts_text) = decompile_dtb(&entry.data) {
                    let df = format!("dtbo.{index}.dts");
                    let sha = hex::encode(Sha256::digest(dts_text.as_bytes()));
                    fs::write(out_dir.join(&df), dts_text.as_bytes())?;
                    dts_file = Some(df);
                    dts_sha256 = Some(sha);
                }
            }

            entry_manifests.push(DtboEntryManifest {
                index,
                file,
                dts_file,
                dts_sha256,
                id: entry.id,
                rev: entry.rev,
                custom: entry.custom,
                original_offset: entry.dt_offset,
                original_size: entry.dt_size,
            });
        }

        Ok(DtboManifest {
            source_name: source_name.to_string(),
            version: self.version,
            page_size: self.page_size,
            header_size: self.header_size,
            dt_entry_size: self.dt_entry_size,
            dt_entries_offset: self.dt_entries_offset,
            original_total_size: self.total_size,
            entries: entry_manifests,
            avb: None,
        })
    }

    /// Repack `dtbo.img` from `dir` and `manifest`.
    /// Recompiles any edited `.dts` via `dtc`, and preserves deduplicated offsets when unchanged.
    pub fn pack_from(dir: &Path, manifest: &DtboManifest) -> Result<Vec<u8>> {
        let header_size = manifest.header_size.max(DTBO_HEADER_SIZE as u32) as usize;
        let entry_size = manifest.dt_entry_size.max(DTBO_ENTRY_SIZE as u32) as usize;
        let entries_offset = manifest.dt_entries_offset.max(header_size as u32) as usize;
        let data_start = entries_offset + manifest.entries.len() * entry_size;

        let mut blob_bytes = Vec::new();
        let mut dedup_map: HashMap<(u32, Vec<u8>), u32> = HashMap::new();
        let mut resolved_entries: Vec<(u32, u32, &DtboEntryManifest)> =
            Vec::with_capacity(manifest.entries.len());

        for entry_meta in &manifest.entries {
            let dtb_path = dir.join(&entry_meta.file);
            let bytes = if let (Some(df), Some(orig_sha)) =
                (&entry_meta.dts_file, &entry_meta.dts_sha256)
            {
                let dts_path = dir.join(df);
                if dts_path.is_file() {
                    let cur_dts = fs::read(&dts_path)?;
                    if hex::encode(Sha256::digest(&cur_dts)) != *orig_sha {
                        compile_dts_with_dtc(&dts_path)?
                    } else {
                        fs::read(&dtb_path)?
                    }
                } else {
                    fs::read(&dtb_path)?
                }
            } else {
                fs::read(&dtb_path)?
            };
            let dt_size = u32::try_from(bytes.len())
                .map_err(|_| AmgError::InvalidImage("DTBO entry exceeds u32".to_string()))?;

            let key = (entry_meta.original_offset, bytes.clone());
            let dt_offset = if let Some(&existing_off) = dedup_map.get(&key) {
                existing_off
            } else {
                let off = u32::try_from(data_start + blob_bytes.len())
                    .map_err(|_| AmgError::InvalidImage("DTBO offset exceeds u32".to_string()))?;
                blob_bytes.extend_from_slice(&bytes);
                dedup_map.insert(key, off);
                off
            };

            resolved_entries.push((dt_size, dt_offset, entry_meta));
        }

        let raw_total = data_start + blob_bytes.len();
        let total_size = if raw_total <= manifest.original_total_size as usize {
            manifest.original_total_size as usize
        } else {
            raw_total
        };
        let total_size_u32 = u32::try_from(total_size)
            .map_err(|_| AmgError::InvalidImage("DTBO total_size exceeds u32".to_string()))?;
        let entry_count_u32 = u32::try_from(manifest.entries.len())
            .map_err(|_| AmgError::InvalidImage("DTBO entry count exceeds u32".to_string()))?;

        let mut out = vec![0u8; total_size];

        // Write 32-byte big-endian dt_table_header.
        out[0..4].copy_from_slice(&DTBO_MAGIC);
        out[4..8].copy_from_slice(&total_size_u32.to_be_bytes());
        out[8..12].copy_from_slice(&(header_size as u32).to_be_bytes());
        out[12..16].copy_from_slice(&(entry_size as u32).to_be_bytes());
        out[16..20].copy_from_slice(&entry_count_u32.to_be_bytes());
        out[20..24].copy_from_slice(&(entries_offset as u32).to_be_bytes());
        out[24..28].copy_from_slice(&manifest.page_size.to_be_bytes());
        out[28..32].copy_from_slice(&manifest.version.to_be_bytes());

        // Write dt_table_entry array.
        for (i, (dt_size, dt_offset, meta)) in resolved_entries.iter().enumerate() {
            let off = entries_offset + i * entry_size;
            out[off..off + 4].copy_from_slice(&dt_size.to_be_bytes());
            out[off + 4..off + 8].copy_from_slice(&dt_offset.to_be_bytes());
            out[off + 8..off + 12].copy_from_slice(&meta.id.to_be_bytes());
            out[off + 12..off + 16].copy_from_slice(&meta.rev.to_be_bytes());
            out[off + 16..off + 20].copy_from_slice(&meta.custom[0].to_be_bytes());
            out[off + 20..off + 24].copy_from_slice(&meta.custom[1].to_be_bytes());
            out[off + 24..off + 28].copy_from_slice(&meta.custom[2].to_be_bytes());
            out[off + 28..off + 32].copy_from_slice(&meta.custom[3].to_be_bytes());
        }

        // Write DT blobs.
        out[data_start..data_start + blob_bytes.len()].copy_from_slice(&blob_bytes);

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fake_dtb(tag: &[u8]) -> Vec<u8> {
        let mut dtb = vec![0u8; 64];
        dtb[0..4].copy_from_slice(&FDT_MAGIC);
        dtb[4..8].copy_from_slice(&(64u32).to_be_bytes());
        dtb[16..16 + tag.len()].copy_from_slice(tag);
        dtb
    }

    #[test]
    fn dtbo_parse_unpack_and_zero_diff_repack_with_dedup() {
        let dtb0 = fake_dtb(b"BOARD_A");
        let dtb1 = fake_dtb(b"BOARD_B");

        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("dtbo.0.dtb"), &dtb0).unwrap();
        fs::write(src_dir.join("dtbo.1.dtb"), &dtb1).unwrap();
        fs::write(src_dir.join("dtbo.2.dtb"), &dtb0).unwrap();

        // Entry 0 and Entry 2 share original_offset=128 (deduplicated).
        let seed = DtboManifest {
            source_name: "dtbo".to_string(),
            version: 1,
            page_size: 4096,
            header_size: 32,
            dt_entry_size: 32,
            dt_entries_offset: 32,
            original_total_size: 32 + 3 * 32 + 2 * 64,
            entries: vec![
                DtboEntryManifest {
                    index: 0,
                    file: "dtbo.0.dtb".to_string(),
                    dts_file: None,
                    dts_sha256: None,
                    id: 0x100,
                    rev: 1,
                    custom: [1, 2, 3, 4],
                    original_offset: 128,
                    original_size: 64,
                },
                DtboEntryManifest {
                    index: 1,
                    file: "dtbo.1.dtb".to_string(),
                    dts_file: None,
                    dts_sha256: None,
                    id: 0x200,
                    rev: 2,
                    custom: [5, 6, 7, 8],
                    original_offset: 192,
                    original_size: 64,
                },
                DtboEntryManifest {
                    index: 2,
                    file: "dtbo.2.dtb".to_string(),
                    dts_file: None,
                    dts_sha256: None,
                    id: 0x101,
                    rev: 1,
                    custom: [1, 2, 3, 4],
                    original_offset: 128,
                    original_size: 64,
                },
            ],
            avb: None,
        };

        let dtbo_bytes = DtboImage::pack_from(&src_dir, &seed).unwrap();
        let parsed = DtboImage::parse(&dtbo_bytes).unwrap();
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].dt_offset, parsed.entries[2].dt_offset);
        assert_eq!(parsed.entries[1].id, 0x200);

        let info = parsed.inspect_info();
        assert!(info.entries.iter().all(|e| e.valid_fdt));

        let out_dir = tmp.path().join("out");
        let manifest = parsed.unpack_to("dtbo", &out_dir).unwrap();
        let repacked = DtboImage::pack_from(&out_dir, &manifest).unwrap();
        assert_eq!(repacked, dtbo_bytes);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/186:
    /// Packing an edited `.dts` must not overwrite the extracted `.dtb` in the workspace,
    /// so restoring the original `.dts` reproduces the original DTBO byte-for-byte.
    #[test]
    fn issue_186_dtbo_edit_and_restore_dts_preserves_original_dtb() {
        let tmp = TempDir::new().unwrap();
        let seed_dts = tmp.path().join("seed.dts");
        fs::write(&seed_dts, "/dts-v1/;\n/ {\n    compatible = \"amg,test\";\n};\n").unwrap();
        let Ok(dtb0) = compile_dts_with_dtc(&seed_dts) else {
            // `dtc` not installed on this test host; skip compiler roundtrip.
            return;
        };

        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("dtbo.0.dtb"), &dtb0).unwrap();

        let seed = DtboManifest {
            source_name: "dtbo".to_string(),
            version: 1,
            page_size: 4096,
            header_size: 32,
            dt_entry_size: 32,
            dt_entries_offset: 32,
            original_total_size: 32 + 32 + dtb0.len() as u32,
            entries: vec![DtboEntryManifest {
                index: 0,
                file: "dtbo.0.dtb".to_string(),
                dts_file: None,
                dts_sha256: None,
                id: 1,
                rev: 0,
                custom: [0; 4],
                original_offset: 64,
                original_size: dtb0.len() as u32,
            }],
            avb: None,
        };
        let orig_dtbo = DtboImage::pack_from(&src_dir, &seed).unwrap();

        let out_dir = tmp.path().join("out");
        let manifest = DtboImage::parse(&orig_dtbo)
            .unwrap()
            .unpack_to("dtbo", &out_dir)
            .unwrap();
        let dts_path = out_dir.join(manifest.entries[0].dts_file.as_ref().unwrap());
        let dtb_path = out_dir.join(&manifest.entries[0].file);
        let orig_dts = fs::read_to_string(&dts_path).unwrap();
        let orig_ws_dtb = fs::read(&dtb_path).unwrap();

        // 1. Edit DTS and pack -> edited DTBO contains the new property, workspace DTB untouched.
        let edited_dts = orig_dts.replace(
            "compatible = \"amg,test\";",
            "compatible = \"amg,test\";\n    amg-test-marker = \"issue71\";",
        );
        assert_ne!(edited_dts, orig_dts);
        fs::write(&dts_path, &edited_dts).unwrap();

        let edited_dtbo = DtboImage::pack_from(&out_dir, &manifest).unwrap();
        assert_ne!(edited_dtbo, orig_dtbo);
        assert_eq!(
            fs::read(&dtb_path).unwrap(),
            orig_ws_dtb,
            "pack must not overwrite workspace dtbo.0.dtb"
        );
        let edited_parsed = DtboImage::parse(&edited_dtbo).unwrap();
        let edited_decompiled = decompile_dtb(&edited_parsed.entries[0].data).unwrap();
        assert!(edited_decompiled.contains("amg-test-marker"));

        // 2. Restore original DTS and pack again -> exact 0-diff match with original DTBO.
        fs::write(&dts_path, &orig_dts).unwrap();
        let restored_dtbo = DtboImage::pack_from(&out_dir, &manifest).unwrap();
        assert_eq!(restored_dtbo, orig_dtbo);
    }
}
