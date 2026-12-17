//! Flattened Device Tree (`.dtb`, FDT magic `0xD00DFEED`) multi-DTB splitter,
//! inspector, pure-Rust FDT-to-DTS decompiler, and hybrid `dtc` recompiler.

use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AmgError, Result};

/// Standard Flattened Device Tree (FDT) big-endian magic (`0xD00DFEED`).
pub const FDT_MAGIC: [u8; 4] = [0xD0, 0x0D, 0xFE, 0xED];
pub const FDT_HEADER_SIZE: usize = 40;

const FDT_BEGIN_NODE: u32 = 0x0000_0001;
const FDT_END_NODE: u32 = 0x0000_0002;
const FDT_PROP: u32 = 0x0000_0003;
const FDT_NOP: u32 = 0x0000_0004;
const FDT_END: u32 = 0x0000_0009;

#[derive(Debug, Clone)]
pub struct FdtHeader {
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: u32,
}

impl FdtHeader {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < FDT_HEADER_SIZE || data[0..4] != FDT_MAGIC {
            return Err(AmgError::InvalidImage(
                "missing FDT/DTB magic (0xD00DFEED)".to_string(),
            ));
        }
        let read_u32 = |off: usize| u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
        let totalsize = read_u32(4);
        if (totalsize as usize) < FDT_HEADER_SIZE || (totalsize as usize) > data.len() {
            return Err(AmgError::InvalidImage(format!(
                "invalid FDT totalsize {totalsize} (buffer {} bytes)",
                data.len()
            )));
        }
        Ok(Self {
            totalsize,
            off_dt_struct: read_u32(8),
            off_dt_strings: read_u32(12),
            off_mem_rsvmap: read_u32(16),
            version: read_u32(20),
            last_comp_version: read_u32(24),
            boot_cpuid_phys: read_u32(28),
            size_dt_strings: read_u32(32),
            size_dt_struct: read_u32(36),
        })
    }
}

/// One extracted FDT blob from a single or concatenated `.dtb` stream.
#[derive(Debug, Clone)]
pub struct DtbSegment {
    pub offset: usize,
    pub data: Vec<u8>,
    pub trailing_gap: Vec<u8>,
}

/// Split a single or concatenated multi-DTB buffer into individual FDT blobs while
/// preserving any inter-DTB or trailing gap bytes for 0-diff repacking.
pub fn split_dtbs(data: &[u8]) -> Result<Vec<DtbSegment>> {
    if data.len() < FDT_HEADER_SIZE || data[0..4] != FDT_MAGIC {
        return Err(AmgError::InvalidImage(
            "buffer does not start with FDT magic (0xD00DFEED)".to_string(),
        ));
    }

    let mut segments = Vec::new();
    let mut pos = 0usize;

    while pos + FDT_HEADER_SIZE <= data.len() {
        if data[pos..pos + 4] != FDT_MAGIC {
            break;
        }
        let hdr = FdtHeader::parse(&data[pos..])?;
        let end = pos + hdr.totalsize as usize;
        let blob = data[pos..end].to_vec();

        // Scan forward for the next FDT magic (if any) to capture inter-DTB alignment gap.
        let mut next = end;
        while next + 4 <= data.len() && data[next..next + 4] != FDT_MAGIC {
            next += 1;
        }
        let trailing_gap = if next + FDT_HEADER_SIZE <= data.len() && data[next..next + 4] == FDT_MAGIC {
            data[end..next].to_vec()
        } else {
            next = data.len();
            data[end..data.len()].to_vec()
        };

        segments.push(DtbSegment {
            offset: pos,
            data: blob,
            trailing_gap,
        });
        pos = next;
    }

    if segments.is_empty() {
        return Err(AmgError::InvalidImage(
            "no valid FDT/DTB blobs found".to_string(),
        ));
    }

    Ok(segments)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtbEntryManifest {
    pub index: usize,
    pub dtb_file: String,
    pub dts_file: String,
    pub dts_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trailing_gap_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtbManifest {
    pub source_name: String,
    pub original_size: usize,
    pub entries: Vec<DtbEntryManifest>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DtbEntryInspectInfo {
    pub index: usize,
    pub offset: usize,
    pub size: u32,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub compatible: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DtbInspectInfo {
    pub format: String,
    pub total_size: usize,
    pub dtb_count: usize,
    pub entries: Vec<DtbEntryInspectInfo>,
}

/// Inspect a single or multi-DTB buffer in pure Rust.
pub fn inspect_dtb_bytes(data: &[u8]) -> Result<DtbInspectInfo> {
    let segments = split_dtbs(data)?;
    let mut entries = Vec::with_capacity(segments.len());

    for (index, seg) in segments.iter().enumerate() {
        let hdr = FdtHeader::parse(&seg.data)?;
        let (model, compatible) = extract_root_model_and_compatible(&seg.data);
        entries.push(DtbEntryInspectInfo {
            index,
            offset: seg.offset,
            size: hdr.totalsize,
            version: hdr.version,
            model,
            compatible,
        });
    }

    Ok(DtbInspectInfo {
        format: "dtb".to_string(),
        total_size: data.len(),
        dtb_count: entries.len(),
        entries,
    })
}

/// Split a concatenated DTB blob into `<prefix>.<idx>` and `<prefix>.<idx>.dts` inside `out_dir`.
pub fn unpack_dtb_blob(
    data: &[u8],
    out_dir: &Path,
    prefix: &str,
) -> Result<Vec<DtbEntryManifest>> {
    fs::create_dir_all(out_dir)?;
    let segments = split_dtbs(data)?;
    let mut entries = Vec::with_capacity(segments.len());

    for (index, seg) in segments.iter().enumerate() {
        let dtb_file = format!("{prefix}.{index}");
        let dts_file = format!("{prefix}.{index}.dts");
        fs::write(out_dir.join(&dtb_file), &seg.data)?;

        let dts_text = decompile_dtb(&seg.data)?;
        let dts_sha256 = hex::encode(Sha256::digest(dts_text.as_bytes()));
        fs::write(out_dir.join(&dts_file), dts_text.as_bytes())?;

        entries.push(DtbEntryManifest {
            index,
            dtb_file,
            dts_file,
            dts_sha256,
            trailing_gap_hex: hex::encode(&seg.trailing_gap),
        });
    }

    Ok(entries)
}

/// Resolve the binary `.dtb` bytes for a single DTB/DTBO entry:
/// - If `<dts>` exists and either `<dtb>` is missing or `<dts>` SHA-256 changed, compile `<dts>` via `dtc`.
/// - If `<dtb>` exists (and `<dts>` is unmodified or absent), reuse `<dtb>` for guaranteed 0-diff without `dtc`.
/// - If neither exists, return an explicit error naming the missing files.
pub fn resolve_dtb_entry_bytes(dtb_path: &Path, dts_info: Option<(&Path, &str)>) -> Result<Vec<u8>> {
    if let Some((dts_path, orig_sha)) = dts_info {
        if dts_path.is_file() {
            if !dtb_path.is_file() {
                return compile_dts_with_dtc(dts_path);
            }
            let current_dts = fs::read(dts_path)?;
            let current_sha = hex::encode(Sha256::digest(&current_dts));
            return if current_sha != orig_sha {
                compile_dts_with_dtc(dts_path)
            } else {
                Ok(fs::read(dtb_path)?)
            };
        }
    }

    if dtb_path.is_file() {
        return Ok(fs::read(dtb_path)?);
    }

    if let Some((dts_path, _)) = dts_info {
        Err(AmgError::InvalidArgument(format!(
            "missing both DTB '{}' and DTS '{}'",
            dtb_path.display(),
            dts_path.display()
        )))
    } else {
        Err(AmgError::InvalidArgument(format!(
            "missing DTB '{}'",
            dtb_path.display()
        )))
    }
}

/// Repack a list of split DTB entries into a single concatenated DTB blob.
///
/// For each entry:
/// - If `<dts_file>` exists and either `<dtb_file>` was removed or `<dts_file>` was modified,
///   recompiles `<dts_file>` via `dtc`.
/// - Otherwise reuses the exact original binary `<dtb_file>` for guaranteed 0-byte diff
///   with zero external tool dependency.
pub fn pack_dtb_blob(dir: &Path, entries: &[DtbEntryManifest]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for entry in entries {
        let dtb_path = dir.join(&entry.dtb_file);
        let dts_path = dir.join(&entry.dts_file);
        let dtb_bytes = resolve_dtb_entry_bytes(&dtb_path, Some((&dts_path, &entry.dts_sha256)))?;

        out.extend_from_slice(&dtb_bytes);
        if !entry.trailing_gap_hex.is_empty() {
            let gap = hex::decode(&entry.trailing_gap_hex).map_err(|e| {
                AmgError::InvalidImage(format!("invalid trailing_gap_hex in amg.json: {e}"))
            })?;
            out.extend_from_slice(&gap);
        }
    }
    Ok(out)
}

/// Decompile a single FDT/DTB binary into DTS text using the built-in pure-Rust decompiler.
pub fn decompile_dtb(dtb: &[u8]) -> Result<String> {
    decompile_dtb_pure_rust(dtb)
}

/// Compile an edited `.dts` file into `.dtb` bytes in memory using system `dtc` (`-o -`),
/// without mutating any extracted `.dtb` file in the unpacked workspace.
pub fn compile_dts_with_dtc(dts_path: &Path) -> Result<Vec<u8>> {
    let output = Command::new("dtc")
        .args([
            "-q",
            "-I",
            "dts",
            "-O",
            "dtb",
            "-o",
            "-",
            &dts_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| {
            AmgError::InvalidArgument(format!(
                "failed to run `dtc` to compile edited DTS '{}': {e}. \
                 Install `device-tree-compiler` (`dtc`) to recompile edited `.dts` files.",
                dts_path.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AmgError::InvalidImage(format!(
            "`dtc` failed compiling '{}': {}",
            dts_path.display(),
            stderr.trim()
        )));
    }

    Ok(output.stdout)
}

/// Pure-Rust FDT-to-DTS decompiler (zero external dependencies).
pub fn decompile_dtb_pure_rust(dtb: &[u8]) -> Result<String> {
    let hdr = FdtHeader::parse(dtb)?;
    let mut out = String::from("/dts-v1/;\n");

    // Emit /memreserve/ entries.
    let mut rsv_off = hdr.off_mem_rsvmap as usize;
    while rsv_off + 16 <= dtb.len() {
        let addr = u64::from_be_bytes(dtb[rsv_off..rsv_off + 8].try_into().unwrap());
        let size = u64::from_be_bytes(dtb[rsv_off + 8..rsv_off + 16].try_into().unwrap());
        rsv_off += 16;
        if addr == 0 && size == 0 {
            break;
        }
        let _ = writeln!(out, "/memreserve/\t{addr:#018x} {size:#018x};");
    }

    let struct_start = hdr.off_dt_struct as usize;
    let struct_end = struct_start
        .checked_add(hdr.size_dt_struct as usize)
        .filter(|&e| e <= dtb.len())
        .ok_or_else(|| AmgError::InvalidImage("FDT struct block out of bounds".to_string()))?;
    let strings_start = hdr.off_dt_strings as usize;
    let strings_end = strings_start
        .checked_add(hdr.size_dt_strings as usize)
        .filter(|&e| e <= dtb.len())
        .ok_or_else(|| AmgError::InvalidImage("FDT strings block out of bounds".to_string()))?;
    let strings = &dtb[strings_start..strings_end];

    let mut pos = struct_start;
    let mut depth = 0usize;

    while pos + 4 <= struct_end {
        let token = u32::from_be_bytes(dtb[pos..pos + 4].try_into().unwrap());
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let name_end = dtb[pos..struct_end]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| pos + p)
                    .ok_or_else(|| {
                        AmgError::InvalidImage("unterminated FDT node name".to_string())
                    })?;
                let name = String::from_utf8_lossy(&dtb[pos..name_end]);
                pos = align4(name_end + 1);

                let indent = "\t".repeat(depth);
                if name.is_empty() {
                    let _ = writeln!(out, "\n{indent}/ {{");
                } else {
                    let _ = writeln!(out, "\n{indent}{name} {{");
                }
                depth += 1;
            }
            FDT_END_NODE => {
                depth = depth.saturating_sub(1);
                let indent = "\t".repeat(depth);
                let _ = writeln!(out, "{indent}}};");
            }
            FDT_PROP => {
                if pos + 8 > struct_end {
                    return Err(AmgError::InvalidImage("truncated FDT_PROP".to_string()));
                }
                let val_len = u32::from_be_bytes(dtb[pos..pos + 4].try_into().unwrap()) as usize;
                let name_off = u32::from_be_bytes(dtb[pos + 4..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if pos + val_len > struct_end {
                    return Err(AmgError::InvalidImage("truncated FDT_PROP value".to_string()));
                }
                let val = &dtb[pos..pos + val_len];
                pos = align4(pos + val_len);

                let prop_name = read_cstr(strings, name_off)?;
                let indent = "\t".repeat(depth);
                if val.is_empty() {
                    let _ = writeln!(out, "{indent}{prop_name};");
                } else {
                    let formatted = format_prop_value(val);
                    let _ = writeln!(out, "{indent}{prop_name} = {formatted};");
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            other => {
                return Err(AmgError::InvalidImage(format!(
                    "unknown FDT token {other:#010x} at offset {}",
                    pos - 4
                )));
            }
        }
    }

    Ok(out)
}

fn extract_root_model_and_compatible(dtb: &[u8]) -> (Option<String>, Vec<String>) {
    let Ok(hdr) = FdtHeader::parse(dtb) else {
        return (None, Vec::new());
    };
    let struct_start = hdr.off_dt_struct as usize;
    let Some(struct_end) = struct_start
        .checked_add(hdr.size_dt_struct as usize)
        .filter(|&e| e <= dtb.len())
    else {
        return (None, Vec::new());
    };
    let strings_start = hdr.off_dt_strings as usize;
    let Some(strings_end) = strings_start
        .checked_add(hdr.size_dt_strings as usize)
        .filter(|&e| e <= dtb.len())
    else {
        return (None, Vec::new());
    };
    let strings = &dtb[strings_start..strings_end];

    let mut pos = struct_start;
    let mut depth = 0usize;
    let mut model = None;
    let mut compatible = Vec::new();

    while pos + 4 <= struct_end {
        let token = u32::from_be_bytes(dtb[pos..pos + 4].try_into().unwrap());
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let Some(rel_end) = dtb[pos..struct_end].iter().position(|&b| b == 0) else {
                    break;
                };
                pos = align4(pos + rel_end + 1);
                depth += 1;
            }
            FDT_END_NODE => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            FDT_PROP => {
                if pos + 8 > struct_end {
                    break;
                }
                let val_len = u32::from_be_bytes(dtb[pos..pos + 4].try_into().unwrap()) as usize;
                let name_off = u32::from_be_bytes(dtb[pos + 4..pos + 8].try_into().unwrap()) as usize;
                pos += 8;
                if pos + val_len > struct_end {
                    break;
                }
                let val = &dtb[pos..pos + val_len];
                pos = align4(pos + val_len);

                if depth == 1 {
                    if let Ok(name) = read_cstr(strings, name_off) {
                        if name == "model" {
                            if let Some(strs) = parse_string_list(val) {
                                model = strs.into_iter().next();
                            }
                        } else if name == "compatible" {
                            if let Some(strs) = parse_string_list(val) {
                                compatible = strs;
                            }
                        }
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }

    (model, compatible)
}

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_cstr(strings: &[u8], off: usize) -> Result<&str> {
    if off >= strings.len() {
        return Err(AmgError::InvalidImage(format!(
            "FDT string offset {off} out of bounds"
        )));
    }
    let slice = &strings[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end])
        .map_err(|_| AmgError::InvalidImage("non-UTF8 FDT string".to_string()))
}

fn parse_string_list(val: &[u8]) -> Option<Vec<String>> {
    if val.is_empty() || *val.last()? != 0 {
        return None;
    }
    let mut list = Vec::new();
    for part in val[..val.len() - 1].split(|&b| b == 0) {
        if part.is_empty() {
            return None;
        }
        if !part.iter().all(|&b| (0x20..=0x7E).contains(&b) || b == b'\t') {
            return None;
        }
        list.push(std::str::from_utf8(part).ok()?.to_string());
    }
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

fn format_prop_value(val: &[u8]) -> String {
    if let Some(strs) = parse_string_list(val) {
        return strs
            .into_iter()
            .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(", ");
    }
    if val.len().is_multiple_of(4) {
        let cells: Vec<String> = val
            .chunks_exact(4)
            .map(|c| format!("{:#x}", u32::from_be_bytes(c.try_into().unwrap())))
            .collect();
        return format!("<{}>", cells.join(" "));
    }
    let hex_bytes: Vec<String> = val.iter().map(|b| format!("{b:02x}")).collect();
    format!("[{}]", hex_bytes.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Build a minimal valid big-endian FDT blob with `model`, `compatible`, and `#address-cells`.
    pub(crate) fn build_test_fdt(model: &str, compatible: &str) -> Vec<u8> {
        let mut strings = Vec::new();
        let off_model = strings.len() as u32;
        strings.extend_from_slice(b"model\0");
        let off_compat = strings.len() as u32;
        strings.extend_from_slice(b"compatible\0");
        let off_addr = strings.len() as u32;
        strings.extend_from_slice(b"#address-cells\0");

        let mut dt_struct = Vec::new();
        // Root node ""
        dt_struct.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
        dt_struct.extend_from_slice(&[0, 0, 0, 0]);

        // model property
        let mut m_val = model.as_bytes().to_vec();
        m_val.push(0);
        dt_struct.extend_from_slice(&FDT_PROP.to_be_bytes());
        dt_struct.extend_from_slice(&(m_val.len() as u32).to_be_bytes());
        dt_struct.extend_from_slice(&off_model.to_be_bytes());
        dt_struct.extend_from_slice(&m_val);
        dt_struct.resize(align4(dt_struct.len()), 0);

        // compatible property
        let mut c_val = compatible.as_bytes().to_vec();
        c_val.push(0);
        dt_struct.extend_from_slice(&FDT_PROP.to_be_bytes());
        dt_struct.extend_from_slice(&(c_val.len() as u32).to_be_bytes());
        dt_struct.extend_from_slice(&off_compat.to_be_bytes());
        dt_struct.extend_from_slice(&c_val);
        dt_struct.resize(align4(dt_struct.len()), 0);

        // #address-cells = <2>
        dt_struct.extend_from_slice(&FDT_PROP.to_be_bytes());
        dt_struct.extend_from_slice(&4u32.to_be_bytes());
        dt_struct.extend_from_slice(&off_addr.to_be_bytes());
        dt_struct.extend_from_slice(&2u32.to_be_bytes());

        // End root node + FDT_END
        dt_struct.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        dt_struct.extend_from_slice(&FDT_END.to_be_bytes());

        let off_mem_rsvmap = FDT_HEADER_SIZE as u32;
        let mem_rsvmap = [0u8; 16];
        let off_dt_struct = off_mem_rsvmap + mem_rsvmap.len() as u32;
        let off_dt_strings = off_dt_struct + dt_struct.len() as u32;
        let totalsize = off_dt_strings + strings.len() as u32;

        let mut out = Vec::with_capacity(totalsize as usize);
        out.extend_from_slice(&FDT_MAGIC);
        out.extend_from_slice(&totalsize.to_be_bytes());
        out.extend_from_slice(&off_dt_struct.to_be_bytes());
        out.extend_from_slice(&off_dt_strings.to_be_bytes());
        out.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
        out.extend_from_slice(&17u32.to_be_bytes());
        out.extend_from_slice(&16u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(strings.len() as u32).to_be_bytes());
        out.extend_from_slice(&(dt_struct.len() as u32).to_be_bytes());
        out.extend_from_slice(&mem_rsvmap);
        out.extend_from_slice(&dt_struct);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn multi_dtb_split_decompile_and_zero_diff_repack() {
        let fdt0 = build_test_fdt("Synaptics Dolphin EVK", "syna,dolphin");
        let fdt1 = build_test_fdt("Google Coral", "google,coral");

        let mut combined = Vec::new();
        combined.extend_from_slice(&fdt0);
        combined.extend_from_slice(&[0u8; 8]); // inter-DTB alignment gap
        combined.extend_from_slice(&fdt1);

        let info = inspect_dtb_bytes(&combined).unwrap();
        assert_eq!(info.dtb_count, 2);
        assert_eq!(info.entries[0].model.as_deref(), Some("Synaptics Dolphin EVK"));
        assert_eq!(info.entries[1].compatible, vec!["google,coral"]);

        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let entries = unpack_dtb_blob(&combined, &out_dir, "dtb").unwrap();
        assert_eq!(entries.len(), 2);

        let dts0 = fs::read_to_string(out_dir.join("dtb.0.dts")).unwrap();
        assert!(dts0.contains("/dts-v1/;"));
        assert!(dts0.contains("model = \"Synaptics Dolphin EVK\";"));
        assert!(dts0.contains("#address-cells = <0x2>;"));

        let repacked = pack_dtb_blob(&out_dir, &entries).unwrap();
        assert_eq!(repacked, combined);
    }

    #[test]
    fn pack_dtb_recompiles_unmodified_dts_when_dtb_missing() {
        let tmp = TempDir::new().unwrap();
        let seed_dts = tmp.path().join("seed.dts");
        fs::write(
            &seed_dts,
            "/dts-v1/;\n\n/ {\n\tcompatible = \"amg,test\";\n\tmodel = \"AMG Test\";\n};\n",
        )
        .unwrap();
        let Ok(orig_dtb) = compile_dts_with_dtc(&seed_dts) else {
            // `dtc` not installed on this host; skip compiler verification.
            return;
        };

        let out_dir = tmp.path().join("out");
        let entries = unpack_dtb_blob(&orig_dtb, &out_dir, "dtb").unwrap();
        let dtb_path = out_dir.join(&entries[0].dtb_file);
        let dts_path = out_dir.join(&entries[0].dts_file);

        // 1. Both exist, DTS unmodified -> reuses DTB
        assert_eq!(pack_dtb_blob(&out_dir, &entries).unwrap(), orig_dtb);

        // 2. DTB deleted, DTS unmodified -> recompiles from unmodified DTS via dtc
        fs::remove_file(&dtb_path).unwrap();
        let rebuilt_from_dts = pack_dtb_blob(&out_dir, &entries).unwrap();
        assert_eq!(rebuilt_from_dts, orig_dtb);

        // 3. Both deleted -> explicit error naming both missing files
        let dts_backup = fs::read(&dts_path).unwrap();
        fs::remove_file(&dts_path).unwrap();
        let err = pack_dtb_blob(&out_dir, &entries).unwrap_err().to_string();
        assert!(err.contains("missing both DTB"), "unexpected error: {err}");

        // 4. DTB restored, DTS absent -> uses DTB
        fs::write(&dtb_path, &orig_dtb).unwrap();
        assert_eq!(pack_dtb_blob(&out_dir, &entries).unwrap(), orig_dtb);

        // 5. DTB deleted, DTS modified -> recompiles modified DTS
        fs::remove_file(&dtb_path).unwrap();
        let mut modified_dts = String::from_utf8(dts_backup).unwrap();
        modified_dts = modified_dts.replace("AMG Test", "AMG Edited");
        fs::write(&dts_path, modified_dts).unwrap();
        let edited_dtb = pack_dtb_blob(&out_dir, &entries).unwrap();
        assert_ne!(edited_dtb, orig_dtb);
        let edited_info = inspect_dtb_bytes(&edited_dtb).unwrap();
        assert_eq!(edited_info.entries[0].model.as_deref(), Some("AMG Edited"));
    }
}
