use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};

/// SVR4 portable CPIO `newc` (without CRC) and `crc` magic headers.
const CPIO_MAGIC_NEWC: &[u8; 6] = b"070701";
const CPIO_MAGIC_CRC: &[u8; 6] = b"070702";
const CPIO_HEADER_LEN: usize = 110;
const CPIO_TRAILER: &str = "TRAILER!!!";

/// POSIX file type masks and constants.
pub const S_IFMT: u32 = 0o170000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFSOCK: u32 = 0o140000;

/// A single parsed CPIO `newc` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    pub path: String,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    pub data: Vec<u8>,
}

impl CpioEntry {
    pub fn file_type(&self) -> u32 {
        self.mode & S_IFMT
    }

    pub fn is_dir(&self) -> bool {
        self.file_type() == S_IFDIR
    }

    pub fn is_regular(&self) -> bool {
        self.file_type() == S_IFREG
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type() == S_IFLNK
    }

    pub fn is_special_node(&self) -> bool {
        matches!(self.file_type(), S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Serializable per-entry metadata stored in `amg.json` so permissions, ownership,
/// symlinks, device nodes, and original archive layout survive unpack -> edit -> repack
/// without root privileges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpioEntryMeta {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ino: Option<u32>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nlink: Option<u32>,
    #[serde(default)]
    pub mtime: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub devmajor: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub devminor: u32,
    #[serde(default)]
    pub rdevmajor: u32,
    #[serde(default)]
    pub rdevminor: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// True when the symlink could not be materialized on disk (e.g. Windows without Developer Mode)
    /// and must be reconstructed from `link_target` during `pack`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub symlink_virtual: bool,
    /// Hex-encoded original payload for an earlier duplicate `S_IFREG` entry whose
    /// file on disk was overwritten by a later entry at the same path with different bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadowed_data_hex: Option<String>,
}

impl CpioEntryMeta {
    pub fn file_type(&self) -> u32 {
        self.mode & S_IFMT
    }

    pub fn is_special_node(&self) -> bool {
        matches!(self.file_type(), S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
    }

    pub fn wire_path(&self) -> &str {
        self.raw_path.as_deref().unwrap_or(&self.path)
    }
}

/// Intermediate `TRAILER!!!` boundary inside a concatenated CPIO archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpioTrailerBreak {
    pub after_entry_index: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub pad_bytes: usize,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ino: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mode: u32,
}

/// Wire-format options for lossless CPIO repacking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpioWriteOptions {
    pub uppercase_hex: bool,
    pub pad_block_size: usize,
    pub trailing_nul_bytes: usize,
    pub trailer_ino: u32,
    pub trailer_mode: u32,
    pub trailer_breaks: Vec<CpioTrailerBreak>,
}

/// Full result of parsing a CPIO archive including wire-format layout metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCpio {
    pub entries: Vec<CpioEntry>,
    pub raw_paths: Vec<Option<String>>,
    pub options: CpioWriteOptions,
}

/// Align `offset` up to the next 4-byte boundary.
#[inline]
fn align4(offset: usize) -> usize {
    (offset + 3) & !3
}

/// Parse an 8-character ASCII hex field from a CPIO header.
fn parse_hex_u32(bytes: &[u8], field: &str) -> Result<u32> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| AmgError::Cpio(format!("non-UTF8 hex in field {field}")))?;
    u32::from_str_radix(s, 16)
        .map_err(|_| AmgError::Cpio(format!("invalid hex '{s}' in field {field}")))
}

/// Normalize a CPIO path to a clean relative path without leading `/` or `./`.
/// Rejects path traversal (`..`).
pub fn normalize_cpio_path(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim_start_matches('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(s) => {
                let s_str = s
                    .to_str()
                    .ok_or_else(|| AmgError::Cpio(format!("non-UTF8 path component in '{raw}'")))?;
                if !s_str.is_empty() {
                    parts.push(s_str);
                }
            }
            Component::CurDir => {}
            Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(AmgError::Cpio(format!(
                    "unsafe path traversal in CPIO entry: '{raw}'"
                )));
            }
        }
    }

    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(parts.join("/")))
    }
}

/// Parse a CPIO `newc`/`crc` archive buffer into a list of entries.
///
/// Supports concatenated CPIO archives separated by zero padding (used by Linux initramfs).
pub fn parse_cpio(data: &[u8]) -> Result<Vec<CpioEntry>> {
    Ok(parse_cpio_archive(data)?.entries)
}

/// Parse a CPIO `newc`/`crc` archive buffer along with its exact wire-format layout
/// (hex case, raw entry names, intermediate `TRAILER!!!` breaks, and trailing padding).
pub fn parse_cpio_archive(data: &[u8]) -> Result<ParsedCpio> {
    let mut entries = Vec::new();
    let mut raw_paths = Vec::new();
    let mut trailer_breaks = Vec::new();
    let mut uppercase_hex = false;
    let mut checked_hex = false;
    let mut pad_block_size = 0usize;
    let mut trailing_nul_bytes = 0usize;
    let mut trailer_ino = 0u32;
    let mut trailer_mode = 0u32;
    let mut pos = 0usize;

    while pos < data.len() {
        // Skip NUL padding between concatenated CPIO archives or at end of buffer.
        while pos < data.len() && data[pos] == 0 {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }

        if pos + CPIO_HEADER_LEN > data.len() {
            return Err(AmgError::Cpio(format!(
                "truncated CPIO header at offset {pos}"
            )));
        }

        let hdr = &data[pos..pos + CPIO_HEADER_LEN];
        let magic = &hdr[0..6];
        if magic != CPIO_MAGIC_NEWC && magic != CPIO_MAGIC_CRC {
            return Err(AmgError::Cpio(format!(
                "invalid CPIO magic at offset {pos}: {:02x?}",
                magic
            )));
        }

        if !checked_hex {
            if hdr[6..102].iter().any(|b| matches!(b, b'A'..=b'F')) {
                uppercase_hex = true;
                checked_hex = true;
            } else if hdr[6..102].iter().any(|b| matches!(b, b'a'..=b'f')) {
                checked_hex = true;
            }
        }

        let ino = parse_hex_u32(&hdr[6..14], "ino")?;
        let mode = parse_hex_u32(&hdr[14..22], "mode")?;
        let uid = parse_hex_u32(&hdr[22..30], "uid")?;
        let gid = parse_hex_u32(&hdr[30..38], "gid")?;
        let nlink = parse_hex_u32(&hdr[38..46], "nlink")?;
        let mtime = parse_hex_u32(&hdr[46..54], "mtime")?;
        let filesize = parse_hex_u32(&hdr[54..62], "filesize")? as usize;
        let devmajor = parse_hex_u32(&hdr[62..70], "devmajor")?;
        let devminor = parse_hex_u32(&hdr[70..78], "devminor")?;
        let rdevmajor = parse_hex_u32(&hdr[78..86], "rdevmajor")?;
        let rdevminor = parse_hex_u32(&hdr[86..94], "rdevminor")?;
        let namesize = parse_hex_u32(&hdr[94..102], "namesize")? as usize;
        // hdr[102..110] is check (unused in newc)

        if namesize == 0 {
            return Err(AmgError::Cpio(format!("zero namesize at offset {pos}")));
        }

        let name_start = pos + CPIO_HEADER_LEN;
        let name_end = name_start + namesize;
        if name_end > data.len() {
            return Err(AmgError::Cpio(format!(
                "truncated CPIO entry name at offset {pos}"
            )));
        }

        let name_bytes = &data[name_start..name_end];
        let name_str = std::str::from_utf8(name_bytes.strip_suffix(b"\0").unwrap_or(name_bytes))
            .map_err(|_| AmgError::Cpio(format!("non-UTF8 entry name at offset {pos}")))?;

        let data_start = pos + align4(CPIO_HEADER_LEN + namesize);
        let data_end = data_start + filesize;
        if data_end > data.len() {
            return Err(AmgError::Cpio(format!(
                "truncated CPIO data for '{name_str}': need {filesize} bytes"
            )));
        }

        pos = data_start + align4(filesize);

        if name_str == CPIO_TRAILER {
            let nul_start = pos;
            while pos < data.len() && data[pos] == 0 {
                pos += 1;
            }
            let nul_count = pos - nul_start;
            if pos < data.len() {
                // Another concatenated CPIO archive follows.
                trailer_breaks.push(CpioTrailerBreak {
                    after_entry_index: entries.len(),
                    pad_bytes: nul_count,
                    ino,
                    mode,
                });
            } else {
                trailer_ino = ino;
                trailer_mode = mode;
                if nul_count > 0 {
                    if data.len() % 512 == 0 && nul_count < 512 {
                        pad_block_size = 512;
                    } else if data.len() % 256 == 0 && nul_count < 256 {
                        pad_block_size = 256;
                    } else {
                        trailing_nul_bytes = nul_count;
                    }
                }
            }
            continue;
        }

        let norm_path = match normalize_cpio_path(name_str)? {
            Some(p) => p,
            None if (mode & S_IFMT) == S_IFDIR => ".".to_string(),
            None => continue,
        };

        let raw_path = if name_str != norm_path {
            Some(name_str.to_string())
        } else {
            None
        };

        entries.push(CpioEntry {
            path: norm_path,
            ino,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            data: data[data_start..data_end].to_vec(),
        });
        raw_paths.push(raw_path);
    }

    Ok(ParsedCpio {
        entries,
        raw_paths,
        options: CpioWriteOptions {
            uppercase_hex,
            pad_block_size,
            trailing_nul_bytes,
            trailer_ino,
            trailer_mode,
            trailer_breaks,
        },
    })
}

/// Serialize a list of `CpioEntry` items into a canonical CPIO `newc` (`070701`) archive.
pub fn write_cpio(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    write_cpio_with_options(entries, &CpioWriteOptions::default())
}

/// Serialize `entries` into a CPIO `newc` (`070701`) archive honoring exact wire-format options
/// (hex case, intermediate `TRAILER!!!` breaks, and trailing NUL padding).
pub fn write_cpio_with_options(
    entries: &[CpioEntry],
    options: &CpioWriteOptions,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let make_trailer = |ino: u32, mode: u32| CpioEntry {
        path: CPIO_TRAILER.to_string(),
        ino,
        mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        data: Vec::new(),
    };

    let mut break_idx = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        while break_idx < options.trailer_breaks.len()
            && options.trailer_breaks[break_idx].after_entry_index == idx
        {
            let brk = &options.trailer_breaks[break_idx];
            let mid_trailer = make_trailer(brk.ino, brk.mode);
            write_cpio_record(&mut out, &mid_trailer, options.uppercase_hex)?;
            if brk.pad_bytes > 0 {
                out.resize(out.len() + brk.pad_bytes, 0);
            }
            break_idx += 1;
        }
        write_cpio_record(&mut out, entry, options.uppercase_hex)?;
    }

    // Append final TRAILER!!! record.
    let final_trailer = make_trailer(options.trailer_ino, options.trailer_mode);
    write_cpio_record(&mut out, &final_trailer, options.uppercase_hex)?;

    if options.pad_block_size > 0 {
        let rem = out.len() % options.pad_block_size;
        if rem != 0 {
            out.resize(out.len() + (options.pad_block_size - rem), 0);
        }
    } else if options.trailing_nul_bytes > 0 {
        out.resize(out.len() + options.trailing_nul_bytes, 0);
    }

    Ok(out)
}

fn write_cpio_record(out: &mut Vec<u8>, entry: &CpioEntry, uppercase_hex: bool) -> Result<()> {
    let name_bytes = entry.path.as_bytes();
    let namesize = u32::try_from(name_bytes.len() + 1)
        .map_err(|_| AmgError::Cpio("entry path too long".to_string()))?;
    let filesize = u32::try_from(entry.data.len())
        .map_err(|_| AmgError::Cpio("entry data exceeds 4 GiB CPIO limit".to_string()))?;

    let header = if uppercase_hex {
        format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            entry.ino,
            entry.mode,
            entry.uid,
            entry.gid,
            entry.nlink,
            entry.mtime,
            filesize,
            entry.devmajor,
            entry.devminor,
            entry.rdevmajor,
            entry.rdevminor,
            namesize,
            0u32,
        )
    } else {
        format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            entry.ino,
            entry.mode,
            entry.uid,
            entry.gid,
            entry.nlink,
            entry.mtime,
            filesize,
            entry.devmajor,
            entry.devminor,
            entry.rdevmajor,
            entry.rdevminor,
            namesize,
            0u32,
        )
    };
    debug_assert_eq!(header.len(), CPIO_HEADER_LEN);

    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);

    // Pad header + name to 4-byte boundary.
    let name_pad = align4(CPIO_HEADER_LEN + name_bytes.len() + 1)
        - (CPIO_HEADER_LEN + name_bytes.len() + 1);
    out.resize(out.len() + name_pad, 0);

    out.extend_from_slice(&entry.data);

    // Pad data to 4-byte boundary.
    let data_pad = align4(entry.data.len()) - entry.data.len();
    out.resize(out.len() + data_pad, 0);

    Ok(())
}

/// Extract parsed CPIO entries into `out_dir`, returning metadata for lossless repacking.
pub fn extract_entries(entries: &[CpioEntry], out_dir: &Path) -> Result<Vec<CpioEntryMeta>> {
    extract_entries_with_raw(entries, &[], out_dir)
}

/// Extract parsed CPIO entries into `out_dir`, preserving optional raw wire paths and
/// exact `ino`/`nlink`/`devmajor`/`devminor` metadata for byte-for-byte repacking.
pub fn extract_entries_with_raw(
    entries: &[CpioEntry],
    raw_paths: &[Option<String>],
    out_dir: &Path,
) -> Result<Vec<CpioEntryMeta>> {
    fs::create_dir_all(out_dir)?;

    // Track the final occurrence index for each normalized path so earlier shadowed
    // regular-file entries with distinct payloads can preserve their bytes in metadata.
    let mut last_path_idx: HashMap<&str, usize> = HashMap::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        last_path_idx.insert(entry.path.as_str(), idx);
    }

    let mut metas = Vec::with_capacity(entries.len());

    for (idx, entry) in entries.iter().enumerate() {
        let target = out_dir.join(&entry.path);
        let mut link_target = None;
        let mut symlink_virtual = false;
        let mut shadowed_data_hex = None;

        match entry.file_type() {
            S_IFDIR => {
                if entry.path != "." {
                    fs::create_dir_all(&target)?;
                }
            }
            S_IFREG => {
                if let Some(&last_idx) = last_path_idx.get(entry.path.as_str()) {
                    if last_idx != idx {
                        let last_entry = &entries[last_idx];
                        if !(last_entry.is_regular() && last_entry.data == entry.data) {
                            shadowed_data_hex = Some(hex::encode(&entry.data));
                        }
                    }
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&target, &entry.data)?;
                apply_best_effort_permissions(&target, entry.mode, false);
            }
            S_IFLNK => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let link_str = String::from_utf8(entry.data.clone()).map_err(|_| {
                    AmgError::Cpio(format!("non-UTF8 symlink target for '{}'", entry.path))
                })?;
                if target.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&target);
                }
                let created = create_symlink(&link_str, &target)?;
                symlink_virtual = !created;
                link_target = Some(link_str);
            }
            S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK => {
                // Device nodes / FIFOs / sockets cannot be reliably created without root
                // (or on Windows). We preserve them faithfully in `CpioEntryMeta` and
                // recreate them in the CPIO stream during `pack`.
            }
            other => {
                return Err(AmgError::Cpio(format!(
                    "unsupported file type 0o{other:o} for '{}'",
                    entry.path
                )));
            }
        }

        metas.push(CpioEntryMeta {
            path: entry.path.clone(),
            raw_path: raw_paths.get(idx).cloned().flatten(),
            ino: Some(entry.ino),
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            nlink: Some(entry.nlink),
            mtime: entry.mtime,
            devmajor: entry.devmajor,
            devminor: entry.devminor,
            rdevmajor: entry.rdevmajor,
            rdevminor: entry.rdevminor,
            link_target,
            symlink_virtual,
            shadowed_data_hex,
        });
    }

    // Apply directory permissions after children are created so read-only dirs don't block writes.
    for entry in entries.iter().rev() {
        if entry.is_dir() && entry.path != "." {
            let target = out_dir.join(&entry.path);
            apply_best_effort_permissions(&target, entry.mode, true);
        }
    }

    Ok(metas)
}

enum DiskItem {
    Dir { perm: u32 },
    File { data: Vec<u8>, perm: u32 },
    Symlink { target: Vec<u8> },
}

impl DiskItem {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }
}

/// Build a `CpioEntry` list by scanning `dir` and reconciling with `saved_meta`.
///
/// - Existing files/dirs/symlinks keep their original order (including duplicate entries),
///   `ino`, `nlink`, `uid`, `gid`, `mode`, `mtime`, `devmajor`, `devminor`, and `raw_path`.
/// - Newly created files/dirs/symlinks on disk are appended in sorted order with sensible defaults.
/// - Deleted files/dirs/symlinks are omitted.
/// - Special nodes (char/block devices, FIFOs, sockets) from `saved_meta` are preserved automatically.
pub fn collect_entries(dir: &Path, saved_meta: &[CpioEntryMeta]) -> Result<Vec<CpioEntry>> {
    let (entries, _) = collect_entries_with_breaks(dir, saved_meta, &[])?;
    Ok(entries)
}

/// Like [`collect_entries`], also remapping intermediate `TRAILER!!!` break indices
/// when entries are added or removed.
pub fn collect_entries_with_breaks(
    dir: &Path,
    saved_meta: &[CpioEntryMeta],
    original_breaks: &[CpioTrailerBreak],
) -> Result<(Vec<CpioEntry>, Vec<CpioTrailerBreak>)> {
    if !dir.is_dir() {
        return Err(AmgError::InvalidArgument(format!(
            "ramdisk directory does not exist: {}",
            dir.display()
        )));
    }

    let mut disk_map: BTreeMap<String, DiskItem> = BTreeMap::new();
    walk_dir_items(dir, dir, &mut disk_map)?;

    // Precompute subdirectory counts for fallback nlink calculation (new dirs or legacy manifests).
    let mut subdir_counts: HashMap<String, u32> = HashMap::new();
    for (path, item) in &disk_map {
        if item.is_dir() {
            if let Some((parent, _)) = path.rsplit_once('/') {
                *subdir_counts.entry(parent.to_string()).or_insert(0) += 1;
            }
        }
    }

    let mut next_ino: u32 = saved_meta
        .iter()
        .filter_map(|m| m.ino)
        .max()
        .map(|m| m.saturating_add(1))
        .unwrap_or(300_000);

    let mut result: Vec<CpioEntry> = Vec::with_capacity(saved_meta.len() + 8);
    let mut adjusted_breaks: Vec<CpioTrailerBreak> = Vec::with_capacity(original_breaks.len());
    let mut consumed: HashSet<String> = HashSet::new();
    let mut break_cursor = 0usize;

    // Pass 1: emit surviving entries from `saved_meta` in their exact original order.
    for (orig_idx, meta) in saved_meta.iter().enumerate() {
        while break_cursor < original_breaks.len()
            && original_breaks[break_cursor].after_entry_index == orig_idx
        {
            adjusted_breaks.push(CpioTrailerBreak {
                after_entry_index: result.len(),
                pad_bytes: original_breaks[break_cursor].pad_bytes,
                ino: original_breaks[break_cursor].ino,
                mode: original_breaks[break_cursor].mode,
            });
            break_cursor += 1;
        }

        if meta.is_special_node() || (meta.path == "." && meta.file_type() == S_IFDIR) {
            let ino = meta.ino.unwrap_or_else(|| {
                let v = next_ino;
                next_ino = next_ino.saturating_add(1);
                v
            });
            let default_nlink = if meta.file_type() == S_IFDIR { 2 } else { 1 };
            result.push(CpioEntry {
                path: meta.wire_path().to_string(),
                ino,
                mode: meta.mode,
                uid: meta.uid,
                gid: meta.gid,
                nlink: meta.nlink.unwrap_or(default_nlink),
                mtime: meta.mtime,
                devmajor: meta.devmajor,
                devminor: meta.devminor,
                rdevmajor: meta.rdevmajor,
                rdevminor: meta.rdevminor,
                data: Vec::new(),
            });
            continue;
        }

        let Some(disk_item) = disk_map.get(&meta.path) else {
            // Preserve virtual symlinks that could not be materialized on Windows without Developer Mode.
            if meta.file_type() == S_IFLNK && meta.symlink_virtual {
                if let Some(ref target_str) = meta.link_target {
                    let ino = meta.ino.unwrap_or_else(|| {
                        let v = next_ino;
                        next_ino = next_ino.saturating_add(1);
                        v
                    });
                    result.push(CpioEntry {
                        path: meta.wire_path().to_string(),
                        ino,
                        mode: meta.mode,
                        uid: meta.uid,
                        gid: meta.gid,
                        nlink: meta.nlink.unwrap_or(1),
                        mtime: meta.mtime,
                        devmajor: meta.devmajor,
                        devminor: meta.devminor,
                        rdevmajor: meta.rdevmajor,
                        rdevminor: meta.rdevminor,
                        data: target_str.as_bytes().to_vec(),
                    });
                }
            }
            // Otherwise deleted on disk by user.
            continue;
        };

        consumed.insert(meta.path.clone());
        let ino = meta.ino.unwrap_or_else(|| {
            let v = next_ino;
            next_ino = next_ino.saturating_add(1);
            v
        });

        if meta.file_type() == S_IFREG {
            if let Some(hex_str) = &meta.shadowed_data_hex {
                let shadowed_data = hex::decode(hex_str).map_err(|e| {
                    AmgError::Cpio(format!(
                        "invalid shadowed_data_hex for '{}': {e}",
                        meta.path
                    ))
                })?;
                result.push(CpioEntry {
                    path: meta.wire_path().to_string(),
                    ino,
                    mode: meta.mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink: meta.nlink.unwrap_or(1),
                    mtime: meta.mtime,
                    devmajor: meta.devmajor,
                    devminor: meta.devminor,
                    rdevmajor: meta.rdevmajor,
                    rdevminor: meta.rdevminor,
                    data: shadowed_data,
                });
                continue;
            }
        }

        match (disk_item, meta.file_type()) {
            (DiskItem::File { data, perm }, S_IFREG) => {
                let mode = reconcile_existing_mode(meta.mode, *perm, false);
                result.push(CpioEntry {
                    path: meta.wire_path().to_string(),
                    ino,
                    mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink: meta.nlink.unwrap_or(1),
                    mtime: meta.mtime,
                    devmajor: meta.devmajor,
                    devminor: meta.devminor,
                    rdevmajor: meta.rdevmajor,
                    rdevminor: meta.rdevminor,
                    data: data.clone(),
                });
            }
            (DiskItem::Dir { perm }, S_IFDIR) => {
                let nlink = meta
                    .nlink
                    .unwrap_or_else(|| 2 + subdir_counts.get(&meta.path).copied().unwrap_or(0));
                let mode = reconcile_existing_mode(meta.mode, *perm, true);
                result.push(CpioEntry {
                    path: meta.wire_path().to_string(),
                    ino,
                    mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink,
                    mtime: meta.mtime,
                    devmajor: meta.devmajor,
                    devminor: meta.devminor,
                    rdevmajor: meta.rdevmajor,
                    rdevminor: meta.rdevminor,
                    data: Vec::new(),
                });
            }
            (DiskItem::Symlink { target }, S_IFLNK) => {
                result.push(CpioEntry {
                    path: meta.wire_path().to_string(),
                    ino,
                    mode: meta.mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink: meta.nlink.unwrap_or(1),
                    mtime: meta.mtime,
                    devmajor: meta.devmajor,
                    devminor: meta.devminor,
                    rdevmajor: meta.rdevmajor,
                    rdevminor: meta.rdevminor,
                    data: target.clone(),
                });
            }
            // Type changed on disk (e.g. file replaced by symlink); emit with new type defaults.
            (DiskItem::File { data, perm }, _) => {
                result.push(CpioEntry {
                    path: meta.path.clone(),
                    ino,
                    mode: S_IFREG | *perm,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: data.clone(),
                });
            }
            (DiskItem::Dir { perm }, _) => {
                result.push(CpioEntry {
                    path: meta.path.clone(),
                    ino,
                    mode: S_IFDIR | *perm,
                    uid: 0,
                    gid: 0,
                    nlink: 2 + subdir_counts.get(&meta.path).copied().unwrap_or(0),
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: Vec::new(),
                });
            }
            (DiskItem::Symlink { target }, _) => {
                result.push(CpioEntry {
                    path: meta.path.clone(),
                    ino,
                    mode: S_IFLNK | 0o777,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: target.clone(),
                });
            }
        }
    }

    // Pass 2: append newly created files/dirs/symlinks not present in `saved_meta`.
    for (path, item) in disk_map {
        if consumed.contains(&path) {
            continue;
        }
        let ino = next_ino;
        next_ino = next_ino.saturating_add(1);
        match item {
            DiskItem::Dir { perm } => {
                let nlink = 2 + subdir_counts.get(&path).copied().unwrap_or(0);
                result.push(CpioEntry {
                    path,
                    ino,
                    mode: S_IFDIR | perm,
                    uid: 0,
                    gid: 0,
                    nlink,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: Vec::new(),
                });
            }
            DiskItem::File { data, perm } => {
                result.push(CpioEntry {
                    path,
                    ino,
                    mode: S_IFREG | perm,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data,
                });
            }
            DiskItem::Symlink { target } => {
                result.push(CpioEntry {
                    path,
                    ino,
                    mode: S_IFLNK | 0o777,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    mtime: 0,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: target,
                });
            }
        }
    }

    Ok((result, adjusted_breaks))
}

fn walk_dir_items(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, DiskItem>,
) -> Result<()> {
    let mut children: Vec<PathBuf> = Vec::new();
    for item in fs::read_dir(current)? {
        children.push(item?.path());
    }
    children.sort();

    for path in children {
        let rel = path
            .strip_prefix(root)
            .map_err(|e| AmgError::Cpio(format!("failed to compute relative path: {e}")))?;
        let rel_str = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");

        let fs_meta = fs::symlink_metadata(&path)?;
        if fs_meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)?;
            out.insert(
                rel_str,
                DiskItem::Symlink {
                    target: link_target.to_string_lossy().as_bytes().to_vec(),
                },
            );
        } else if fs_meta.is_dir() {
            out.insert(
                rel_str,
                DiskItem::Dir {
                    perm: default_dir_perm(&fs_meta),
                },
            );
            walk_dir_items(root, &path, out)?;
        } else if fs_meta.is_file() {
            let data = fs::read(&path)?;
            out.insert(
                rel_str,
                DiskItem::File {
                    data,
                    perm: default_file_perm(&fs_meta),
                },
            );
        }
    }

    Ok(())
}

#[cfg(unix)]
fn reconcile_existing_mode(orig_mode: u32, disk_perm: u32, is_dir: bool) -> u32 {
    let min_owner = if is_dir { 0o700 } else { 0o600 };
    let expected_unpacked = (orig_mode & 0o777) | min_owner;
    if disk_perm == expected_unpacked {
        orig_mode
    } else {
        (orig_mode & S_IFMT) | (disk_perm & 0o7777)
    }
}

#[cfg(not(unix))]
fn reconcile_existing_mode(orig_mode: u32, _disk_perm: u32, _is_dir: bool) -> u32 {
    orig_mode
}

#[cfg(unix)]
fn apply_best_effort_permissions(path: &Path, cpio_mode: u32, is_dir: bool) {
    use std::os::unix::fs::PermissionsExt;
    // Keep owner read/write (and execute for dirs) so the user can always edit unpacked files.
    let min_owner = if is_dir { 0o700 } else { 0o600 };
    let perms = (cpio_mode & 0o777) | min_owner;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(perms));
}

#[cfg(not(unix))]
fn apply_best_effort_permissions(_path: &Path, _cpio_mode: u32, _is_dir: bool) {}

#[cfg(unix)]
fn create_symlink(original: &str, link: &Path) -> Result<bool> {
    std::os::unix::fs::symlink(original, link)?;
    Ok(true)
}

#[cfg(windows)]
fn create_symlink(original: &str, link: &Path) -> Result<bool> {
    // On Windows without Developer Mode, symlink creation may fail with privilege error.
    // Return Ok(false) so the caller marks `symlink_virtual = true` and preserves the
    // symlink from `amg.json` metadata during `pack` instead of silently dropping it.
    match std::os::windows::fs::symlink_file(original, link) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(unix)]
fn default_file_perm(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn default_file_perm(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
fn default_dir_perm(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn default_dir_perm(_meta: &fs::Metadata) -> u32 {
    0o755
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_entries() -> Vec<CpioEntry> {
        vec![
            CpioEntry {
                path: "dev".to_string(),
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
                path: "dev/console".to_string(),
                ino: 2,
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
            CpioEntry {
                path: "init".to_string(),
                ino: 3,
                mode: S_IFREG | 0o750,
                uid: 0,
                gid: 2000,
                nlink: 1,
                mtime: 12345,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"#!/system/bin/sh\necho hello\n".to_vec(),
            },
            CpioEntry {
                path: "sbin".to_string(),
                ino: 4,
                mode: S_IFDIR | 0o750,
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
                path: "sbin/adbd".to_string(),
                ino: 5,
                mode: S_IFLNK | 0o777,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"/system/bin/adbd".to_vec(),
            },
        ]
    }

    #[test]
    fn cpio_write_and_parse_roundtrip() {
        let orig = sample_entries();
        let archive = write_cpio(&orig).unwrap();
        let parsed = parse_cpio(&archive).unwrap();
        assert_eq!(parsed, orig);
    }

    #[test]
    fn cpio_extract_edit_and_repack_preserves_metadata() {
        let orig = sample_entries();
        let archive = write_cpio(&orig).unwrap();
        let parsed = parse_cpio(&archive).unwrap();

        let tmp = TempDir::new().unwrap();
        let rootfs = tmp.path().join("ramdisk");
        let meta = extract_entries(&parsed, &rootfs).unwrap();

        // Simulate user editing an existing file and adding a new file.
        fs::write(rootfs.join("init"), b"#!/system/bin/sh\necho patched\n").unwrap();
        fs::write(rootfs.join("default.prop"), b"ro.debuggable=1\n").unwrap();

        let repacked_entries = collect_entries(&rootfs, &meta).unwrap();
        let repacked_archive = write_cpio(&repacked_entries).unwrap();
        let reparsed = parse_cpio(&repacked_archive).unwrap();

        let by_path: HashMap<&str, &CpioEntry> =
            reparsed.iter().map(|e| (e.path.as_str(), e)).collect();

        // Original permissions/uid/gid on edited file preserved!
        let init = by_path["init"];
        assert_eq!(init.mode, S_IFREG | 0o750);
        assert_eq!(init.uid, 0);
        assert_eq!(init.gid, 2000);
        assert_eq!(init.data, b"#!/system/bin/sh\necho patched\n");

        // Char device node preserved even without root!
        let console = by_path["dev/console"];
        assert_eq!(console.mode, S_IFCHR | 0o600);
        assert_eq!(console.rdevmajor, 5);
        assert_eq!(console.rdevminor, 1);

        // Symlink preserved!
        let adbd = by_path["sbin/adbd"];
        assert_eq!(adbd.mode, S_IFLNK | 0o777);
        assert_eq!(adbd.data, b"/system/bin/adbd");

        // Newly added file picked up!
        let prop = by_path["default.prop"];
        assert_eq!(prop.data, b"ro.debuggable=1\n");
    }

    #[test]
    fn cpio_rejects_path_traversal() {
        let bad = vec![CpioEntry {
            path: "../escape.txt".to_string(),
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
            data: b"evil".to_vec(),
        }];
        let archive = write_cpio(&bad).unwrap();
        let err = parse_cpio(&archive).unwrap_err();
        assert!(err.to_string().contains("unsafe path traversal"));
    }

    #[test]
    fn cpio_handles_concatenated_archives() {
        let part1 = vec![CpioEntry {
            path: "a.txt".to_string(),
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
            data: b"aaa".to_vec(),
        }];
        let part2 = vec![CpioEntry {
            path: "b.txt".to_string(),
            ino: 2,
            mode: S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: b"bbb".to_vec(),
        }];

        let mut combined = write_cpio(&part1).unwrap();
        combined.extend_from_slice(&[0u8; 16]);
        combined.extend_from_slice(&write_cpio(&part2).unwrap());

        let parsed = parse_cpio(&combined).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, "a.txt");
        assert_eq!(parsed[1].path, "b.txt");
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/185:
    /// CPIO archives produced by `find . | cpio -H newc -o` begin with a root `.` directory
    /// entry. Ensure unpack + pack preserves `.` and its metadata byte-for-byte.
    #[test]
    fn issue_185_preserves_cpio_root_dot_entry_zero_diff() {
        let orig_entries = vec![
            CpioEntry {
                path: ".".to_string(),
                ino: 17055798,
                mode: S_IFDIR | 0o775,
                uid: 0,
                gid: 0,
                nlink: 29,
                mtime: 1615195065,
                devmajor: 8,
                devminor: 51,
                rdevmajor: 0,
                rdevminor: 0,
                data: Vec::new(),
            },
            CpioEntry {
                path: "init".to_string(),
                ino: 17055799,
                mode: S_IFREG | 0o750,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 1615195065,
                devmajor: 8,
                devminor: 51,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"#!/bin/sh\n".to_vec(),
            },
        ];
        let orig_cpio = write_cpio(&orig_entries).unwrap();
        let parsed = parse_cpio_archive(&orig_cpio).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].path, ".");
        assert_eq!(parsed.entries[0].ino, 17055798);
        assert_eq!(parsed.entries[0].devmajor, 8);
        assert_eq!(parsed.entries[0].devminor, 51);

        let tmp = tempfile::tempdir().unwrap();
        let metas = extract_entries_with_raw(&parsed.entries, &parsed.raw_paths, tmp.path()).unwrap();
        assert_eq!(metas[0].path, ".");

        let (rebuilt_entries, breaks) =
            collect_entries_with_breaks(tmp.path(), &metas, &parsed.options.trailer_breaks).unwrap();
        let mut opts = parsed.options.clone();
        opts.trailer_breaks = breaks;
        let rebuilt_cpio = write_cpio_with_options(&rebuilt_entries, &opts).unwrap();
        assert_eq!(rebuilt_cpio, orig_cpio);
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/188:
    /// When a CPIO archive contains duplicate regular-file entries at the same path with
    /// distinct payloads (e.g., concatenated base + overlay ramdisk), a no-edit round trip
    /// must preserve each occurrence's original payload instead of overwriting the earlier
    /// entry with the final entry's bytes.
    #[test]
    fn issue_188_preserves_distinct_duplicate_cpio_regular_file_payloads() {
        let first_payload = b".dev/block/by-name/system /system ext4 ro\n".to_vec();
        let second_payload = b"/dev/block/by-name/system /system ext4 ro\n".to_vec();
        assert_ne!(first_payload, second_payload);

        let orig_entries = vec![
            CpioEntry {
                path: "first_stage_ramdisk".to_string(),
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
                path: "first_stage_ramdisk/fstab.ext4".to_string(),
                ino: 11,
                mode: S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: first_payload.clone(),
            },
            CpioEntry {
                path: "first_stage_ramdisk/fstab.ext4".to_string(),
                ino: 22,
                mode: S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: second_payload.clone(),
            },
        ];

        let orig_cpio = write_cpio(&orig_entries).unwrap();
        let parsed = parse_cpio_archive(&orig_cpio).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let metas =
            extract_entries_with_raw(&parsed.entries, &parsed.raw_paths, tmp.path()).unwrap();

        // Earlier shadowed occurrence saves its distinct payload; winning occurrence does not.
        assert!(metas[1].shadowed_data_hex.is_some());
        assert!(metas[2].shadowed_data_hex.is_none());
        // Disk holds the final/winning entry's contents.
        assert_eq!(
            fs::read(tmp.path().join("first_stage_ramdisk/fstab.ext4")).unwrap(),
            second_payload
        );

        // No-edit round trip through JSON manifest reproduces the exact original CPIO bytes.
        let json = serde_json::to_string(&metas).unwrap();
        let reloaded_metas: Vec<CpioEntryMeta> = serde_json::from_str(&json).unwrap();
        let (rebuilt_entries, breaks) =
            collect_entries_with_breaks(tmp.path(), &reloaded_metas, &parsed.options.trailer_breaks)
                .unwrap();
        let mut opts = parsed.options.clone();
        opts.trailer_breaks = breaks;
        let rebuilt_cpio = write_cpio_with_options(&rebuilt_entries, &opts).unwrap();
        assert_eq!(rebuilt_cpio, orig_cpio);

        // Editing the extracted file updates the winning (second) entry while keeping the first.
        let edited_payload = b"/dev/block/by-name/system /system ext4 rw\n".to_vec();
        fs::write(
            tmp.path().join("first_stage_ramdisk/fstab.ext4"),
            &edited_payload,
        )
        .unwrap();
        let (edited_entries, _) =
            collect_entries_with_breaks(tmp.path(), &reloaded_metas, &parsed.options.trailer_breaks)
                .unwrap();
        assert_eq!(edited_entries[1].data, first_payload);
        assert_eq!(edited_entries[2].data, edited_payload);

        // Identical duplicate payloads must NOT bloat manifest with shadowed_data_hex.
        let mut ident_entries = orig_entries.clone();
        ident_entries[1].data = second_payload.clone();
        let ident_tmp = tempfile::tempdir().unwrap();
        let ident_metas = extract_entries(&ident_entries, ident_tmp.path()).unwrap();
        assert!(ident_metas[1].shadowed_data_hex.is_none());
        assert!(ident_metas[2].shadowed_data_hex.is_none());
    }

    #[test]
    fn cpio_virtual_symlink_fallback_prevents_windows_data_loss() {
        let tmp = tempfile::tempdir().unwrap();
        let metas = vec![CpioEntryMeta {
            path: "sbin/su".to_string(),
            raw_path: None,
            ino: Some(42),
            mode: S_IFLNK | 0o777,
            uid: 0,
            gid: 0,
            nlink: Some(1),
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            link_target: Some("/system/bin/su".to_string()),
            symlink_virtual: true,
            shadowed_data_hex: None,
        }];
        // Even though `sbin/su` does not exist on disk (e.g. Windows without Developer Mode),
        // pack must still emit the symlink from `link_target`.
        let (entries, _) = collect_entries_with_breaks(tmp.path(), &metas, &[]).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "sbin/su");
        assert_eq!(entries[0].mode, S_IFLNK | 0o777);
        assert_eq!(entries[0].data, b"/system/bin/su");
    }

    #[cfg(unix)]
    #[test]
    fn cpio_unix_chmod_and_special_permission_bits() {
        use std::os::unix::fs::PermissionsExt;

        let orig_entries = vec![
            CpioEntry {
                path: "su".to_string(),
                ino: 10,
                mode: S_IFREG | 0o4755,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"su_bin".to_vec(),
            },
            CpioEntry {
                path: "init.rc".to_string(),
                ino: 11,
                mode: S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                mtime: 0,
                devmajor: 0,
                devminor: 0,
                rdevmajor: 0,
                rdevminor: 0,
                data: b"on boot\n".to_vec(),
            },
        ];

        let tmp = tempfile::tempdir().unwrap();
        let metas = extract_entries(&orig_entries, tmp.path()).unwrap();

        // Chmod existing `init.rc` from 0644 -> 0755, leave `su` (04755) untouched.
        fs::set_permissions(tmp.path().join("init.rc"), fs::Permissions::from_mode(0o755))
            .unwrap();

        // Add a brand-new executable file.
        let new_file = tmp.path().join("new_tool");
        fs::write(&new_file, b"tool").unwrap();
        fs::set_permissions(&new_file, fs::Permissions::from_mode(0o750)).unwrap();

        let (rebuilt, _) = collect_entries_with_breaks(tmp.path(), &metas, &[]).unwrap();
        let su = rebuilt.iter().find(|e| e.path == "su").unwrap();
        let init_rc = rebuilt.iter().find(|e| e.path == "init.rc").unwrap();
        let tool = rebuilt.iter().find(|e| e.path == "new_tool").unwrap();

        assert_eq!(su.mode, S_IFREG | 0o4755);
        assert_eq!(init_rc.mode, S_IFREG | 0o755);
        assert_eq!(tool.mode, S_IFREG | 0o750);
    }
}
