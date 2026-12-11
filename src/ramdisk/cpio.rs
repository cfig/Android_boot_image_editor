use std::collections::{BTreeMap, HashMap};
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

/// Serializable per-entry metadata stored in `amg.json` so permissions, ownership,
/// symlinks, and device nodes survive unpack -> edit -> repack without root privileges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpioEntryMeta {
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub mtime: u32,
    #[serde(default)]
    pub rdevmajor: u32,
    #[serde(default)]
    pub rdevminor: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

impl CpioEntryMeta {
    pub fn file_type(&self) -> u32 {
        self.mode & S_IFMT
    }

    pub fn is_special_node(&self) -> bool {
        matches!(self.file_type(), S_IFCHR | S_IFBLK | S_IFIFO | S_IFSOCK)
    }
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
    let mut entries = Vec::new();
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
            // Continue scanning in case another concatenated CPIO archive follows.
            continue;
        }

        let Some(norm_path) = normalize_cpio_path(name_str)? else {
            // Skip root "." entry itself.
            continue;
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
    }

    Ok(entries)
}

/// Serialize a list of `CpioEntry` items into a canonical CPIO `newc` (`070701`) archive.
pub fn write_cpio(entries: &[CpioEntry]) -> Result<Vec<u8>> {
    let mut out = Vec::new();

    for entry in entries {
        write_cpio_record(&mut out, entry)?;
    }

    // Append TRAILER!!! record.
    let trailer = CpioEntry {
        path: CPIO_TRAILER.to_string(),
        ino: 0,
        mode: 0,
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
    write_cpio_record(&mut out, &trailer)?;

    Ok(out)
}

fn write_cpio_record(out: &mut Vec<u8>, entry: &CpioEntry) -> Result<()> {
    let name_bytes = entry.path.as_bytes();
    let namesize = u32::try_from(name_bytes.len() + 1)
        .map_err(|_| AmgError::Cpio("entry path too long".to_string()))?;
    let filesize = u32::try_from(entry.data.len())
        .map_err(|_| AmgError::Cpio("entry data exceeds 4 GiB CPIO limit".to_string()))?;

    let header = format!(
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
    );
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
    fs::create_dir_all(out_dir)?;

    let mut metas = Vec::with_capacity(entries.len());

    for entry in entries {
        let target = out_dir.join(&entry.path);
        let mut link_target = None;

        match entry.file_type() {
            S_IFDIR => {
                fs::create_dir_all(&target)?;
            }
            S_IFREG => {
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
                create_symlink(&link_str, &target)?;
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
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            mtime: entry.mtime,
            rdevmajor: entry.rdevmajor,
            rdevminor: entry.rdevminor,
            link_target,
        });
    }

    // Apply directory permissions after children are created so read-only dirs don't block writes.
    for entry in entries.iter().rev() {
        if entry.is_dir() {
            let target = out_dir.join(&entry.path);
            apply_best_effort_permissions(&target, entry.mode, true);
        }
    }

    Ok(metas)
}

/// Build a canonical list of `CpioEntry` items by scanning `dir` and reconciling with `saved_meta`.
///
/// - Existing files/dirs/symlinks keep their original `uid`, `gid`, `mode`, `mtime` from `saved_meta`.
/// - Newly created files/dirs/symlinks on disk are included with sensible defaults (`uid=0, gid=0`).
/// - Deleted files/dirs/symlinks are omitted.
/// - Special nodes (char/block devices, FIFOs, sockets) from `saved_meta` are preserved automatically.
pub fn collect_entries(dir: &Path, saved_meta: &[CpioEntryMeta]) -> Result<Vec<CpioEntry>> {
    if !dir.is_dir() {
        return Err(AmgError::InvalidArgument(format!(
            "ramdisk directory does not exist: {}",
            dir.display()
        )));
    }

    let meta_map: HashMap<&str, &CpioEntryMeta> =
        saved_meta.iter().map(|m| (m.path.as_str(), m)).collect();

    let mut disk_entries: BTreeMap<String, CpioEntry> = BTreeMap::new();
    walk_dir(dir, dir, &meta_map, &mut disk_entries)?;

    // Re-insert special nodes (e.g., dev/console, dev/null) that live only in metadata.
    for meta in saved_meta {
        if meta.is_special_node() && !disk_entries.contains_key(&meta.path) {
            disk_entries.insert(
                meta.path.clone(),
                CpioEntry {
                    path: meta.path.clone(),
                    ino: 0,
                    mode: meta.mode,
                    uid: meta.uid,
                    gid: meta.gid,
                    nlink: 1,
                    mtime: meta.mtime,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: meta.rdevmajor,
                    rdevminor: meta.rdevminor,
                    data: Vec::new(),
                },
            );
        }
    }

    // Compute accurate nlink for directories (2 + direct subdirectories) and sequential ino.
    let mut subdir_counts: HashMap<String, u32> = HashMap::new();
    for entry in disk_entries.values() {
        if entry.is_dir() {
            if let Some((parent, _)) = entry.path.rsplit_once('/') {
                *subdir_counts.entry(parent.to_string()).or_insert(0) += 1;
            }
        }
    }

    let mut result = Vec::with_capacity(disk_entries.len());
    let mut next_ino: u32 = 300_000;
    for (_, mut entry) in disk_entries {
        entry.ino = next_ino;
        next_ino += 1;
        entry.nlink = if entry.is_dir() {
            2 + subdir_counts.get(&entry.path).copied().unwrap_or(0)
        } else {
            1
        };
        result.push(entry);
    }

    Ok(result)
}

fn walk_dir(
    root: &Path,
    current: &Path,
    meta_map: &HashMap<&str, &CpioEntryMeta>,
    out: &mut BTreeMap<String, CpioEntry>,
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
        let saved = meta_map.get(rel_str.as_str()).copied();

        if fs_meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)?;
            let target_bytes = link_target.to_string_lossy().as_bytes().to_vec();
            let (mode, uid, gid, mtime) = match saved {
                Some(m) if (m.mode & S_IFMT) == S_IFLNK => (m.mode, m.uid, m.gid, m.mtime),
                _ => (S_IFLNK | 0o777, 0, 0, 0),
            };
            out.insert(
                rel_str.clone(),
                CpioEntry {
                    path: rel_str,
                    ino: 0,
                    mode,
                    uid,
                    gid,
                    nlink: 1,
                    mtime,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: target_bytes,
                },
            );
        } else if fs_meta.is_dir() {
            let (mode, uid, gid, mtime) = match saved {
                Some(m) if (m.mode & S_IFMT) == S_IFDIR => (m.mode, m.uid, m.gid, m.mtime),
                _ => (S_IFDIR | default_dir_perm(&fs_meta), 0, 0, 0),
            };
            out.insert(
                rel_str.clone(),
                CpioEntry {
                    path: rel_str,
                    ino: 0,
                    mode,
                    uid,
                    gid,
                    nlink: 2,
                    mtime,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data: Vec::new(),
                },
            );
            walk_dir(root, &path, meta_map, out)?;
        } else if fs_meta.is_file() {
            let data = fs::read(&path)?;
            let (mode, uid, gid, mtime) = match saved {
                Some(m) if (m.mode & S_IFMT) == S_IFREG => (m.mode, m.uid, m.gid, m.mtime),
                _ => (S_IFREG | default_file_perm(&fs_meta), 0, 0, 0),
            };
            out.insert(
                rel_str.clone(),
                CpioEntry {
                    path: rel_str,
                    ino: 0,
                    mode,
                    uid,
                    gid,
                    nlink: 1,
                    mtime,
                    devmajor: 0,
                    devminor: 0,
                    rdevmajor: 0,
                    rdevminor: 0,
                    data,
                },
            );
        }
    }

    Ok(())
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
fn create_symlink(original: &str, link: &Path) -> Result<()> {
    std::os::unix::fs::symlink(original, link)?;
    Ok(())
}

#[cfg(windows)]
fn create_symlink(original: &str, link: &Path) -> Result<()> {
    // On Windows without Developer Mode, symlink creation may fail with privilege error.
    // Ignore privilege errors gracefully since the symlink target is preserved in metadata.
    let _ = std::os::windows::fs::symlink_file(original, link);
    Ok(())
}

#[cfg(unix)]
fn default_file_perm(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn default_file_perm(_meta: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(unix)]
fn default_dir_perm(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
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
}
