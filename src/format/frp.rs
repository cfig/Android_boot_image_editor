//! AOSP persistent data block. Payload bytes never enter the manifest.
use crate::error::{AmgError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path};

const SECRET_MAGIC: &[u8; 8] = &0xdac2fccdb91b0988u64.to_be_bytes();
const SECRET_BLOCK: usize = 8 + 32;
const TEST_BLOCK: usize = 10000;
const HANDLE_BLOCK: usize = 1000;
const HEADER: usize = 40;

// Both inspection and packing treat the stored digest as zero during hashing.
fn partition_digest(raw: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0u8; 32])
        .chain_update(&raw[32..])
        .finalize()
        .into()
}

pub fn has_marker(data: &[u8]) -> bool {
    data.get(32..36) == Some(&0x19901873u32.to_be_bytes()[..])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrpManifest {
    pub source_name: String,
    pub original_size: usize,
    pub endian: String,
    pub digest_valid: bool,
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    #[serde(flatten)]
    pub storage: Storage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "storage", rename_all = "snake_case")]
pub enum Storage {
    Hex { value: String },
    Uint { value: u32 },
    Bool { value: bool },
    Fill { fill_byte: String },
    Opaque { file: String },
    File { file: String },
}

// This cursor only advances through validated ranges. All paths are generated here,
// never taken from an external manifest.
struct Layout<'a> {
    raw: &'a [u8],
    pos: usize,
    segments: Vec<Segment>,
    unknown: usize,
}

impl Layout<'_> {
    fn push(&mut self, name: &str, size: usize, storage: Storage) {
        if size == 0 {
            return;
        }
        self.segments.push(Segment {
            name: name.into(),
            offset: self.pos,
            size,
            storage,
        });
        self.pos += size;
    }

    fn opaque(&mut self, name: &str, size: usize) {
        self.push(
            name,
            size,
            Storage::Opaque {
                file: format!("{name}.bin"),
            },
        );
    }

    fn padding(&mut self, name: &str, end: usize) {
        let bytes = &self.raw[self.pos..end];
        if bytes.is_empty() {
            return;
        }
        let storage = if bytes.iter().all(|b| *b == bytes[0]) {
            Storage::Fill {
                fill_byte: format!("0x{:02x}", bytes[0]),
            }
        } else {
            let file = format!("unknown_{:03}.bin", self.unknown);
            self.unknown += 1;
            Storage::File { file }
        };
        self.push(name, bytes.len(), storage);
    }

    // Length is included in each block, not in the payload size.
    fn block(&mut self, name: &str, padding: &str, end: usize) -> Result<u32> {
        let bytes = self
            .raw
            .get(self.pos..end)
            .and_then(|s| s.first_chunk::<4>())
            .ok_or_else(|| AmgError::InvalidImage(format!("Truncated FRP {name}")))?;
        let value = u32::from_be_bytes(*bytes);
        self.push(&format!("{name}_length"), 4, Storage::Uint { value });
        if value as usize > end - self.pos {
            return Err(AmgError::InvalidImage(format!("Invalid FRP {name} length")));
        }
        self.opaque(name, value as usize);
        self.padding(padding, end);
        Ok(value)
    }
}

/// Offline diagnostics only. No workspace paths, payloads or inferred activation state.
#[derive(Debug, Serialize)]
pub struct FrpInspectInfo {
    pub format: &'static str,
    pub file_size: usize,
    pub endian: &'static str,
    pub digest_valid: bool,
    pub partition_type_marker: String,
    pub data_size: u32,
    pub secret_magic_present: bool,
    pub test_mode_data_size: u32,
    pub credential_handle_size: u32,
    pub oem_unlock_allowed: Option<bool>,
}

pub struct FrpImage<'a> {
    raw: &'a [u8],
    manifest: FrpManifest,
    info: FrpInspectInfo,
}

impl<'a> FrpImage<'a> {
    pub fn parse(raw: &'a [u8], path: &Path) -> Result<Self> {
        let n = raw.len();
        if !has_marker(raw) || n < HEADER + TEST_BLOCK + HANDLE_BLOCK + 1 {
            return Err(AmgError::InvalidImage(
                "Invalid or truncated FRP image".into(),
            ));
        }
        let handle = n - 1 - HANDLE_BLOCK;
        let test = handle - TEST_BLOCK;
        // Earlier layouts omit the secret block. Never infer its presence from size alone.
        let secret = test - SECRET_BLOCK;
        let has_secret = secret >= HEADER && &raw[secret..test][..8] == SECRET_MAGIC;
        let mut layout = Layout {
            raw,
            pos: 0,
            segments: Vec::new(),
            unknown: 0,
        };
        layout.push(
            "sha256",
            32,
            Storage::Hex {
                value: hex::encode(&raw[..32]),
            },
        );
        let marker = format!("0x{}", hex::encode(&raw[32..36]));
        layout.push(
            "partition_type_marker",
            4,
            Storage::Hex {
                value: marker.clone(),
            },
        );
        let data_size = layout.block(
            "frp_data",
            "padding",
            if has_secret { secret } else { test },
        )?;
        if has_secret {
            layout.push(
                "frp_secret_magic",
                8,
                Storage::Hex {
                    value: format!("0x{}", hex::encode(SECRET_MAGIC)),
                },
            );
            layout.opaque("frp_secret", 32);
        }
        let test_mode_data_size = layout.block("test_mode_data", "test_mode_padding", handle)?;
        let credential_handle_size =
            layout.block("credential_handle", "credential_handle_padding", n - 1)?;
        let oem_unlock_allowed = match raw[n - 1] {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        match oem_unlock_allowed {
            Some(value) => layout.push("oem_unlock_allowed", 1, Storage::Bool { value }),
            None => layout.opaque("oem_unlock_raw", 1),
        }
        debug_assert_eq!(layout.pos, n);
        let digest = partition_digest(raw);
        let info = FrpInspectInfo {
            format: "frp",
            file_size: n,
            endian: "big",
            digest_valid: digest[..] == raw[..32],
            partition_type_marker: marker,
            data_size,
            secret_magic_present: has_secret,
            test_mode_data_size,
            credential_handle_size,
            oem_unlock_allowed,
        };
        let manifest = FrpManifest {
            source_name: path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("frp")
                .into(),
            original_size: info.file_size,
            endian: info.endian.into(),
            digest_valid: info.digest_valid,
            segments: layout.segments,
        };
        Ok(Self {
            raw,
            manifest,
            info,
        })
    }

    pub fn inspect_info(&self) -> &FrpInspectInfo {
        &self.info
    }

    pub fn manifest(&self) -> &FrpManifest {
        &self.manifest
    }

    pub fn unpack_to(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        for segment in &self.manifest.segments {
            if let Storage::Opaque { file } | Storage::File { file } = &segment.storage {
                private_file(&dir.join(file))?
                    .write_all(&self.raw[segment.offset..segment.offset + segment.size])?;
            }
        }
        Ok(())
    }
}

fn private_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn simple_name(name: &str) -> bool {
    Path::new(name).file_name() == Some(std::ffi::OsStr::new(name))
}

impl FrpManifest {
    pub fn validate_source_name(&self) -> Result<()> {
        if !simple_name(&self.source_name) {
            return Err(AmgError::InvalidImage("Invalid FRP source name".into()));
        }
        Ok(())
    }

    /// Rebuild a local image. The recorded SHA-256 and validity describe the input only.
    pub fn pack_from(&self, dir: &Path, output: &Path) -> Result<()> {
        use std::io::Read;
        self.validate_source_name()?;
        // A tiny fill record can otherwise request an unbounded allocation.
        if self.original_size > 256 * 1024 * 1024 || self.endian != "big" {
            return Err(AmgError::InvalidImage(
                "FRP pack requires a big-endian image up to 256 MiB".into(),
            ));
        }
        let mut raw = Vec::new();
        for segment in &self.segments {
            let invalid =
                || AmgError::InvalidImage(format!("Invalid FRP segment: {}", segment.name));
            let end = segment
                .offset
                .checked_add(segment.size)
                .ok_or_else(invalid)?;
            if segment.offset != raw.len() || segment.size == 0 || end > self.original_size {
                return Err(invalid());
            }
            if segment.offset == 0 {
                if segment.name != "sha256"
                    || segment.size != 32
                    || !matches!(segment.storage, Storage::Hex { .. })
                {
                    return Err(invalid());
                }
                raw.resize(end, 0);
                continue;
            }
            match &segment.storage {
                Storage::Hex { value } => {
                    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
                        .map_err(|_| invalid())?;
                    if bytes.len() != segment.size {
                        return Err(invalid());
                    }
                    raw.extend_from_slice(&bytes);
                }
                Storage::Uint { value } if segment.size == 4 => {
                    raw.extend_from_slice(&value.to_be_bytes())
                }
                Storage::Bool { value } if segment.size == 1 => raw.push(u8::from(*value)),
                Storage::Fill { fill_byte } => {
                    let byte =
                        u8::from_str_radix(fill_byte.strip_prefix("0x").ok_or_else(invalid)?, 16)
                            .map_err(|_| invalid())?;
                    raw.resize(end, byte);
                }
                Storage::File { file } | Storage::Opaque { file } => {
                    if !simple_name(file) || !file.ends_with(".bin") {
                        return Err(invalid());
                    }
                    let path = dir.join(file);
                    let meta = fs::symlink_metadata(&path)?;
                    if !meta.is_file() || meta.len() != segment.size as u64 {
                        return Err(invalid());
                    }
                    raw.resize(end, 0);
                    fs::File::open(path)?.read_exact(&mut raw[segment.offset..end])?;
                }
                _ => return Err(invalid()),
            }
        }
        if raw.len() != self.original_size || raw.len() < HEADER {
            return Err(AmgError::InvalidImage("Incomplete FRP segment list".into()));
        }
        let digest = partition_digest(&raw);
        raw[..32].copy_from_slice(&digest);
        // The digest value and digest_valid are derived. Check every other segment
        // against the canonical layout before opening the output file.
        let name = format!("{}.img", self.source_name);
        let parsed = FrpImage::parse(&raw, Path::new(&name))?;
        if !parsed.inspect_info().digest_valid
            || parsed.manifest().segments[1..] != self.segments[1..]
        {
            return Err(AmgError::InvalidImage(
                "FRP segment layout does not match the reconstructed image".into(),
            ));
        }
        let mut file = private_file(output)?;
        if let Err(error) = file.write_all(&raw) {
            drop(file);
            let _ = fs::remove_file(output);
            return Err(error.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::AmgManifest;
    const N: usize = 65536;
    const TEST: usize = N - 11001;
    const HANDLE: usize = N - 1001;
    fn sample() -> Vec<u8> {
        let mut b = vec![0; N];
        b[32..36].copy_from_slice(&0x19901873u32.to_be_bytes());
        b
    }
    fn parse(b: &[u8]) -> Result<FrpImage<'_>> {
        FrpImage::parse(b, Path::new("frp.img"))
    }

    #[test]
    fn frp_inspect_reports_lengths_without_payloads() {
        let mut b = sample();
        b[39] = 3;
        b[40..43].copy_from_slice(b"abc");
        b[TEST + 3] = 4;
        b[HANDLE + 3] = 5;
        b[N - 1] = 0xff;
        let image = parse(&b).unwrap();
        assert_eq!(
            serde_json::to_value(image.inspect_info()).unwrap(),
            serde_json::json!({
                "format":"frp","file_size":N,"endian":"big","digest_valid":false,
                "partition_type_marker":"0x19901873","data_size":3,"secret_magic_present":false,
                "test_mode_data_size":4,"credential_handle_size":5,"oem_unlock_allowed":null
            })
        );
        b[N - 1] = 0;
        assert_eq!(
            parse(&b).unwrap().inspect_info().oem_unlock_allowed,
            Some(false)
        );
    }

    #[test]
    fn frp_pack_round_trip_both_layouts() {
        for secret in [false, true] {
            let mut b = sample();
            if secret {
                b[TEST - 40..TEST - 32].copy_from_slice(SECRET_MAGIC);
            }
            b[39] = 2;
            b[40..42].copy_from_slice(b"ab");
            b[48] = 3;
            b[TEST + 3] = 1;
            b[TEST + 4] = 5;
            b[TEST + 5..HANDLE].fill(0xff);
            b[HANDLE + 3] = 2;
            b[HANDLE + 4] = 9;
            let hash = Sha256::digest(&b);
            b[..32].copy_from_slice(&hash);
            let image = parse(&b).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let output = dir.path().join("copy.img");
            image.unpack_to(dir.path()).unwrap();
            let m = image.manifest();
            m.pack_from(dir.path(), &output).unwrap();
            assert_eq!(fs::read(&output).unwrap(), b);
            assert!(m.pack_from(dir.path(), &output).is_err());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(output.metadata().unwrap().permissions().mode() & 0o077, 0);
            }
        }
    }

    #[test]
    fn frp_pack_recomputes_digest_after_edits() {
        let mut original = sample();
        original[39] = 1;
        let hash = Sha256::digest(&original);
        original[..32].copy_from_slice(&hash);
        let image = parse(&original).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        image.unpack_to(path).unwrap();
        let mut manifest = image.manifest().clone();
        let padding = manifest
            .segments
            .iter_mut()
            .find(|s| s.name == "padding")
            .unwrap();
        padding.storage = Storage::Fill {
            fill_byte: "0xff".into(),
        };
        fs::write(path.join("frp_data.bin"), [42]).unwrap();
        let output = path.join("edited.img");
        manifest.pack_from(path, &output).unwrap();
        let packed = fs::read(output).unwrap();
        assert_ne!(packed[..32], original[..32]);
        assert!(parse(&packed).unwrap().inspect_info().digest_valid);
        let mut expected = original;
        expected[..32].fill(0);
        expected[40] = 42;
        expected[41..TEST].fill(0xff);
        let hash = Sha256::digest(&expected);
        expected[..32].copy_from_slice(&hash);
        assert_eq!(packed, expected);
    }

    #[test]
    fn frp_pack_repairs_stale_digest_without_changing_body() {
        let raw = sample();
        let image = parse(&raw).unwrap();
        assert!(!image.inspect_info().digest_valid);
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("repaired.img");
        image.manifest().pack_from(dir.path(), &output).unwrap();
        let packed = fs::read(output).unwrap();
        assert_eq!(packed[..32], Sha256::digest(&raw)[..]);
        assert_eq!(packed[32..], raw[32..]);
    }

    #[test]
    fn frp_pack_rejects_invalid_workspace_before_writing() {
        let mut b = sample();
        b[39] = 1;
        let hash = Sha256::digest(&b);
        b[..32].copy_from_slice(&hash);
        let image = parse(&b).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let output = path.join("copy.img");
        let m = image.manifest();
        assert!(m.pack_from(path, &output).is_err());
        image.unpack_to(path).unwrap();
        for edit in 0..6 {
            let mut bad = m.clone();
            match edit {
                0 => bad.segments[1].offset += 1,
                1 => bad.segments[1].size = usize::MAX,
                2 => {
                    bad.segments[3].storage = Storage::Opaque {
                        file: "../outside.bin".into(),
                    }
                }
                3 => bad.source_name = "../outside".into(),
                4 => bad.segments[0].name = "other".into(),
                _ => bad.segments.truncate(3),
            }
            assert!(bad.pack_from(path, &output).is_err());
        }
        for bytes in [vec![], vec![0, 0]] {
            fs::write(path.join("frp_data.bin"), bytes).unwrap();
            assert!(m.pack_from(path, &output).is_err());
        }
        assert!(!output.exists());
    }

    #[test]
    fn frp_v2_layout() {
        let mut b = sample();
        b[TEST - 40..TEST - 32].copy_from_slice(SECRET_MAGIC);
        b[TEST - 32..TEST].fill(0x35);
        b[N - 1] = 1;
        let digest = Sha256::digest(&b);
        b[..32].copy_from_slice(&digest);
        let image = parse(&b).unwrap();
        assert!(image.inspect_info().secret_magic_present);
        assert_eq!(image.inspect_info().oem_unlock_allowed, Some(true));
        assert!(image.inspect_info().digest_valid);
        let m = image.manifest();
        assert!(m.digest_valid);
        assert_eq!(m.segments.len(), 11);
        let mut pos = 0;
        for s in &m.segments {
            assert_eq!(s.offset, pos);
            pos += s.size;
        }
        assert_eq!(pos, N);
        let dir = tempfile::tempdir().unwrap();
        image.unpack_to(dir.path()).unwrap();
        let path = dir.path().join("frp_secret.bin");
        assert_eq!(fs::read(&path).unwrap(), [0x35; 32]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        assert!(image.unpack_to(dir.path()).is_err());
        let manifest = AmgManifest::Frp(m.clone());
        manifest.save(dir.path()).unwrap();
        assert_eq!(AmgManifest::load(dir.path()).unwrap(), manifest);
        assert!(!serde_json::to_string(&manifest)
            .unwrap()
            .contains(&"35".repeat(32)));
        b[N - 1] = 0;
        assert!(!parse(&b).unwrap().manifest().digest_valid);
    }

    #[test]
    fn frp_legacy_payloads_and_unknown_regions() {
        let mut b = sample();
        b[39] = 2;
        b[40..42].copy_from_slice(b"AB");
        b[46] = 7;
        b[TEST + 3] = 1;
        b[TEST + 4] = 8;
        b[TEST + 5..HANDLE].fill(0xff);
        b[HANDLE + 3] = 1;
        b[HANDLE + 4] = 9;
        b[N - 2] = 10;
        let image = parse(&b).unwrap();
        let dir = tempfile::tempdir().unwrap();
        image.unpack_to(dir.path()).unwrap();
        assert!(!dir.path().join("frp_secret.bin").exists());
        for (file, expected) in [
            ("frp_data.bin", &b[40..42]),
            ("unknown_000.bin", &b[42..TEST]),
            ("test_mode_data.bin", &b[TEST + 4..TEST + 5]),
            ("credential_handle.bin", &b[HANDLE + 4..HANDLE + 5]),
            ("unknown_001.bin", &b[HANDLE + 5..N - 1]),
        ] {
            assert_eq!(fs::read(dir.path().join(file)).unwrap(), expected);
        }
        assert!(image
            .manifest()
            .segments
            .iter()
            .any(|s| matches!(&s.storage,Storage::Fill{fill_byte} if fill_byte=="0xff")));
    }

    #[test]
    fn frp_invalid_headers_and_lengths() {
        assert!(parse(&vec![0; N]).is_err());
        for n in [0, 35, 39, 40, 11040] {
            assert!(parse(&sample()[..n]).is_err());
        }
        for (start, max) in [(36, TEST - 40), (TEST, 9996), (HANDLE, 996)] {
            let mut b = sample();
            b[start..start + 4].copy_from_slice(&(max as u32).to_be_bytes());
            assert!(parse(&b).is_ok());
            b[start..start + 4].copy_from_slice(&((max + 1) as u32).to_be_bytes());
            assert!(parse(&b).is_err());
        }
    }
}
