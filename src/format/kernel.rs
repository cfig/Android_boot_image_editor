use std::io::Read;

use flate2::read::GzDecoder;

use crate::ramdisk::compress::{decompress_with, CompressionFormat};

const LINUX_VERSION_PREFIX: &[u8] = b"Linux version ";
const IKCFG_START: &[u8] = b"IKCFG_ST";
const IKCFG_END: &[u8] = b"IKCFG_ED";

/// Diagnostic metadata extracted from an Android Linux kernel image.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KernelDiagnostics {
    /// Full `Linux version ...` banner line if found.
    pub banner: Option<String>,
    /// Short kernel release version (e.g. `6.12.92`) parsed from `banner`.
    pub version: Option<String>,
    /// Decompressed kernel `.config` text extracted from `IKCFG_ST..IKCFG_ED` if present.
    pub configs: Option<String>,
}

/// Extract Linux kernel version banner and embedded `IKCONFIG` from raw or compressed kernel bytes.
///
/// Supports uncompressed `Image`, `Image.gz`, `Image.gz-dtb` (trailing DTB tolerated),
/// `Image.lz4`, `Image.lz4_legacy`, `Image.xz`, and `Image.zstd`.
pub fn extract_kernel_diagnostics(kernel_bytes: &[u8]) -> KernelDiagnostics {
    if kernel_bytes.is_empty() {
        return KernelDiagnostics::default();
    }

    let decompressed = decompress_kernel_best_effort(kernel_bytes);
    let scan_buf: &[u8] = decompressed.as_deref().unwrap_or(kernel_bytes);

    let banner = extract_linux_banner(scan_buf).or_else(|| {
        if decompressed.is_some() {
            extract_linux_banner(kernel_bytes)
        } else {
            None
        }
    });
    let version = banner.as_deref().and_then(parse_short_version);

    let configs = extract_ikconfig(scan_buf).or_else(|| {
        if decompressed.is_some() {
            extract_ikconfig(kernel_bytes)
        } else {
            None
        }
    });

    KernelDiagnostics {
        banner,
        version,
        configs,
    }
}

/// Best-effort decompression of a kernel image.
/// Uses single-stream `GzDecoder` for gzip so trailing appended DTBs (`Image.gz-dtb`) don't fail.
fn decompress_kernel_best_effort(data: &[u8]) -> Option<Vec<u8>> {
    match CompressionFormat::detect(data) {
        CompressionFormat::Raw => None,
        CompressionFormat::Gzip => {
            let mut dec = GzDecoder::new(data);
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
                Some(out)
            } else {
                None
            }
        }
        other => decompress_with(data, other).ok().filter(|v| !v.is_empty()),
    }
}

/// Find the first valid `Linux version X.Y...` banner string in `buf`.
fn extract_linux_banner(buf: &[u8]) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = find_subslice(&buf[search_from..], LINUX_VERSION_PREFIX) {
        let start = search_from + rel;
        let rest = &buf[start..];
        let max_len = rest.len().min(512);
        let end = rest[..max_len]
            .iter()
            .position(|&b| b == 0 || b == b'\n' || b == b'\r')
            .unwrap_or(max_len);
        let candidate = &rest[..end];
        if let Ok(s) = std::str::from_utf8(candidate) {
            let trimmed = s.trim();
            // Sanity check: the token right after "Linux version " should start with a digit.
            if let Some(after) = trimmed.strip_prefix("Linux version ") {
                if after.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    return Some(trimmed.to_string());
                }
            }
        }
        search_from = start + LINUX_VERSION_PREFIX.len();
    }
    None
}

/// Parse short numeric version prefix (e.g. `6.12.92` from `Linux version 6.12.92-android16-...`).
fn parse_short_version(banner: &str) -> Option<String> {
    let after = banner.strip_prefix("Linux version ")?;
    let token = after.split_whitespace().next()?;
    let short: String = token
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if short.is_empty() {
        Some(token.to_string())
    } else {
        Some(short.trim_end_matches('.').to_string())
    }
}

/// Extract gzip-compressed kernel config between `IKCFG_ST` and `IKCFG_ED` (Linux `CONFIG_IKCONFIG`).
fn extract_ikconfig(buf: &[u8]) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = find_subslice(&buf[search_from..], IKCFG_START) {
        let payload_start = search_from + rel + IKCFG_START.len();
        if payload_start + 2 <= buf.len() && buf[payload_start] == 0x1F && buf[payload_start + 1] == 0x8B
        {
            let slice = match find_subslice(&buf[payload_start..], IKCFG_END) {
                Some(end_rel) => &buf[payload_start..payload_start + end_rel],
                None => &buf[payload_start..],
            };
            let mut dec = GzDecoder::new(slice);
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
                if let Ok(text) = String::from_utf8(out) {
                    return Some(text);
                }
            }
        }
        search_from = payload_start;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ramdisk::compress::compress;

    fn build_fake_kernel_image(banner: &str, config_text: &str) -> Vec<u8> {
        let mut raw = vec![0u8; 256];
        raw.extend_from_slice(banner.as_bytes());
        raw.push(0);
        raw.extend_from_slice(&[0x90u8; 64]);

        let gz_cfg = compress(config_text.as_bytes(), CompressionFormat::Gzip).unwrap();
        raw.extend_from_slice(IKCFG_START);
        raw.extend_from_slice(&gz_cfg);
        raw.extend_from_slice(IKCFG_END);
        raw.extend_from_slice(&[0u8; 128]);
        raw
    }

    #[test]
    fn extracts_version_and_ikconfig_from_raw_and_compressed_kernels() {
        let banner = "Linux version 6.12.92-android16-0-g1234abcd (build-user@host) (clang 19.0)";
        let cfg = "# Linux/arm64 6.12.92 Kernel Configuration\nCONFIG_IKCONFIG=y\nCONFIG_ARM64=y\n";
        let raw_kernel = build_fake_kernel_image(banner, cfg);

        // 1. Raw uncompressed kernel Image
        let d_raw = extract_kernel_diagnostics(&raw_kernel);
        assert_eq!(d_raw.banner.as_deref(), Some(banner));
        assert_eq!(d_raw.version.as_deref(), Some("6.12.92"));
        assert_eq!(d_raw.configs.as_deref(), Some(cfg));

        // 2. Gzip-compressed kernel with appended DTB (Image.gz-dtb)
        let mut gz_dtb = compress(&raw_kernel, CompressionFormat::Gzip).unwrap();
        gz_dtb.extend_from_slice(b"\xd0\x0d\xfe\xedAPPENDED_DTB_PAYLOAD");
        let d_gz = extract_kernel_diagnostics(&gz_dtb);
        assert_eq!(d_gz.banner.as_deref(), Some(banner));
        assert_eq!(d_gz.version.as_deref(), Some("6.12.92"));
        assert_eq!(d_gz.configs.as_deref(), Some(cfg));

        // 3. LZ4 legacy compressed kernel (Image.lz4)
        let lz4_kernel = compress(&raw_kernel, CompressionFormat::Lz4Legacy).unwrap();
        let d_lz4 = extract_kernel_diagnostics(&lz4_kernel);
        assert_eq!(d_lz4.version.as_deref(), Some("6.12.92"));
        assert_eq!(d_lz4.configs.as_deref(), Some(cfg));
    }
}
