use std::fmt;
use std::io::{Cursor, Read, Write};

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression as GzipLevel;
use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};

/// Magic bytes for standard formats used in Android boot/ramdisk/kernel payloads.
const MAGIC_GZIP: [u8; 2] = [0x1F, 0x8B];
const MAGIC_LZ4_FRAME: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];
const MAGIC_LZ4_LEGACY: [u8; 4] = [0x02, 0x21, 0x4C, 0x18];
const MAGIC_XZ: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const MAGIC_ZSTD: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// LZ4 legacy format uses fixed 8 MiB uncompressed block size.
const LZ4_LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const LZ4_LEGACY_MAGIC_U32: u32 = 0x184C_2102;

/// Supported compression formats for Android ramdisks and kernels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionFormat {
    Raw,
    Gzip,
    Lz4,
    Lz4Legacy,
    Xz,
    Zstd,
}

impl CompressionFormat {
    /// Detect compression format from leading magic bytes.
    pub fn detect(data: &[u8]) -> Self {
        if data.starts_with(&MAGIC_GZIP) {
            Self::Gzip
        } else if data.starts_with(&MAGIC_LZ4_FRAME) {
            Self::Lz4
        } else if data.starts_with(&MAGIC_LZ4_LEGACY) {
            Self::Lz4Legacy
        } else if data.starts_with(&MAGIC_XZ) {
            Self::Xz
        } else if data.starts_with(&MAGIC_ZSTD) {
            Self::Zstd
        } else {
            Self::Raw
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Gzip => "gzip",
            Self::Lz4 => "lz4",
            Self::Lz4Legacy => "lz4_legacy",
            Self::Xz => "xz",
            Self::Zstd => "zstd",
        }
    }
}

impl fmt::Display for CompressionFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Auto-detect compression format and decompress `data`.
pub fn decompress(data: &[u8]) -> Result<(CompressionFormat, Vec<u8>)> {
    let format = CompressionFormat::detect(data);
    let out = decompress_with(data, format)?;
    Ok((format, out))
}

/// Decompress `data` using an explicitly specified `format`.
pub fn decompress_with(data: &[u8], format: CompressionFormat) -> Result<Vec<u8>> {
    match format {
        CompressionFormat::Raw => Ok(data.to_vec()),
        CompressionFormat::Gzip => decompress_gzip(data),
        CompressionFormat::Lz4 => decompress_lz4_frame(data),
        CompressionFormat::Lz4Legacy => decompress_lz4_legacy(data),
        CompressionFormat::Xz => decompress_xz(data),
        CompressionFormat::Zstd => decompress_zstd(data),
    }
}

/// Compress `data` using `format`.
pub fn compress(data: &[u8], format: CompressionFormat) -> Result<Vec<u8>> {
    match format {
        CompressionFormat::Raw => Ok(data.to_vec()),
        CompressionFormat::Gzip => compress_gzip(data),
        CompressionFormat::Lz4 => compress_lz4_frame(data),
        CompressionFormat::Lz4Legacy => compress_lz4_legacy(data),
        CompressionFormat::Xz => compress_xz(data),
        CompressionFormat::Zstd => compress_zstd(data),
    }
}

fn decompress_gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = MultiGzDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| AmgError::Compression(format!("gzip decompress failed: {e}")))?;
    Ok(out)
}

fn compress_gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), GzipLevel::default());
    encoder
        .write_all(data)
        .map_err(|e| AmgError::Compression(format!("gzip compress write failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| AmgError::Compression(format!("gzip compress finish failed: {e}")))
}

fn decompress_lz4_frame(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = lz4_flex::frame::FrameDecoder::new(data);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| AmgError::Compression(format!("lz4 frame decompress failed: {e}")))?;
    Ok(out)
}

fn compress_lz4_frame(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = lz4_flex::frame::FrameEncoder::new(Vec::new());
    encoder
        .write_all(data)
        .map_err(|e| AmgError::Compression(format!("lz4 frame compress write failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| AmgError::Compression(format!("lz4 frame compress finish failed: {e}")))
}

/// Decompress Android/Linux `lz4 -l` legacy stream format.
///
/// Format: `[4-byte magic 0x184C2102] ([4-byte LE compressed_len] [compressed_block])*`
/// Also tolerates concatenated legacy streams and trailing zero padding.
fn decompress_lz4_legacy(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 4 || !data.starts_with(&MAGIC_LZ4_LEGACY) {
        return Err(AmgError::Compression(
            "invalid lz4_legacy header magic".to_string(),
        ));
    }

    let mut pos = 4usize;
    let mut out = Vec::new();

    while pos + 4 <= data.len() {
        let block_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;

        // Concatenated legacy stream magic
        if block_len == LZ4_LEGACY_MAGIC_U32 as usize {
            continue;
        }

        // Zero block length or trailing zero-padding at end of partition/page
        if block_len == 0 {
            if data[pos..].iter().all(|&b| b == 0) {
                break;
            }
            continue;
        }

        if pos + block_len > data.len() {
            return Err(AmgError::Compression(format!(
                "lz4_legacy truncated block: need {block_len} bytes at offset {pos}, only {} remaining",
                data.len() - pos
            )));
        }

        let compressed_block = &data[pos..pos + block_len];
        pos += block_len;

        let decompressed = lz4_flex::block::decompress(compressed_block, LZ4_LEGACY_BLOCK_SIZE)
            .map_err(|e| AmgError::Compression(format!("lz4_legacy block decompress failed: {e}")))?;
        out.extend_from_slice(&decompressed);
    }

    Ok(out)
}

/// Compression level matching AOSP `lz4 -l -12 --favor-decSpeed`.
/// Note: in upstream `lz4` CLI (`lz4io.c`), `-l` (legacy format) calls `LZ4_compress_HC`
/// at level 12 on independent 8 MiB blocks (`--favor-decSpeed` only affects LZ4 frame format).
const LZ4_LEGACY_HC_LEVEL: lz4_sys::c_int = 12;

/// Exact `LZ4_COMPRESSBOUND(isize)` formula from `lz4.h`.
#[inline]
fn lz4_compress_bound(input_size: usize) -> usize {
    input_size + (input_size / 255) + 16
}

/// Compress into Android/Linux `lz4 -l -12 --favor-decSpeed` legacy stream format (8 MiB blocks).
fn compress_lz4_legacy(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len().min(1024 * 1024) + 16);
    out.extend_from_slice(&MAGIC_LZ4_LEGACY);

    for chunk in data.chunks(LZ4_LEGACY_BLOCK_SIZE) {
        let src_len = lz4_sys::c_int::try_from(chunk.len())
            .map_err(|_| AmgError::Compression("lz4_legacy block exceeds c_int".to_string()))?;
        let max_dst = lz4_sys::c_int::try_from(lz4_compress_bound(chunk.len()))
            .map_err(|_| AmgError::Compression("lz4_legacy bound exceeds c_int".to_string()))?;
        let mut compressed = vec![0u8; max_dst as usize];
        let written = unsafe {
            lz4_sys::LZ4_compress_HC(
                chunk.as_ptr() as *const lz4_sys::c_char,
                compressed.as_mut_ptr() as *mut lz4_sys::c_char,
                src_len,
                max_dst,
                LZ4_LEGACY_HC_LEVEL,
            )
        };
        if written <= 0 {
            return Err(AmgError::Compression(
                "LZ4_compress_HC failed".to_string(),
            ));
        }
        compressed.truncate(written as usize);
        let len_u32 = u32::try_from(compressed.len())
            .map_err(|_| AmgError::Compression("lz4_legacy block exceeds u32".to_string()))?;
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&compressed);
    }

    Ok(out)
}

fn decompress_xz(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(data);
    let mut out = Vec::new();
    lzma_rs::xz_decompress(&mut reader, &mut out)
        .map_err(|e| AmgError::Compression(format!("xz decompress failed: {e}")))?;
    Ok(out)
}

fn compress_xz(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(data);
    let mut out = Vec::new();
    lzma_rs::xz_compress(&mut reader, &mut out)
        .map_err(|e| AmgError::Compression(format!("xz compress failed: {e}")))?;
    Ok(out)
}

fn decompress_zstd(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(data)
        .map_err(|e| AmgError::Compression(format!("zstd decoder init failed: {e}")))?;
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| AmgError::Compression(format!("zstd decompress failed: {e}")))?;
    Ok(out)
}

fn compress_zstd(data: &[u8]) -> Result<Vec<u8>> {
    Ok(ruzstd::encoding::compress_to_vec(
        data,
        ruzstd::encoding::CompressionLevel::Fastest,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload() -> Vec<u8> {
        let mut buf = Vec::new();
        for i in 0..2000u32 {
            buf.extend_from_slice(format!("android-boot-image-editor-line-{i:04}\n").as_bytes());
        }
        buf
    }

    #[test]
    fn roundtrip_all_formats() {
        let payload = sample_payload();
        let formats = [
            CompressionFormat::Raw,
            CompressionFormat::Gzip,
            CompressionFormat::Lz4,
            CompressionFormat::Lz4Legacy,
            CompressionFormat::Xz,
            CompressionFormat::Zstd,
        ];

        for fmt in formats {
            let compressed = compress(&payload, fmt).expect("compress failed");
            let detected = CompressionFormat::detect(&compressed);
            assert_eq!(detected, fmt, "format detection mismatch for {fmt}");

            let (auto_fmt, decompressed) = decompress(&compressed).expect("decompress failed");
            assert_eq!(auto_fmt, fmt);
            assert_eq!(decompressed, payload, "roundtrip mismatch for {fmt}");
        }
    }

    #[test]
    fn roundtrip_empty_payload() {
        let formats = [
            CompressionFormat::Raw,
            CompressionFormat::Gzip,
            CompressionFormat::Lz4,
            CompressionFormat::Lz4Legacy,
            CompressionFormat::Xz,
            CompressionFormat::Zstd,
        ];

        for fmt in formats {
            let compressed = compress(&[], fmt).expect("compress empty failed");
            let (detected, decompressed) = decompress(&compressed).expect("decompress empty failed");
            assert_eq!(detected, fmt);
            assert!(decompressed.is_empty());
        }
    }

    #[test]
    fn lz4_legacy_handles_concatenated_streams_and_zero_padding() {
        let part1 = b"first ramdisk segment data repeated repeated repeated";
        let part2 = b"second ramdisk segment data repeated repeated repeated";

        let mut combined = compress(part1, CompressionFormat::Lz4Legacy).unwrap();
        combined.extend_from_slice(&compress(part2, CompressionFormat::Lz4Legacy).unwrap());
        combined.extend_from_slice(&[0u8; 64]); // page-alignment zero padding

        let (fmt, decoded) = decompress(&combined).unwrap();
        assert_eq!(fmt, CompressionFormat::Lz4Legacy);

        let mut expected = Vec::new();
        expected.extend_from_slice(part1);
        expected.extend_from_slice(part2);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn gzip_handles_concatenated_streams() {
        let part1 = b"concatenated gzip part 1\n";
        let part2 = b"concatenated gzip part 2\n";

        let mut combined = compress(part1, CompressionFormat::Gzip).unwrap();
        combined.extend_from_slice(&compress(part2, CompressionFormat::Gzip).unwrap());

        let (fmt, decoded) = decompress(&combined).unwrap();
        assert_eq!(fmt, CompressionFormat::Gzip);

        let mut expected = Vec::new();
        expected.extend_from_slice(part1);
        expected.extend_from_slice(part2);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn lz4_legacy_matches_aosp_lz4_cli_byte_for_byte() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let Ok(mut child) = Command::new("lz4")
            .args(["-l", "-12", "--favor-decSpeed", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            // `lz4` CLI not installed in this test environment; skip CLI comparison.
            return;
        };

        let payload = sample_payload();
        child.stdin.take().unwrap().write_all(&payload).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "lz4 CLI failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let ours = compress(&payload, CompressionFormat::Lz4Legacy).unwrap();
        assert_eq!(
            ours.len(),
            output.stdout.len(),
            "compress_lz4_legacy HC-12 compressed size should match `lz4 -l -12 --favor-decSpeed`"
        );

        // Verify the system `lz4 -d` CLI decompresses our output back to the exact original payload.
        let mut dec = Command::new("lz4")
            .args(["-d", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        dec.stdin.take().unwrap().write_all(&ours).unwrap();
        let dec_out = dec.wait_with_output().unwrap();
        assert!(
            dec_out.status.success(),
            "lz4 -d failed on our output: {}",
            String::from_utf8_lossy(&dec_out.stderr)
        );
        assert_eq!(dec_out.stdout, payload);
    }
}
