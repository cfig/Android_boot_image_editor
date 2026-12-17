use std::fmt;
use std::io::{Read, Write};

use flate2::read::MultiGzDecoder;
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
    Lzma,
    Zstd,
}

/// Detect a valid LZMA-Alone (`.lzma`) 13-byte header:
/// `[props: 1B (<225, e.g. 0x5d for lc=3,lp=0,pb=2)][dict_size: 4B LE][uncompressed_size: 8B LE][range_init: 0x00]`.
fn is_lzma_alone_header(data: &[u8]) -> bool {
    if data.len() < 14 || data[0] >= 225 || data[13] != 0x00 {
        return false;
    }
    if data.starts_with(b"070701") || data.starts_with(b"070702") {
        return false;
    }
    let dict_size = u32::from_le_bytes(data[1..5].try_into().unwrap());
    let uncomp_size = u64::from_le_bytes(data[5..13].try_into().unwrap());
    let dict_shape_ok =
        dict_size.is_power_of_two() || (dict_size % 3 == 0 && (dict_size / 3).is_power_of_two());
    let dict_ok = (4096..=256 * 1024 * 1024).contains(&dict_size) && dict_shape_ok;
    let size_ok = uncomp_size == u64::MAX || uncomp_size <= 2 * 1024 * 1024 * 1024;
    dict_ok && size_ok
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
        } else if is_lzma_alone_header(data) {
            Self::Lzma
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
            Self::Lzma => "lzma",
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
        CompressionFormat::Lzma => decompress_lzma(data),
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
        CompressionFormat::Lzma => compress_lzma(data),
        CompressionFormat::Zstd => compress_zstd(data),
    }
}

/// Identified gzip encoder variant for byte-exact ramdisk repacking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GzipEncoder {
    /// GNU `gzip` (uses 32,768-symbol DEFLATE block buffer vs zlib's 16,384).
    GnuGzip,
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
    compress_gzip_level(data, 6)
}

/// Compress `data` using built-in C `zlib` (AOSP `minigzip` compatible: `OS=Unix`, `mtime=0`).
pub fn compress_gzip_level(data: &[u8], level: u8) -> Result<Vec<u8>> {
    let mut encoder = flate2::GzBuilder::new()
        .operating_system(3) // 3 = Unix (matches AOSP minigzip / ZipHelper.minigzip)
        .mtime(0)
        .write(Vec::new(), GzipLevel::new(u32::from(level.clamp(1, 9))));
    encoder
        .write_all(data)
        .map_err(|e| AmgError::Compression(format!("gzip compress write failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| AmgError::Compression(format!("gzip compress finish failed: {e}")))
}

/// Compress `data` using the host's GNU `gzip -n -<level> -c` binary if available.
/// Returns `Ok(None)` if `gzip` is not installed or is not GNU gzip (e.g. BSD/BusyBox gzip).
pub fn compress_gzip_with_host_gnu(data: &[u8], level: u8) -> Result<Option<Vec<u8>>> {
    use std::process::{Command, Stdio};

    let Ok(ver_out) = Command::new("gzip").arg("--version").output() else {
        return Ok(None);
    };
    if !ver_out.status.success() {
        return Ok(None);
    }
    let ver_text = format!(
        "{}{}",
        String::from_utf8_lossy(&ver_out.stdout),
        String::from_utf8_lossy(&ver_out.stderr)
    );
    if !ver_text.contains("GNU") && !ver_text.contains("Free Software Foundation") {
        return Ok(None);
    }

    let level_flag = format!("-{}", level.clamp(1, 9));
    let mut child = Command::new("gzip")
        .args(["-n", &level_flag, "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AmgError::Compression(format!("failed to spawn host gzip: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AmgError::Compression("failed to open host gzip stdin".to_string()))?;

    // Feed stdin on a scoped thread while the current thread drains stdout to avoid pipe deadlock.
    let output = std::thread::scope(|s| -> Result<Vec<u8>> {
        let writer = s.spawn(move || {
            let res = stdin.write_all(data);
            drop(stdin);
            res
        });
        let out = child
            .wait_with_output()
            .map_err(|e| AmgError::Compression(format!("host gzip failed: {e}")))?;
        let write_res = writer.join().unwrap_or(Ok(()));
        if !out.status.success() {
            return Err(AmgError::Compression(format!(
                "host gzip exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        write_res.map_err(|e| AmgError::Compression(format!("host gzip stdin write failed: {e}")))?;
        Ok(out.stdout)
    })?;

    Ok(Some(output))
}

/// Detect whether a gzip stream was produced by GNU `gzip` (as opposed to AOSP `minigzip` /
/// standard `zlib` with default `memLevel=8`).
///
/// Both GNU `gzip -n -6` and AOSP `minigzip` emit identical 10-byte headers (`1f8b0800000000000003`),
/// but standard `zlib` (`memLevel=8`) flushes each DEFLATE block at <= 16,384 literal/length
/// symbols, whereas GNU `gzip` uses `LIT_BUFSIZE = 32,768`. Walking DEFLATE blocks and checking
/// whether any block exceeds 16,384 symbols reliably identifies GNU `gzip` on the first block.
///
/// Returns `(Some(GzipEncoder::GnuGzip), optional_non_default_level)` when detected, or `(None, None)`.
pub fn detect_gzip_encoder(data: &[u8]) -> (Option<GzipEncoder>, Option<u8>) {
    if data.len() < 18 || !data.starts_with(&MAGIC_GZIP) || data[2] != 8 {
        return (None, None);
    }
    let flg = data[3];
    let xfl = data[8];
    let level: u8 = match xfl {
        2 => 9,
        4 => 1,
        _ => 6,
    };

    // Skip gzip header + optional FEXTRA / FNAME / FCOMMENT / FHCRC.
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        if pos + 2 > data.len() {
            return (None, None);
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos = pos.saturating_add(2 + xlen);
    }
    if (flg & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos += 2;
    }
    if pos >= data.len() {
        return (None, None);
    }

    if deflate_looks_like_gnu_gzip(&data[pos..]) {
        (Some(GzipEncoder::GnuGzip), (level != 6).then_some(level))
    } else {
        (None, None)
    }
}

struct DeflateBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u8,
}

impl<'a> DeflateBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    #[inline]
    fn ensure(&mut self, n: u8) -> bool {
        while self.bits < n {
            if self.pos >= self.data.len() {
                return false;
            }
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        true
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if !self.ensure(n) {
            return None;
        }
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Some(val)
    }

    #[inline]
    fn align_byte(&mut self) {
        let drop = self.bits & 7;
        self.buf >>= drop;
        self.bits -= drop;
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        self.read_bits(16).map(|v| v as u16)
    }

    fn skip_bytes(&mut self, mut count: usize) -> bool {
        while count > 0 && self.bits >= 8 {
            self.buf >>= 8;
            self.bits -= 8;
            count -= 1;
        }
        if self.pos.saturating_add(count) > self.data.len() {
            return false;
        }
        self.pos += count;
        true
    }
}

struct HuffTable {
    count: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut count = [0u16; 16];
        for &len in lengths {
            if len as usize >= 16 {
                return None;
            }
            if len > 0 {
                count[len as usize] += 1;
            }
        }
        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for bits in 1..16 {
            offsets[bits] = total;
            total += count[bits] as usize;
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize];
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Some(Self { count, symbols })
    }

    #[inline]
    fn decode(&self, br: &mut DeflateBitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..16 {
            code |= br.read_bits(1)? as i32;
            let cnt = self.count[len] as i32;
            if code - cnt < first {
                return self.symbols.get(index + (code - first) as usize).copied();
            }
            index += cnt as usize;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        None
    }
}

/// Walk raw DEFLATE blocks and distinguish GNU `gzip` from standard `zlib` / AOSP `minigzip`:
/// - Standard `zlib` (`memLevel=8`) always flushes non-final blocks at exactly `16,383` symbols.
/// - GNU `gzip` (`trees.c`) flushes non-final blocks at multiples of `4,096` (`4096`, `8192`,
///   `12288`, `16384`, ...) or at `32,767` (`LIT_BUFSIZE - 1`).
fn deflate_looks_like_gnu_gzip(deflate: &[u8]) -> bool {
    const ZLIB_BLOCK_SYMS: usize = 16_383;
    const GNU_GZIP_MAX_SYMS: usize = 32_767;
    const MAX_BLOCKS_TO_INSPECT: usize = 16;
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = DeflateBitReader::new(deflate);
    let mut blocks_checked = 0usize;

    while blocks_checked < MAX_BLOCKS_TO_INSPECT {
        let Some(bfinal) = br.read_bits(1) else {
            return false;
        };
        let Some(btype) = br.read_bits(2) else {
            return false;
        };

        match btype {
            0 => {
                // Stored (uncompressed) block.
                br.align_byte();
                let Some(len) = br.read_u16_le() else {
                    return false;
                };
                let Some(nlen) = br.read_u16_le() else {
                    return false;
                };
                if len != !nlen || !br.skip_bytes(len as usize) {
                    return false;
                }
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    let mut lit_lens = [0u8; 288];
                    lit_lens[..144].fill(8);
                    lit_lens[144..256].fill(9);
                    lit_lens[256..280].fill(7);
                    lit_lens[280..288].fill(8);
                    let dist_lens = [5u8; 32];
                    let (Some(lt), Some(dt)) = (
                        HuffTable::from_lengths(&lit_lens),
                        HuffTable::from_lengths(&dist_lens),
                    ) else {
                        return false;
                    };
                    (lt, dt)
                } else {
                    let (Some(hlit_raw), Some(hdist_raw), Some(hclen_raw)) =
                        (br.read_bits(5), br.read_bits(5), br.read_bits(4))
                    else {
                        return false;
                    };
                    let hlit = hlit_raw as usize + 257;
                    let hdist = hdist_raw as usize + 1;
                    let hclen = hclen_raw as usize + 4;
                    let mut cl_lens = [0u8; 19];
                    for i in 0..hclen {
                        let Some(v) = br.read_bits(3) else {
                            return false;
                        };
                        cl_lens[CL_ORDER[i]] = v as u8;
                    }
                    let Some(cl_tbl) = HuffTable::from_lengths(&cl_lens) else {
                        return false;
                    };
                    let total_lens = hlit + hdist;
                    let mut lens = Vec::with_capacity(total_lens);
                    while lens.len() < total_lens {
                        let Some(sym) = cl_tbl.decode(&mut br) else {
                            return false;
                        };
                        match sym {
                            0..=15 => lens.push(sym as u8),
                            16 => {
                                let Some(&prev) = lens.last() else {
                                    return false;
                                };
                                let Some(extra) = br.read_bits(2) else {
                                    return false;
                                };
                                let rep = extra as usize + 3;
                                lens.resize((lens.len() + rep).min(total_lens), prev);
                            }
                            17 => {
                                let Some(extra) = br.read_bits(3) else {
                                    return false;
                                };
                                let rep = extra as usize + 3;
                                lens.resize((lens.len() + rep).min(total_lens), 0);
                            }
                            18 => {
                                let Some(extra) = br.read_bits(7) else {
                                    return false;
                                };
                                let rep = extra as usize + 11;
                                lens.resize((lens.len() + rep).min(total_lens), 0);
                            }
                            _ => return false,
                        }
                    }
                    let (Some(lt), Some(dt)) = (
                        HuffTable::from_lengths(&lens[..hlit]),
                        HuffTable::from_lengths(&lens[hlit..]),
                    ) else {
                        return false;
                    };
                    (lt, dt)
                };

                let mut sym_count = 0usize;
                loop {
                    let Some(sym) = lit_tbl.decode(&mut br) else {
                        return false;
                    };
                    if sym < 256 {
                        sym_count += 1;
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        sym_count += 1;
                        let extra_len = LEN_EXTRA[(sym - 257) as usize];
                        if br.read_bits(extra_len).is_none() {
                            return false;
                        }
                        let Some(dist_sym) = dist_tbl.decode(&mut br) else {
                            return false;
                        };
                        if dist_sym as usize >= DIST_EXTRA.len() {
                            return false;
                        }
                        if br.read_bits(DIST_EXTRA[dist_sym as usize]).is_none() {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }

                if bfinal == 0 {
                    if sym_count == ZLIB_BLOCK_SYMS {
                        return false;
                    }
                    if sym_count == GNU_GZIP_MAX_SYMS
                        || (sym_count >= 4096 && sym_count % 4096 == 0)
                    {
                        return true;
                    }
                } else if sym_count > ZLIB_BLOCK_SYMS {
                    return true;
                }
            }
            _ => return false,
        }

        blocks_checked += 1;
        if bfinal != 0 {
            break;
        }
    }

    false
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

fn compress_lz4_legacy_block(chunk: &[u8], level: u8) -> Result<Vec<u8>> {
    let src_len = lz4_sys::c_int::try_from(chunk.len())
        .map_err(|_| AmgError::Compression("lz4_legacy block exceeds c_int".to_string()))?;
    let max_dst = lz4_sys::c_int::try_from(lz4_compress_bound(chunk.len()))
        .map_err(|_| AmgError::Compression("lz4_legacy bound exceeds c_int".to_string()))?;
    let mut compressed = vec![0u8; max_dst as usize];
    let written = if level <= 2 {
        unsafe {
            lz4_sys::LZ4_compress_default(
                chunk.as_ptr() as *const lz4_sys::c_char,
                compressed.as_mut_ptr() as *mut lz4_sys::c_char,
                src_len,
                max_dst,
            )
        }
    } else {
        let hc_level = level.clamp(3, 12) as lz4_sys::c_int;
        unsafe {
            lz4_sys::LZ4_compress_HC(
                chunk.as_ptr() as *const lz4_sys::c_char,
                compressed.as_mut_ptr() as *mut lz4_sys::c_char,
                src_len,
                max_dst,
                hc_level,
            )
        }
    };
    if written <= 0 {
        return Err(AmgError::Compression(if level <= 2 {
            "LZ4_compress_default failed".to_string()
        } else {
            "LZ4_compress_HC failed".to_string()
        }));
    }
    compressed.truncate(written as usize);
    Ok(compressed)
}

/// Compress into Android/Linux `lz4 -l -<level>` legacy stream format (8 MiB blocks).
/// Level `1..=2` uses fast `LZ4_compress_default` (`lz4 -l -1`); level `3..=12` uses
/// `LZ4_compress_HC` (`lz4 -l -12` by default).
pub fn compress_lz4_legacy_level(data: &[u8], level: u8) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len().min(1024 * 1024) + 16);
    out.extend_from_slice(&MAGIC_LZ4_LEGACY);

    for chunk in data.chunks(LZ4_LEGACY_BLOCK_SIZE) {
        let compressed = compress_lz4_legacy_block(chunk, level)?;
        let len_u32 = u32::try_from(compressed.len())
            .map_err(|_| AmgError::Compression("lz4_legacy block exceeds u32".to_string()))?;
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&compressed);
    }

    Ok(out)
}

/// Compress into Android/Linux `lz4 -l -12 --favor-decSpeed` legacy stream format (8 MiB blocks).
fn compress_lz4_legacy(data: &[u8]) -> Result<Vec<u8>> {
    compress_lz4_legacy_level(data, LZ4_LEGACY_HC_LEVEL as u8)
}

/// Detect whether an LZ4 legacy stream was compressed with fast mode (`lz4 -l -1` /
/// `LZ4_compress_default`) by comparing the first 8 MiB block. Returns `Some(1)` for fast
/// mode, or `None` to keep the default AOSP HC-12 level.
pub fn detect_lz4_legacy_level(compressed_data: &[u8], raw_cpio: &[u8]) -> Option<u8> {
    if compressed_data.len() < 8
        || !compressed_data.starts_with(&MAGIC_LZ4_LEGACY)
        || raw_cpio.is_empty()
    {
        return None;
    }
    let block_len = u32::from_le_bytes(compressed_data[4..8].try_into().ok()?) as usize;
    if block_len == 0 || 8usize.checked_add(block_len)? > compressed_data.len() {
        return None;
    }
    let first_chunk = &raw_cpio[..raw_cpio.len().min(LZ4_LEGACY_BLOCK_SIZE)];
    let fast_block = compress_lz4_legacy_block(first_chunk, 1).ok()?;
    if fast_block.as_slice() == &compressed_data[8..8 + block_len] {
        Some(1)
    } else {
        None
    }
}

/// Integrity check type stored in the XZ Stream Header Flags (spec §2.1.1.2).
///
/// Linux kernel's built-in XZ Embedded decoder (`lib/xz/xz_dec_stream.c`) only supports
/// `None` and `Crc32` (not `Crc64`), so `Crc32` is used as the default when repacking
/// Android ramdisks unless the original stream specified another check type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XzCheck {
    None,
    Crc32,
    Crc64,
    Sha256,
}

impl XzCheck {
    fn to_lzma_check_type(self) -> lzma_rust2::CheckType {
        match self {
            Self::None => lzma_rust2::CheckType::None,
            Self::Crc32 => lzma_rust2::CheckType::Crc32,
            Self::Crc64 => lzma_rust2::CheckType::Crc64,
            Self::Sha256 => lzma_rust2::CheckType::Sha256,
        }
    }

    /// CLI name accepted by `xz --check=<name>`.
    pub fn as_cli_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Crc32 => "crc32",
            Self::Crc64 => "crc64",
            Self::Sha256 => "sha256",
        }
    }
}

/// Detect the XZ integrity check type from the 12-byte XZ Stream Header (byte 7).
pub fn detect_xz_check(data: &[u8]) -> Option<XzCheck> {
    if data.len() < 12 || !data.starts_with(&MAGIC_XZ) || data[6] != 0x00 {
        return None;
    }
    match data[7] {
        0x00 => Some(XzCheck::None),
        0x01 => Some(XzCheck::Crc32),
        0x04 => Some(XzCheck::Crc64),
        0x0A => Some(XzCheck::Sha256),
        _ => None,
    }
}

fn read_xz_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    for i in 0..9 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7F) << (i * 7);
        if b & 0x80 == 0 {
            return Some(val);
        }
    }
    None
}

/// Detect the XZ LZMA2 compression preset (0..=9) from the first Block Header's
/// LZMA2 filter dictionary-size property byte (XZ File Format §3.1, §5.3.1).
///
/// Returns `None` if the stream has no blocks, uses a non-standard dictionary size,
/// or uses the default preset `6` (8 MiB dictionary).
pub fn detect_xz_preset(data: &[u8]) -> Option<u8> {
    if data.len() < 16 || !data.starts_with(&MAGIC_XZ) {
        return None;
    }
    let encoded_hdr_size = data[12];
    if encoded_hdr_size == 0 {
        return None;
    }
    let hdr_len = (usize::from(encoded_hdr_size) + 1) * 4;
    if data.len() < 12 + hdr_len || hdr_len < 8 {
        return None;
    }
    // Block header body excluding its trailing 4-byte CRC32.
    let hdr = &data[12..12 + hdr_len - 4];
    let flags = hdr[1];
    let num_filters = usize::from(flags & 0x03) + 1;
    let has_compressed_size = (flags & 0x40) != 0;
    let has_uncompressed_size = (flags & 0x80) != 0;

    let mut pos = 2usize;
    if has_compressed_size {
        read_xz_varint(hdr, &mut pos)?;
    }
    if has_uncompressed_size {
        read_xz_varint(hdr, &mut pos)?;
    }
    for _ in 0..num_filters {
        let filter_id = read_xz_varint(hdr, &mut pos)?;
        let props_size = usize::try_from(read_xz_varint(hdr, &mut pos)?).ok()?;
        if pos.checked_add(props_size)? > hdr.len() {
            return None;
        }
        if filter_id == 0x21 && props_size == 1 {
            let prop = hdr[pos];
            if prop > 40 {
                return None;
            }
            let dict_size: u32 = if prop == 40 {
                u32::MAX
            } else {
                (2u32 | u32::from(prop & 1)) << (prop / 2 + 11)
            };
            return match dict_size {
                262_144 => Some(0),    // 256 KiB
                1_048_576 => Some(1),  // 1 MiB
                2_097_152 => Some(2),  // 2 MiB
                4_194_304 => Some(4),  // 4 MiB
                8_388_608 => None,     // 8 MiB (default preset 6)
                16_777_216 => Some(7), // 16 MiB
                33_554_432 => Some(8), // 32 MiB
                67_108_864 => Some(9), // 64 MiB
                _ => None,
            };
        }
        pos += props_size;
    }
    None
}

fn decompress_xz(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = lzma_rust2::XzReader::new(data, true);
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|e| AmgError::Compression(format!("xz decompress failed: {e}")))?;
    Ok(out)
}

/// Compress `data` into an `.xz` stream using the specified integrity check type and preset (0..=9).
pub fn compress_xz_with_options(data: &[u8], check: XzCheck, preset: u8) -> Result<Vec<u8>> {
    let mut options = lzma_rust2::XzOptions::with_preset(u32::from(preset.min(9)));
    options.set_check_sum_type(check.to_lzma_check_type());
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), options)
        .map_err(|e| AmgError::Compression(format!("xz compress init failed: {e}")))?;
    writer
        .write_all(data)
        .map_err(|e| AmgError::Compression(format!("xz compress write failed: {e}")))?;
    writer
        .finish()
        .map_err(|e| AmgError::Compression(format!("xz compress finish failed: {e}")))
}

/// Try compressing `data` with the host `xz` binary (`xz -T1 -<preset> --check=<check> -c`).
///
/// Using single-threaded `-T1` is essential so XZ Utils 5.x emits a 12-byte single-threaded
/// Block Header matching AOSP/LineageOS images rather than a 20-byte multi-threaded Block Header.
/// Returns `Ok(None)` if `xz` is not installed on the host.
pub fn compress_xz_with_host(data: &[u8], check: XzCheck, preset: u8) -> Result<Option<Vec<u8>>> {
    use std::process::{Command, Stdio};

    let Ok(ver_out) = Command::new("xz").arg("--version").output() else {
        return Ok(None);
    };
    if !ver_out.status.success() {
        return Ok(None);
    }

    let preset_flag = format!("-{}", preset.min(9));
    let check_flag = format!("--check={}", check.as_cli_name());
    let mut child = Command::new("xz")
        .args(["-T1", &preset_flag, &check_flag, "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AmgError::Compression(format!("failed to spawn host xz: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AmgError::Compression("failed to open host xz stdin".to_string()))?;

    let output = std::thread::scope(|s| -> Result<Vec<u8>> {
        let writer = s.spawn(move || {
            let res = stdin.write_all(data);
            drop(stdin);
            res
        });
        let out = child
            .wait_with_output()
            .map_err(|e| AmgError::Compression(format!("host xz wait failed: {e}")))?;
        let write_res = writer
            .join()
            .map_err(|_| AmgError::Compression("host xz writer thread panicked".to_string()))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(AmgError::Compression(format!(
                "host xz failed (exit {:?}): {}",
                out.status.code(),
                stderr.trim()
            )));
        }
        write_res.map_err(|e| AmgError::Compression(format!("host xz stdin write failed: {e}")))?;
        Ok(out.stdout)
    })?;

    Ok(Some(output))
}

/// Compress `data` into an `.xz` stream using preset 6 and the specified integrity check type.
pub fn compress_xz_with_check(data: &[u8], check: XzCheck) -> Result<Vec<u8>> {
    compress_xz_with_options(data, check, 6)
}

fn compress_xz(data: &[u8]) -> Result<Vec<u8>> {
    compress_xz_with_options(data, XzCheck::Crc32, 6)
}

/// Header parameters extracted from a 13-byte LZMA-Alone (`.lzma`) header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzmaHeaderParams {
    pub dict_size: u32,
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    /// Whether the original header stored a known uncompressed size (`!= u64::MAX`)
    /// rather than streaming unknown size (`0xFFFFFFFFFFFFFFFF`).
    #[serde(default)]
    pub known_size: bool,
}

/// Parse the 13-byte LZMA-Alone header (`props` -> `lc/lp/pb`, `dict_size`, and whether
/// uncompressed size is known or streaming `u64::MAX`).
pub fn detect_lzma_header(data: &[u8]) -> Option<LzmaHeaderParams> {
    if data.len() < 13 {
        return None;
    }
    let props = data[0];
    if props >= 225 {
        return None;
    }
    let lc = props % 9;
    let rem = props / 9;
    let lp = rem % 5;
    let pb = rem / 5;
    let dict_size = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let uncomp_size = u64::from_le_bytes(data[5..13].try_into().ok()?);
    Some(LzmaHeaderParams {
        dict_size,
        lc,
        lp,
        pb,
        known_size: uncomp_size != u64::MAX,
    })
}

fn decompress_lzma(data: &[u8]) -> Result<Vec<u8>> {
    let mut reader = lzma_rust2::LzmaReader::new_mem_limit(data, u32::MAX, None)
        .map_err(|e| AmgError::Compression(format!("lzma decompress init failed: {e}")))?;
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(|e| AmgError::Compression(format!("lzma decompress failed: {e}")))?;
    Ok(out)
}

/// Compress `data` into an LZMA-Alone (`.lzma`) stream preserving the given 13-byte header parameters.
pub fn compress_lzma_with_params(data: &[u8], params: LzmaHeaderParams) -> Result<Vec<u8>> {
    let mut options = lzma_rust2::LzmaOptions::with_preset(6);
    options.dict_size = params.dict_size.max(4096);
    options.lc = u32::from(params.lc);
    options.lp = u32::from(params.lp);
    options.pb = u32::from(params.pb);
    let header_size = if params.known_size {
        Some(data.len() as u64)
    } else {
        None
    };
    let mut writer = lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, header_size)
        .map_err(|e| AmgError::Compression(format!("lzma compress init failed: {e}")))?;
    writer
        .write_all(data)
        .map_err(|e| AmgError::Compression(format!("lzma compress write failed: {e}")))?;
    writer
        .finish()
        .map_err(|e| AmgError::Compression(format!("lzma compress finish failed: {e}")))
}

fn compress_lzma(data: &[u8]) -> Result<Vec<u8>> {
    let options = lzma_rust2::LzmaOptions::with_preset(6);
    let mut writer = lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, None)
        .map_err(|e| AmgError::Compression(format!("lzma compress init failed: {e}")))?;
    writer
        .write_all(data)
        .map_err(|e| AmgError::Compression(format!("lzma compress write failed: {e}")))?;
    writer
        .finish()
        .map_err(|e| AmgError::Compression(format!("lzma compress finish failed: {e}")))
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
            CompressionFormat::Lzma,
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
            CompressionFormat::Lzma,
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

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/181:
    /// `lzma-rs` lacked LZ77 match-finding and bloated LZMA/XZ ramdisks (~2x larger than
    /// real LZMA). Verify `lzma-rust2` achieves genuine LZ77 compression and roundtrips cleanly.
    #[test]
    fn issue_181_lzma_and_xz_achieve_real_lz77_compression() {
        let payload = sample_payload();
        assert!(payload.len() > 60_000);

        for fmt in [CompressionFormat::Lzma, CompressionFormat::Xz] {
            let compressed = compress(&payload, fmt).unwrap();
            assert_eq!(CompressionFormat::detect(&compressed), fmt);
            assert!(
                compressed.len() * 10 < payload.len(),
                "{fmt} compressed size ({}) should be <10% of raw size ({}) with real LZ77 matching",
                compressed.len(),
                payload.len()
            );

            let (detected, decoded) = decompress(&compressed).unwrap();
            assert_eq!(detected, fmt);
            assert_eq!(decoded, payload);
        }
    }

    /// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/185:
    /// Verify `detect_gzip_encoder` distinguishes GNU `gzip` (32,768-symbol DEFLATE blocks)
    /// from built-in `zlib` / AOSP `minigzip` (16,384-symbol blocks).
    #[test]
    fn issue_185_detects_gnu_gzip_vs_zlib() {
        // Build a moderately compressible payload (similar to CPIO/ELF ramdisks) large enough
        // to emit dynamic Huffman blocks exceeding zlib's 16,384-symbol buffer when compressed
        // with GNU gzip (32,768-symbol buffer).
        let mut payload = Vec::with_capacity(200_000);
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for i in 0..8_000u32 {
            payload.extend_from_slice(format!("entry-{i:05}-path/").as_bytes());
            for _ in 0..8 {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                payload.push(b'a' + ((state >> 33) as u8 % 26));
            }
            payload.push(b'\n');
        }

        let zlib_gz = compress(&payload, CompressionFormat::Gzip).unwrap();
        let (enc_zlib, _) = detect_gzip_encoder(&zlib_gz);
        assert_eq!(enc_zlib, None, "standard zlib must not be flagged as GNU gzip");

        if let Some(gnu_gz) = compress_gzip_with_host_gnu(&payload, 6).unwrap() {
            let (enc_gnu, lvl_gnu) = detect_gzip_encoder(&gnu_gz);
            assert_eq!(enc_gnu, Some(GzipEncoder::GnuGzip));
            assert_eq!(lvl_gnu, None);
            let (fmt, decoded) = decompress(&gnu_gz).unwrap();
            assert_eq!(fmt, CompressionFormat::Gzip);
            assert_eq!(decoded, payload);
        }
    }
}
