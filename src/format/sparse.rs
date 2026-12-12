//! Streaming Android Sparse Image (`0xED26FF3A`) inspector, unpacker (`simg2img`),
//! and repacker (`img2simg`) with constant memory usage for multi-GB images.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{AmgError, Result};

/// Android sparse image magic (`0xED26FF3A` little-endian).
pub const SPARSE_MAGIC: [u8; 4] = [0x3A, 0xFF, 0x26, 0xED];
pub const SPARSE_MAGIC_U32: u32 = 0xED26_FF3A;
pub const SPARSE_FILE_HEADER_SIZE: u16 = 28;
pub const SPARSE_CHUNK_HEADER_SIZE: u16 = 12;

pub const CHUNK_TYPE_RAW: u16 = 0xCAC1;
pub const CHUNK_TYPE_FILL: u16 = 0xCAC2;
pub const CHUNK_TYPE_DONT_CARE: u16 = 0xCAC3;
pub const CHUNK_TYPE_CRC32: u16 = 0xCAC4;

/// Maximum RAW chunk payload size when packing (64 MiB, matching libsparse practice).
const MAX_RAW_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
const STREAM_BUF_SIZE: usize = 256 * 1024;

/// Parsed 28-byte Android sparse file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseHeader {
    pub major_version: u16,
    pub minor_version: u16,
    pub file_hdr_sz: u16,
    pub chunk_hdr_sz: u16,
    pub blk_sz: u32,
    pub total_blks: u32,
    pub total_chunks: u32,
    pub image_checksum: u32,
}

impl SparseHeader {
    pub fn read_from<R: Read + Seek>(reader: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 28];
        reader.read_exact(&mut hdr).map_err(|e| {
            AmgError::InvalidImage(format!("failed to read sparse header: {e}"))
        })?;

        let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
        if magic != SPARSE_MAGIC_U32 {
            return Err(AmgError::InvalidImage(format!(
                "invalid sparse magic: {magic:#010x}"
            )));
        }

        let major_version = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
        let minor_version = u16::from_le_bytes(hdr[6..8].try_into().unwrap());
        let file_hdr_sz = u16::from_le_bytes(hdr[8..10].try_into().unwrap());
        let chunk_hdr_sz = u16::from_le_bytes(hdr[10..12].try_into().unwrap());
        let blk_sz = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        let total_blks = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let total_chunks = u32::from_le_bytes(hdr[20..24].try_into().unwrap());
        let image_checksum = u32::from_le_bytes(hdr[24..28].try_into().unwrap());

        if major_version != 1 {
            return Err(AmgError::InvalidImage(format!(
                "unsupported sparse major version: {major_version}"
            )));
        }
        if file_hdr_sz < SPARSE_FILE_HEADER_SIZE {
            return Err(AmgError::InvalidImage(format!(
                "invalid sparse file_hdr_sz: {file_hdr_sz}"
            )));
        }
        if chunk_hdr_sz < SPARSE_CHUNK_HEADER_SIZE {
            return Err(AmgError::InvalidImage(format!(
                "invalid sparse chunk_hdr_sz: {chunk_hdr_sz}"
            )));
        }
        if blk_sz == 0 || !blk_sz.is_multiple_of(4) {
            return Err(AmgError::InvalidImage(format!(
                "invalid sparse block size: {blk_sz}"
            )));
        }

        if file_hdr_sz > SPARSE_FILE_HEADER_SIZE {
            let extra = i64::from(file_hdr_sz - SPARSE_FILE_HEADER_SIZE);
            reader.seek(SeekFrom::Current(extra))?;
        }

        Ok(Self {
            major_version,
            minor_version,
            file_hdr_sz,
            chunk_hdr_sz,
            blk_sz,
            total_blks,
            total_chunks,
            image_checksum,
        })
    }

    pub fn to_bytes(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        out[0..4].copy_from_slice(&SPARSE_MAGIC);
        out[4..6].copy_from_slice(&self.major_version.to_le_bytes());
        out[6..8].copy_from_slice(&self.minor_version.to_le_bytes());
        out[8..10].copy_from_slice(&self.file_hdr_sz.to_le_bytes());
        out[10..12].copy_from_slice(&self.chunk_hdr_sz.to_le_bytes());
        out[12..16].copy_from_slice(&self.blk_sz.to_le_bytes());
        out[16..20].copy_from_slice(&self.total_blks.to_le_bytes());
        out[20..24].copy_from_slice(&self.total_chunks.to_le_bytes());
        out[24..28].copy_from_slice(&self.image_checksum.to_le_bytes());
        out
    }

    pub fn logical_size(&self) -> u64 {
        u64::from(self.total_blks) * u64::from(self.blk_sz)
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkHeader {
    chunk_type: u16,
    chunk_sz: u32,
    total_sz: u32,
}

impl ChunkHeader {
    fn read_from<R: Read + Seek>(reader: &mut R, chunk_hdr_sz: u16) -> Result<Self> {
        let mut buf = [0u8; 12];
        reader.read_exact(&mut buf).map_err(|e| {
            AmgError::InvalidImage(format!("failed to read sparse chunk header: {e}"))
        })?;
        let chunk_type = u16::from_le_bytes(buf[0..2].try_into().unwrap());
        let chunk_sz = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let total_sz = u32::from_le_bytes(buf[8..12].try_into().unwrap());

        if total_sz < u32::from(chunk_hdr_sz) {
            return Err(AmgError::InvalidImage(format!(
                "sparse chunk total_sz ({total_sz}) smaller than header ({chunk_hdr_sz})"
            )));
        }

        if chunk_hdr_sz > SPARSE_CHUNK_HEADER_SIZE {
            let extra = i64::from(chunk_hdr_sz - SPARSE_CHUNK_HEADER_SIZE);
            reader.seek(SeekFrom::Current(extra))?;
        }

        Ok(Self {
            chunk_type,
            chunk_sz,
            total_sz,
        })
    }

    fn write_to<W: Write>(writer: &mut W, chunk_type: u16, chunk_sz: u32, total_sz: u32) -> Result<()> {
        let mut buf = [0u8; 12];
        buf[0..2].copy_from_slice(&chunk_type.to_le_bytes());
        buf[2..4].copy_from_slice(&0u16.to_le_bytes());
        buf[4..8].copy_from_slice(&chunk_sz.to_le_bytes());
        buf[8..12].copy_from_slice(&total_sz.to_le_bytes());
        writer.write_all(&buf)?;
        Ok(())
    }
}

/// JSON manifest written to `amg.json` when unpacking a sparse image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseManifest {
    pub source_name: String,
    pub raw_file: String,
    pub major_version: u16,
    pub minor_version: u16,
    pub block_size: u32,
    pub total_blocks: u32,
    pub original_sparse_size: u64,
    #[serde(default)]
    pub has_crc32_chunk: bool,
}

/// Structured summary returned by `amg inspect <sparse.img>`.
#[derive(Debug, Clone, Serialize)]
pub struct SparseInspectInfo {
    pub format: String,
    pub version: String,
    pub block_size: u32,
    pub total_blocks: u32,
    pub logical_size: u64,
    pub sparse_size: u64,
    pub total_chunks: u32,
    pub raw_chunks: u32,
    pub fill_chunks: u32,
    pub dont_care_chunks: u32,
    pub crc32_chunks: u32,
    pub image_checksum: u32,
}

/// Result summary returned after streaming repack to sparse format.
#[derive(Debug, Clone)]
pub struct SparsePackSummary {
    pub sparse_size: u64,
    pub logical_size: u64,
    pub total_chunks: u32,
    pub block_size: u32,
}

/// Fast 4-byte magic check without loading the whole file into memory.
pub fn is_sparse_file(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut magic = [0u8; 4];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == SPARSE_MAGIC),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(AmgError::Io(e)),
    }
}

/// Inspect a sparse image by scanning only its file header and chunk headers (O(chunks), tiny RAM).
pub fn inspect_sparse_file(path: &Path) -> Result<SparseInspectInfo> {
    let sparse_size = fs::metadata(path)?.len();
    let mut reader = BufReader::new(File::open(path)?);
    let header = SparseHeader::read_from(&mut reader)?;

    let mut raw_chunks = 0u32;
    let mut fill_chunks = 0u32;
    let mut dont_care_chunks = 0u32;
    let mut crc32_chunks = 0u32;

    for _ in 0..header.total_chunks {
        let ch = ChunkHeader::read_from(&mut reader, header.chunk_hdr_sz)?;
        let data_bytes = i64::from(ch.total_sz - u32::from(header.chunk_hdr_sz));
        match ch.chunk_type {
            CHUNK_TYPE_RAW => raw_chunks += 1,
            CHUNK_TYPE_FILL => fill_chunks += 1,
            CHUNK_TYPE_DONT_CARE => dont_care_chunks += 1,
            CHUNK_TYPE_CRC32 => crc32_chunks += 1,
            other => {
                return Err(AmgError::InvalidImage(format!(
                    "unknown sparse chunk type: {other:#06x}"
                )));
            }
        }
        if data_bytes > 0 {
            reader.seek(SeekFrom::Current(data_bytes))?;
        }
    }

    Ok(SparseInspectInfo {
        format: "sparse".to_string(),
        version: format!("{}.{}", header.major_version, header.minor_version),
        block_size: header.blk_sz,
        total_blocks: header.total_blks,
        logical_size: header.logical_size(),
        sparse_size,
        total_chunks: header.total_chunks,
        raw_chunks,
        fill_chunks,
        dont_care_chunks,
        crc32_chunks,
        image_checksum: header.image_checksum,
    })
}

/// Stream-decompress an Android sparse image into `<out_dir>/<source_name>.raw.img`.
pub fn unpack_sparse_file(
    path: &Path,
    source_name: &str,
    out_dir: &Path,
) -> Result<SparseManifest> {
    let original_sparse_size = fs::metadata(path)?.len();
    let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, File::open(path)?);
    let header = SparseHeader::read_from(&mut reader)?;

    fs::create_dir_all(out_dir)?;
    let raw_file = format!("{source_name}.raw.img");
    let raw_path = out_dir.join(&raw_file);
    let mut out_file = File::create(&raw_path)?;

    let blk_sz = header.blk_sz as usize;
    let mut copy_buf = vec![0u8; STREAM_BUF_SIZE];
    let mut fill_block = vec![0u8; blk_sz];
    let mut has_crc32_chunk = false;
    let mut blocks_written = 0u64;

    for idx in 0..header.total_chunks {
        let ch = ChunkHeader::read_from(&mut reader, header.chunk_hdr_sz)?;
        let data_bytes = u64::from(ch.total_sz - u32::from(header.chunk_hdr_sz));
        let expected_out_bytes = u64::from(ch.chunk_sz) * u64::from(header.blk_sz);

        match ch.chunk_type {
            CHUNK_TYPE_RAW => {
                if data_bytes != expected_out_bytes {
                    return Err(AmgError::InvalidImage(format!(
                        "sparse RAW chunk #{idx} data length mismatch: {data_bytes} != {expected_out_bytes}"
                    )));
                }
                let mut remaining = data_bytes;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(copy_buf.len());
                    reader.read_exact(&mut copy_buf[..to_read])?;
                    out_file.write_all(&copy_buf[..to_read])?;
                    remaining -= to_read as u64;
                }
                blocks_written += u64::from(ch.chunk_sz);
            }
            CHUNK_TYPE_FILL => {
                if data_bytes != 4 {
                    return Err(AmgError::InvalidImage(format!(
                        "sparse FILL chunk #{idx} must have 4-byte payload, got {data_bytes}"
                    )));
                }
                let mut pat = [0u8; 4];
                reader.read_exact(&mut pat)?;
                for slot in fill_block.chunks_exact_mut(4) {
                    slot.copy_from_slice(&pat);
                }
                for _ in 0..ch.chunk_sz {
                    out_file.write_all(&fill_block)?;
                }
                blocks_written += u64::from(ch.chunk_sz);
            }
            CHUNK_TYPE_DONT_CARE => {
                if data_bytes != 0 {
                    return Err(AmgError::InvalidImage(format!(
                        "sparse DONT_CARE chunk #{idx} must have 0-byte payload, got {data_bytes}"
                    )));
                }
                if expected_out_bytes > 0 {
                    let jump = i64::try_from(expected_out_bytes).map_err(|_| {
                        AmgError::InvalidImage("sparse DONT_CARE chunk exceeds i64".to_string())
                    })?;
                    out_file.seek(SeekFrom::Current(jump))?;
                }
                blocks_written += u64::from(ch.chunk_sz);
            }
            CHUNK_TYPE_CRC32 => {
                if data_bytes != 4 {
                    return Err(AmgError::InvalidImage(format!(
                        "sparse CRC32 chunk #{idx} must have 4-byte payload, got {data_bytes}"
                    )));
                }
                let mut crc_bytes = [0u8; 4];
                reader.read_exact(&mut crc_bytes)?;
                has_crc32_chunk = true;
            }
            other => {
                return Err(AmgError::InvalidImage(format!(
                    "unknown sparse chunk type {other:#06x} at chunk #{idx}"
                )));
            }
        }
    }

    // Ensure exact logical file length even if the last chunk was DONT_CARE.
    let final_len = header.logical_size().max(blocks_written * u64::from(header.blk_sz));
    out_file.set_len(final_len)?;
    out_file.flush()?;

    Ok(SparseManifest {
        source_name: source_name.to_string(),
        raw_file,
        major_version: header.major_version,
        minor_version: header.minor_version,
        block_size: header.blk_sz,
        total_blocks: header.total_blks,
        original_sparse_size,
        has_crc32_chunk,
    })
}

/// Stream-compress `<dir>/<manifest.raw_file>` back into an Android sparse image at `out_path`.
pub fn pack_sparse_file(
    dir: &Path,
    manifest: &SparseManifest,
    out_path: &Path,
) -> Result<SparsePackSummary> {
    let raw_path = dir.join(&manifest.raw_file);
    let raw_len = fs::metadata(&raw_path)?.len();
    let blk_sz = manifest.block_size as usize;
    if blk_sz == 0 || !blk_sz.is_multiple_of(4) {
        return Err(AmgError::InvalidArgument(format!(
            "invalid sparse block size in manifest: {}",
            manifest.block_size
        )));
    }

    let total_blocks_u64 = raw_len.div_ceil(blk_sz as u64);
    let total_blks = u32::try_from(total_blocks_u64).map_err(|_| {
        AmgError::InvalidArgument("raw image exceeds u32 sparse block count".to_string())
    })?;
    let max_raw_blocks = (MAX_RAW_CHUNK_BYTES / blk_sz as u64).max(1) as u32;

    let mut reader = BufReader::with_capacity(STREAM_BUF_SIZE, File::open(&raw_path)?);
    let mut writer = BufWriter::with_capacity(STREAM_BUF_SIZE, File::create(out_path)?);

    // Reserve space for 28-byte sparse header; patched at end.
    writer.write_all(&[0u8; 28])?;

    enum PendingRun {
        None,
        DontCare { blocks: u32 },
        Fill { pattern: [u8; 4], blocks: u32 },
        Raw { hdr_offset: u64, blocks: u32 },
    }

    let mut pending = PendingRun::None;
    let mut total_chunks = 0u32;
    let mut crc_state: u32 = 0xFFFF_FFFF;

    let flush_run = |pending: &mut PendingRun,
                     writer: &mut BufWriter<File>,
                     total_chunks: &mut u32|
     -> Result<()> {
        match std::mem::replace(pending, PendingRun::None) {
            PendingRun::None => {}
            PendingRun::DontCare { blocks } => {
                ChunkHeader::write_to(
                    writer,
                    CHUNK_TYPE_DONT_CARE,
                    blocks,
                    u32::from(SPARSE_CHUNK_HEADER_SIZE),
                )?;
                *total_chunks += 1;
            }
            PendingRun::Fill { pattern, blocks } => {
                ChunkHeader::write_to(
                    writer,
                    CHUNK_TYPE_FILL,
                    blocks,
                    u32::from(SPARSE_CHUNK_HEADER_SIZE) + 4,
                )?;
                writer.write_all(&pattern)?;
                *total_chunks += 1;
            }
            PendingRun::Raw { hdr_offset, blocks } => {
                writer.flush()?;
                let end_pos = writer.stream_position()?;
                let payload_sz = blocks
                    .checked_mul(manifest.block_size)
                    .and_then(|v| v.checked_add(u32::from(SPARSE_CHUNK_HEADER_SIZE)))
                    .ok_or_else(|| {
                        AmgError::InvalidImage("RAW chunk total_sz overflow".to_string())
                    })?;
                writer.seek(SeekFrom::Start(hdr_offset))?;
                ChunkHeader::write_to(writer, CHUNK_TYPE_RAW, blocks, payload_sz)?;
                writer.flush()?;
                writer.seek(SeekFrom::Start(end_pos))?;
                *total_chunks += 1;
            }
        }
        Ok(())
    };

    let mut block_buf = vec![0u8; blk_sz];
    for blk_idx in 0..total_blks {
        let remaining_in_file = raw_len.saturating_sub(u64::from(blk_idx) * blk_sz as u64);
        let to_read = (remaining_in_file as usize).min(blk_sz);
        reader.read_exact(&mut block_buf[..to_read])?;
        if to_read < blk_sz {
            block_buf[to_read..].fill(0);
        }

        if manifest.has_crc32_chunk {
            crc_state = crc32_update(crc_state, &block_buf);
        }

        if let Some(pat) = uniform_u32_pattern(&block_buf) {
            if pat == [0, 0, 0, 0] {
                match &mut pending {
                    PendingRun::DontCare { blocks } if *blocks < u32::MAX => {
                        *blocks += 1;
                    }
                    _ => {
                        flush_run(&mut pending, &mut writer, &mut total_chunks)?;
                        pending = PendingRun::DontCare { blocks: 1 };
                    }
                }
            } else {
                match &mut pending {
                    PendingRun::Fill { pattern, blocks }
                        if *pattern == pat && *blocks < u32::MAX =>
                    {
                        *blocks += 1;
                    }
                    _ => {
                        flush_run(&mut pending, &mut writer, &mut total_chunks)?;
                        pending = PendingRun::Fill {
                            pattern: pat,
                            blocks: 1,
                        };
                    }
                }
            }
        } else {
            let need_new_raw = !matches!(
                &pending,
                PendingRun::Raw { blocks, .. } if *blocks < max_raw_blocks
            );
            if need_new_raw {
                flush_run(&mut pending, &mut writer, &mut total_chunks)?;
                writer.flush()?;
                let hdr_offset = writer.stream_position()?;
                writer.write_all(&[0u8; 12])?;
                pending = PendingRun::Raw {
                    hdr_offset,
                    blocks: 0,
                };
            }
            writer.write_all(&block_buf)?;
            if let PendingRun::Raw { blocks, .. } = &mut pending {
                *blocks += 1;
            }
        }
    }

    flush_run(&mut pending, &mut writer, &mut total_chunks)?;

    let final_crc = if manifest.has_crc32_chunk {
        let crc = !crc_state;
        ChunkHeader::write_to(
            &mut writer,
            CHUNK_TYPE_CRC32,
            0,
            u32::from(SPARSE_CHUNK_HEADER_SIZE) + 4,
        )?;
        writer.write_all(&crc.to_le_bytes())?;
        total_chunks += 1;
        crc
    } else {
        0
    };

    writer.flush()?;
    let sparse_size = writer.stream_position()?;

    let final_header = SparseHeader {
        major_version: manifest.major_version,
        minor_version: manifest.minor_version,
        file_hdr_sz: SPARSE_FILE_HEADER_SIZE,
        chunk_hdr_sz: SPARSE_CHUNK_HEADER_SIZE,
        blk_sz: manifest.block_size,
        total_blks,
        total_chunks,
        image_checksum: final_crc,
    };
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(&final_header.to_bytes())?;
    writer.flush()?;

    Ok(SparsePackSummary {
        sparse_size,
        logical_size: final_header.logical_size(),
        total_chunks,
        block_size: manifest.block_size,
    })
}

/// If `block` consists entirely of a repeating 4-byte pattern, return `Some(pattern)`.
fn uniform_u32_pattern(block: &[u8]) -> Option<[u8; 4]> {
    if block.len() < 4 {
        return None;
    }
    let pat: [u8; 4] = block[0..4].try_into().unwrap();
    if block.chunks_exact(4).all(|c| c == pat) {
        Some(pat)
    } else {
        None
    }
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn sparse_streaming_unpack_pack_and_inspect_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let blk = 4096usize;

        // Build a raw image with: 1 RAW block, 3 DONT_CARE (zero) blocks, 2 FILL (0xDEADBEEF) blocks, 1 RAW block.
        let mut raw = Vec::with_capacity(7 * blk);
        let mut blk0 = vec![0u8; blk];
        blk0[0..16].copy_from_slice(b"ANDROID_SPARSE_0");
        raw.extend_from_slice(&blk0);
        raw.extend_from_slice(&vec![0u8; 3 * blk]);
        let pat = 0xDEAD_BEEFu32.to_le_bytes();
        for _ in 0..(2 * blk / 4) {
            raw.extend_from_slice(&pat);
        }
        let mut blk6 = vec![0u8; blk];
        blk6[blk - 8..].copy_from_slice(b"END_MARK");
        raw.extend_from_slice(&blk6);

        let raw_dir = tmp.path().join("src");
        fs::create_dir_all(&raw_dir).unwrap();
        fs::write(raw_dir.join("system.raw.img"), &raw).unwrap();

        let seed_manifest = SparseManifest {
            source_name: "system".to_string(),
            raw_file: "system.raw.img".to_string(),
            major_version: 1,
            minor_version: 0,
            block_size: blk as u32,
            total_blocks: 7,
            original_sparse_size: 0,
            has_crc32_chunk: true,
        };

        let sparse_path = tmp.path().join("system.img");
        let summary = pack_sparse_file(&raw_dir, &seed_manifest, &sparse_path).unwrap();
        assert_eq!(summary.logical_size, (7 * blk) as u64);
        // 5 chunks: RAW(1) + DONT_CARE(3) + FILL(2) + RAW(1) + CRC32
        assert_eq!(summary.total_chunks, 5);
        assert!(summary.sparse_size < summary.logical_size);
        assert!(is_sparse_file(&sparse_path).unwrap());

        let info = inspect_sparse_file(&sparse_path).unwrap();
        assert_eq!(info.raw_chunks, 2);
        assert_eq!(info.dont_care_chunks, 1);
        assert_eq!(info.fill_chunks, 1);
        assert_eq!(info.crc32_chunks, 1);
        assert_eq!(info.logical_size, (7 * blk) as u64);

        // Unpack back to raw and verify byte-for-byte identity with original raw image.
        let out_dir = tmp.path().join("out");
        let unpacked_manifest = unpack_sparse_file(&sparse_path, "system", &out_dir).unwrap();
        let unpacked_raw = fs::read(out_dir.join(&unpacked_manifest.raw_file)).unwrap();
        assert_eq!(unpacked_raw, raw);

        // Repack again and verify sparse-to-sparse 0-byte diff.
        let repacked_sparse = out_dir.join("system.repacked.img");
        pack_sparse_file(&out_dir, &unpacked_manifest, &repacked_sparse).unwrap();
        assert_eq!(fs::read(&repacked_sparse).unwrap(), fs::read(&sparse_path).unwrap());
    }
}
