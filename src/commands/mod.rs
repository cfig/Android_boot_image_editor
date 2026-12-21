mod linked;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap_complete::generate;
use tracing::{info, warn};

use crate::adb::{flash_partition, pull_partition, FlashOptions, PullOptions};
use crate::cli::{
    AvbArgs, AvbCertifyBootArgs, AvbCommands, AvbEraseFooterArgs, AvbExtractPubkeyArgs,
    AvbVerifyArgs, Commands, CompletionsArgs, DisableVerityArgs, FlashArgs, InspectArgs, PackArgs,
    PullArgs, UnpackArgs,
};
use crate::error::{AmgError, Result};
use crate::format::avb::{
    append_hash_footer, describe_pack_signing_key, describe_signing_key_match, disable_verity,
    erase_avb_footer, extract_avb_footer_config, identify_signing_key,
    infer_partition_name_from_avb_footer, inspect_avb_footer, load_avb_public_key_from_path,
    verify_avb_image, AvbAlgorithmType, AvbDescriptor, AvbDescriptorInspectInfo, AvbFooterConfig,
    AvbFooterInspectInfo, AvbVerifyReport, VbmetaImage, VbmetaInspectInfo,
};
use crate::format::boot::{
    certify_boot_v4_image, parse_gki_signature_blobs, BootImage, BootInspectInfo,
};
use crate::format::dtb::{
    inspect_dtb_bytes, pack_dtb_blob, unpack_dtb_blob, DtbInspectInfo, DtbManifest,
};
use crate::format::dtbo::{DtboImage, DtboInspectInfo};
use crate::format::ext4::{inspect_ext4_bytes, inspect_ext4_file, is_ext4_file, Ext4InspectInfo};
use crate::format::legacy_ota::{
    inspect_legacy_ota_file, is_legacy_ota_zip_file, pack_legacy_ota_file, unpack_legacy_ota_file,
    LegacyOtaInspectInfo,
};
use crate::format::misc::{MiscImage, MiscInspectInfo};
use crate::format::payload::{
    inspect_payload_file, is_payload_or_ota_zip_file, pack_ota_zip_file, pack_payload_file,
    unpack_payload_file, PayloadInspectInfo,
};
use crate::format::sparse::{
    inspect_sparse_file, is_sparse_file, pack_sparse_file, unpack_sparse_file, SparseInspectInfo,
};
use crate::format::vb1::{
    append_vb1_signature, default_target_for_source, extract_vb1_config, inspect_vb1_signature,
    should_auto_sign_for_os_version, Vb1Config,
};
use crate::format::vendor_boot::{VendorBootImage, VendorBootInspectInfo};
use crate::format::{
    append_samsung_trailer_if_present, detect_htc_volantis_wrapper, detect_image_kind_with_path,
    inspect_samsung_trailer, unpack_htc_volantis_wrapper, unpack_samsung_trailer,
    wrap_htc_volantis_if_present, AmgManifest, ImageKind, RawRamdiskManifest,
};
use crate::ramdisk::compress::decompress;
use crate::ramdisk::cpio::parse_cpio;
use crate::ramdisk::{pack_ramdisk, unpack_ramdisk};

pub fn dispatch(command: Commands) -> Result<()> {
    match command {
        Commands::Inspect(args) => run_inspect(args),
        Commands::Unpack(args) => run_unpack(args),
        Commands::Pack(args) => run_pack(args),
        Commands::Pull(args) => run_pull(args),
        Commands::Flash(args) => run_flash(args),
        Commands::Avb(args) => run_avb(args),
        Commands::Completions(args) => run_completions(args),
    }
}

#[derive(serde::Serialize)]
struct RawRamdiskInspectInfo {
    format: String,
    compressed_size: usize,
    compression: String,
    uncompressed_size: usize,
    entries: usize,
    regular_files: usize,
    directories: usize,
    symlinks: usize,
    special_nodes: usize,
}

fn run_inspect(args: InspectArgs) -> Result<()> {
    // Fast streaming paths for potentially multi-GB sparse or OTA payload/ota.zip images.
    if is_sparse_file(&args.image)? {
        let info = inspect_sparse_file(&args.image)?;
        if args.json {
            let json = serde_json::to_string_pretty(&info).map_err(|e| {
                AmgError::InvalidImage(format!("failed to serialize sparse info: {e}"))
            })?;
            println!("{json}");
        } else {
            print_sparse_inspect(&args.image, &info);
        }
        return Ok(());
    }
    if is_payload_or_ota_zip_file(&args.image)? {
        let info = inspect_payload_file(&args.image)?;
        if args.json {
            let json = serde_json::to_string_pretty(&info).map_err(|e| {
                AmgError::InvalidImage(format!("failed to serialize payload info: {e}"))
            })?;
            println!("{json}");
        } else {
            print_payload_inspect(&args.image, &info);
        }
        return Ok(());
    }
    if is_legacy_ota_zip_file(&args.image)? {
        let info = inspect_legacy_ota_file(&args.image)?;
        if args.json {
            let json = serde_json::to_string_pretty(&info).map_err(|e| {
                AmgError::InvalidImage(format!("failed to serialize legacy OTA info: {e}"))
            })?;
            println!("{json}");
        } else {
            print_legacy_ota_inspect(&args.image, &info);
        }
        return Ok(());
    }
    if is_ext4_file(&args.image)? {
        let info = inspect_ext4_file(&args.image)?;
        if args.json {
            let json = serde_json::to_string_pretty(&info).map_err(|e| {
                AmgError::InvalidImage(format!("failed to serialize ext4 info: {e}"))
            })?;
            println!("{json}");
        } else {
            print_ext4_inspect(&args.image, &info);
        }
        return Ok(());
    }

    let data = fs::read(&args.image)?;
    if crate::format::frp::has_marker(&data) {
        let image = crate::format::frp::FrpImage::parse(&data, &args.image)?;
        let info = image.inspect_info();
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(info)
                    .map_err(|e| AmgError::InvalidImage(e.to_string()))?
            );
        } else {
            print_frp_inspect(&args.image, info);
        }
        return Ok(());
    }
    match detect_image_kind_with_path(&data, Some(&args.image)) {
        Some(ImageKind::Boot | ImageKind::InitBoot) => {
            let htc = detect_htc_volantis_wrapper(&data);
            let boot_bytes = htc.as_ref().map(|w| w.payload).unwrap_or(&data);
            let image = BootImage::parse(boot_bytes)?;
            let mut info = image.inspect_info();
            info.file_size = data.len() as u64;
            info.avb = inspect_avb_footer(boot_bytes)?;
            if info.avb.is_none() {
                info.vb1 = inspect_vb1_signature(boot_bytes, image.payload_end_offset())?;
            }
            info.samsung_trailer = inspect_samsung_trailer(boot_bytes, image.payload_end_offset());
            info.htc_wrapper = htc.as_ref().map(|w| w.info.clone());
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize inspect info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_boot_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::VendorBoot) => {
            let image = VendorBootImage::parse(&data)?;
            let mut info = image.inspect_info();
            info.avb = inspect_avb_footer(&data)?;
            info.samsung_trailer = inspect_samsung_trailer(&data, image.payload_end_offset());
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize inspect info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_vendor_boot_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Vbmeta) => {
            let vb = VbmetaImage::parse(&data)?;
            let info = vb.inspect_info();
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize vbmeta info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_vbmeta_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Ramdisk) => {
            let (fmt, raw_cpio) = decompress(&data)?;
            let entries = parse_cpio(&raw_cpio)?;
            let info = RawRamdiskInspectInfo {
                format: "ramdisk".to_string(),
                compressed_size: data.len(),
                compression: fmt.as_str().to_string(),
                uncompressed_size: raw_cpio.len(),
                entries: entries.len(),
                regular_files: entries.iter().filter(|e| e.is_regular()).count(),
                directories: entries.iter().filter(|e| e.is_dir()).count(),
                symlinks: entries.iter().filter(|e| e.is_symlink()).count(),
                special_nodes: entries.iter().filter(|e| e.is_special_node()).count(),
            };
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize ramdisk info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_ramdisk_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Misc) => {
            let misc = MiscImage::parse(&data)?;
            let info = misc.inspect_info();
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize misc info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_misc_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Dtbo) => {
            let dtbo = DtboImage::parse(&data)?;
            let mut info = dtbo.inspect_info();
            info.avb = inspect_avb_footer(&data)?;
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize dtbo info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_dtbo_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Dtb) => {
            let info = inspect_dtb_bytes(&data)?;
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize dtb info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_dtb_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Sparse) => {
            let info = inspect_sparse_file(&args.image)?;
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize sparse info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_sparse_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Ext4) => {
            let info = inspect_ext4_bytes(&data)?;
            if args.json {
                let json = serde_json::to_string_pretty(&info).map_err(|e| {
                    AmgError::InvalidImage(format!("failed to serialize ext4 info: {e}"))
                })?;
                println!("{json}");
            } else {
                print_ext4_inspect(&args.image, &info);
            }
            Ok(())
        }
        Some(ImageKind::Payload) => unreachable!("handled via streaming path above"),
        None => Err(AmgError::UnsupportedFormat(args.image)),
    }
}

fn print_ext4_inspect(path: &Path, info: &Ext4InspectInfo) {
    println!("Image:           {}", path.display());
    println!("Type:            {}", info.image_type);
    println!("File Size:       {} bytes", info.file_size);
    if !info.volume_name.is_empty() {
        println!("Volume Name:     {}", info.volume_name);
    }
    if !info.last_mounted.is_empty() {
        println!("Last Mounted:    {}", info.last_mounted);
    }
    println!("UUID:            {}", info.uuid);
    println!("Block Size:      {} bytes", info.block_size);
    println!(
        "Blocks:          {} ({} free, fs size {} bytes)",
        info.blocks_count, info.free_blocks_count, info.filesystem_size
    );
    println!(
        "Inodes:          {} ({} free)",
        info.inodes_count, info.free_inodes_count
    );
    if let Some(avb) = &info.avb {
        print_avb_footer_summary(avb);
    }
    if let Some(root) = &info.hashtree_root_digest {
        println!("Hashtree Root:   {root}");
    }
    if let Some(tree_sz) = info.hashtree_size {
        println!("Hashtree Size:   {tree_sz} bytes");
    }
    if let Some(fec_sz) = info.fec_size {
        if fec_sz > 0 {
            println!("FEC Size:        {fec_sz} bytes");
        }
    }
}

fn print_legacy_ota_inspect(path: &Path, info: &LegacyOtaInspectInfo) {
    println!("Image:           {}", path.display());
    println!("Type:            {}", info.image_type);
    println!("File Size:       {} bytes", info.file_size);
    if let Some(t) = &info.ota_type {
        println!("OTA Type:        {t}");
    }
    if let Some(dev) = &info.pre_device {
        println!("Device:          {dev}");
    }
    if let Some(ver) = &info.android_version {
        println!("Android Version: {ver}");
    }
    if let Some(bid) = &info.build_id {
        println!("Build ID:        {bid}");
    }
    if let Some(pb) = &info.post_build {
        println!("Post Build:      {pb}");
    }
    if let Some(ts) = &info.post_timestamp {
        println!("Post Timestamp:  {ts}");
    }
    println!(
        "Signatures:      JAR={}, SignApk whole-file={}, otacert={}",
        if info.jar_signed { "yes" } else { "no" },
        if info.whole_file_signed { "yes" } else { "no" },
        if info.has_otacert { "yes" } else { "no" },
    );
    println!("Entries ({}):", info.entry_count);
    for e in &info.entries {
        println!(
            "  - {} ({}, {} bytes -> {} bytes)",
            e.path, e.compression, e.uncompressed_size, e.compressed_size
        );
    }
}

fn print_dtb_inspect(path: &Path, info: &DtbInspectInfo) {
    println!("File:            {}", path.display());
    println!("Format:          {}", info.format);
    println!("Total Size:      {} bytes", info.total_size);
    println!("DTB Count:       {}", info.dtb_count);
    for e in &info.entries {
        let model = e
            .model
            .as_deref()
            .map(|m| format!(" model=\"{m}\""))
            .unwrap_or_default();
        let compat = if e.compatible.is_empty() {
            String::new()
        } else {
            format!(" compatible={}", e.compatible.join(", "))
        };
        println!(
            "  [{}] v{} offset={:#x} size={} bytes{}{}",
            e.index, e.version, e.offset, e.size, model, compat
        );
    }
}

fn print_dtbo_inspect(path: &Path, info: &DtboInspectInfo) {
    println!("File:            {}", path.display());
    println!("Format:          {} (v{})", info.format, info.version);
    println!("Page Size:       {} bytes", info.page_size);
    println!("Total Size:      {} bytes", info.total_size);
    println!("Entries:         {}", info.entry_count);
    for e in &info.entries {
        println!(
            "  [{}] id={:#x} rev={:#x} offset={:#x} size={} bytes{}",
            e.index,
            e.id,
            e.rev,
            e.dt_offset,
            e.dt_size,
            if e.valid_fdt { " (FDT)" } else { "" }
        );
    }
    if let Some(avb) = &info.avb {
        print_avb_footer_summary(avb);
    }
}

fn print_payload_inspect(path: &Path, info: &PayloadInspectInfo) {
    println!("File:            {}", path.display());
    println!(
        "Format:          {} (v{}, minor={})",
        info.format, info.version, info.minor_version
    );
    println!("Block Size:      {} bytes", info.block_size);
    println!("Payload Size:    {} bytes", info.payload_size);
    println!("Manifest Size:   {} bytes", info.manifest_size);
    println!("Partitions ({}):", info.partitions.len());
    for p in &info.partitions {
        let hash_short = p
            .sha256
            .as_deref()
            .map(|h| format!(" sha256={}...", &h[..h.len().min(12)]))
            .unwrap_or_default();
        println!(
            "  - {:<20} {:>12} bytes ({} ops){}",
            p.name, p.size, p.operations, hash_short
        );
    }
}

fn print_sparse_inspect(path: &Path, info: &SparseInspectInfo) {
    let ratio = if info.logical_size > 0 {
        (info.sparse_size as f64 / info.logical_size as f64) * 100.0
    } else {
        0.0
    };
    println!("File:            {}", path.display());
    println!("Format:          {} (v{})", info.format, info.version);
    println!("Block Size:      {} bytes", info.block_size);
    println!(
        "Logical Size:    {} bytes ({} blocks)",
        info.logical_size, info.total_blocks
    );
    println!("Sparse Size:     {} bytes ({ratio:.1}%)", info.sparse_size);
    println!(
        "Chunks:          {} ({} RAW, {} FILL, {} DONT_CARE, {} CRC32)",
        info.total_chunks,
        info.raw_chunks,
        info.fill_chunks,
        info.dont_care_chunks,
        info.crc32_chunks
    );
    if info.image_checksum != 0 {
        println!("Image Checksum:  {:#010x}", info.image_checksum);
    }
}

fn print_ramdisk_inspect(path: &Path, info: &RawRamdiskInspectInfo) {
    println!("File:            {}", path.display());
    println!("Format:          {}", info.format);
    println!("Compression:     {}", info.compression);
    println!("Compressed:      {} bytes", info.compressed_size);
    println!("Uncompressed:    {} bytes", info.uncompressed_size);
    println!(
        "CPIO Entries:    {} ({} files, {} dirs, {} symlinks, {} special)",
        info.entries, info.regular_files, info.directories, info.symlinks, info.special_nodes
    );
}

fn print_frp_inspect(path: &Path, info: &crate::format::frp::FrpInspectInfo) {
    let digest = if info.digest_valid { "valid" } else { "mismatch" };
    let magic = if info.secret_magic_present { "present" } else { "absent" };
    let unlock = match info.oem_unlock_allowed {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    };
    let mut size = format!("{} bytes", info.file_size);
    const MIB: usize = 1024 * 1024;
    if info.file_size % MIB == 0 {
        size.push_str(&format!(" ({} MiB)", info.file_size / MIB));
    }
    println!("Image:              {}", path.display());
    println!("Type:               {}", info.format);
    println!("Partition Size:     {size}");
    println!("Endian:             {}", info.endian);
    println!("SHA-256 Digest:     {digest}");
    println!("Partition Marker:   {}", info.partition_type_marker);
    println!("FRP Data Size:      {} bytes", info.data_size);
    println!("Secret Magic:       {magic}");
    println!("Test Mode Data:     {} bytes", info.test_mode_data_size);
    println!("Credential Handle:  {} bytes", info.credential_handle_size);
    println!("OEM Unlock Allowed: {unlock}");
}

fn print_misc_inspect(path: &Path, info: &MiscInspectInfo) {
    println!("File:            {}", path.display());
    println!("Format:          {}", info.format);
    println!("Size:            {} bytes", info.size);
    println!(
        "BCB Command:     {}",
        if info.bcb.command.is_empty() {
            "(empty)"
        } else {
            &info.bcb.command
        }
    );
    if !info.bcb.status.is_empty() {
        println!("BCB Status:      {}", info.bcb.status);
    }
    if !info.bcb.recovery.is_empty() {
        println!(
            "BCB Recovery:    {}",
            info.bcb.recovery.replace('\n', "\\n")
        );
    }
    if !info.bcb.stage.is_empty() {
        println!("BCB Stage:       {}", info.bcb.stage);
    }
    if let Some(bc) = &info.bootloader_control {
        println!(
            "BootControl:     v{} slot={} nb_slot={} recovery_tries={} merge_status={} crc32={:#010x} ({})",
            bc.version,
            bc.slot_suffix,
            bc.nb_slot,
            bc.recovery_tries_remaining,
            bc.merge_status,
            bc.crc32_le,
            if bc.crc32_valid { "valid" } else { "INVALID" }
        );
    }
    if let Some(mbc) = &info.misc_boot_control {
        println!(
            "MiscBootControl: v{} recovery_tries={} ({} slots)",
            mbc.version,
            mbc.recovery_tries_remaining,
            mbc.slot_info.len()
        );
    }
    if let Some(vab) = &info.virtual_ab {
        println!(
            "Virtual A/B:     v{} merge_status={} ({}) source_slot={}",
            vab.version, vab.merge_status_name, vab.merge_status, vab.source_slot
        );
    }
}

fn format_key_line(label: &str, sha1: Option<&str>) -> String {
    match sha1 {
        Some(h) => format!("{label} (sha1: {})", &h[..h.len().min(12)]),
        None => label.to_string(),
    }
}

fn print_avb_footer_summary(avb: &AvbFooterInspectInfo) {
    let sig_status = match avb.signature_valid {
        Some(true) => "valid",
        Some(false) => "INVALID",
        None => "unsigned",
    };
    println!(
        "AVB Footer:      {} (sig: {}, rollback: {}, flags: {})",
        avb.algorithm, sig_status, avb.rollback_index, avb.flags
    );
    println!(
        "  Signing Key:   {}",
        format_key_line(&avb.signing_key, avb.public_key_sha1.as_deref())
    );
    if let Some(ref part) = avb.partition_name {
        let hash_alg = avb.hash_algorithm.as_deref().unwrap_or("unknown");
        println!(
            "  Partition:     {} (hash: {}, original_size: {} bytes)",
            part, hash_alg, avb.original_image_size
        );
    }
}

fn print_boot_inspect(path: &Path, info: &BootInspectInfo) {
    println!("Image:           {}", path.display());
    println!("Type:            {}", info.image_type);
    println!("Header Version:  v{}", info.header_version);
    println!("Page Size:       {} bytes", info.page_size);
    println!("File Size:       {} bytes", info.file_size);
    if let Some(ref ver) = info.os_version {
        println!("OS Version:      {ver}");
    }
    if let Some(ref lvl) = info.os_patch_level {
        println!("Patch Level:     {lvl}");
    }
    if !info.board_name.is_empty() {
        println!("Board Name:      {}", info.board_name);
    }
    if !info.cmdline.is_empty() {
        println!("Cmdline:         {}", info.cmdline);
    }
    if let Some(comp) = info.kernel_compression {
        println!("Kernel:          {} bytes ({comp})", info.kernel_size);
    } else {
        println!("Kernel:          0 bytes (none)");
    }
    if let Some(ref kver) = info.kernel_version {
        println!("Kernel Version:  {kver}");
    }
    if let Some(comp) = info.ramdisk_compression {
        println!("Ramdisk:         {} bytes ({comp})", info.ramdisk_size);
    } else {
        println!("Ramdisk:         0 bytes (none)");
    }
    if info.second_size > 0 {
        println!("Second:          {} bytes", info.second_size);
    }
    if info.extra_dt_size > 0 {
        let kind = info.extra_dt_kind.unwrap_or("raw");
        println!("Extra DT:        {} bytes ({kind}, legacy dt_size)", info.extra_dt_size);
    }
    if info.recovery_dtbo_size > 0 {
        println!("Recovery DTBO:   {} bytes", info.recovery_dtbo_size);
    }
    if info.dtb_size > 0 {
        println!("DTB:             {} bytes", info.dtb_size);
    }
    if info.boot_signature_size > 0 {
        println!("Boot Signature:  {} bytes", info.boot_signature_size);
    }
    if info.gki_signature_size > 0 {
        let count = info.gki_signatures.as_ref().map_or(0, |v| v.len());
        println!(
            "GKI Signature:   {} bytes (GKI 2.0, {} AVB0 blob(s))",
            info.gki_signature_size, count
        );
        if let Some(ref sigs) = info.gki_signatures {
            for (idx, sig) in sigs.iter().enumerate() {
                let part = sig
                    .descriptors
                    .iter()
                    .find_map(|d| match d {
                        AvbDescriptorInspectInfo::Hash { partition_name, .. } => {
                            Some(partition_name.as_str())
                        }
                        _ => None,
                    })
                    .unwrap_or("unknown");
                println!(
                    "  [{idx}] {:<14} {}",
                    part,
                    format_key_line(&sig.signing_key, sig.public_key_sha1.as_deref())
                );
            }
        }
    }
    if let Some(ref avb) = info.avb {
        print_avb_footer_summary(avb);
    }
    if let Some(ref vb1) = info.vb1 {
        let sig_status = match vb1.signature_valid {
            Some(true) => "valid",
            Some(false) => "INVALID",
            None => "unverified",
        };
        println!(
            "VB 1.0 Sig:      {} (target: {}, len: {}, sig: {}, cert_sha1: {})",
            vb1.algorithm,
            vb1.target,
            vb1.authenticated_length,
            sig_status,
            &vb1.cert_sha1[..vb1.cert_sha1.len().min(12)]
        );
    }
    if let Some(ref st) = info.samsung_trailer {
        println!(
            "Samsung Trailer: {} ({} bytes @ offset {})",
            st.kind, st.size, st.offset
        );
    }
    if let Some(ref htc) = info.htc_wrapper {
        println!(
            "HTC Wrapper:     Volantis ({} B header @ 0, payload {} B @ {}, {} B trailer @ {})",
            htc.header_size,
            htc.payload_size,
            htc.payload_offset,
            htc.trailer_size,
            htc.trailer_offset
        );
    }
}

fn print_vendor_boot_inspect(path: &Path, info: &VendorBootInspectInfo) {
    println!("Image:           {}", path.display());
    println!("Type:            {}", info.image_type);
    println!("Header Version:  v{}", info.header_version);
    println!("Page Size:       {} bytes", info.page_size);
    println!("File Size:       {} bytes", info.file_size);
    if !info.board_name.is_empty() {
        println!("Board Name:      {}", info.board_name);
    }
    if !info.cmdline.is_empty() {
        println!("Cmdline:         {}", info.cmdline);
    }
    println!(
        "Vendor Ramdisk:  {} bytes ({} fragment(s))",
        info.vendor_ramdisk_total_size,
        info.vendor_ramdisks.len()
    );
    for frag in &info.vendor_ramdisks {
        let label = if frag.name.is_empty() {
            frag.ramdisk_type.to_string()
        } else {
            format!("{}:{}", frag.ramdisk_type, frag.name)
        };
        println!(
            "  [{}] {:<16} {} bytes ({})",
            frag.index, label, frag.size, frag.compression
        );
    }
    println!("DTB:             {} bytes", info.dtb_size);
    if info.bootconfig_size > 0 {
        println!("Bootconfig:      {} bytes", info.bootconfig_size);
    }
    if let Some(ref avb) = info.avb {
        print_avb_footer_summary(avb);
    }
    if let Some(ref st) = info.samsung_trailer {
        println!(
            "Samsung Trailer: {} ({} bytes @ offset {})",
            st.kind, st.size, st.offset
        );
    }
}

fn print_vbmeta_inspect(path: &Path, info: &VbmetaInspectInfo) {
    let sig_status = match info.signature_valid {
        Some(true) => "valid",
        Some(false) => "INVALID",
        None => "unsigned",
    };
    println!("Image:           {}", path.display());
    println!("Type:            {}", info.image_type);
    println!("AVB Version:     {}", info.avb_version);
    println!("File Size:       {} bytes", info.file_size);
    println!("Algorithm:       {} (sig: {})", info.algorithm, sig_status);
    println!(
        "Signing Key:     {}",
        format_key_line(&info.signing_key, info.public_key_sha1.as_deref())
    );
    println!(
        "Flags:           {} (verification_disabled={}, hashtree_disabled={})",
        info.flags, info.verification_disabled, info.hashtree_disabled
    );
    println!(
        "Rollback Index:  {} (location: {})",
        info.rollback_index, info.rollback_index_location
    );
    if !info.release_string.is_empty() {
        println!("Release String:  {}", info.release_string);
    }
    println!("Descriptors:     {}", info.descriptors.len());
    for desc in &info.descriptors {
        match desc {
            AvbDescriptorInspectInfo::Hash {
                partition_name,
                image_size,
                hash_algorithm,
                digest,
                ..
            } => {
                println!(
                    "  [hash]         {} ({} bytes, {}, digest={}...)",
                    partition_name,
                    image_size,
                    hash_algorithm,
                    &digest[..digest.len().min(16)]
                );
            }
            AvbDescriptorInspectInfo::Hashtree {
                partition_name,
                image_size,
                hash_algorithm,
                ..
            } => {
                println!(
                    "  [hashtree]     {} ({} bytes, {})",
                    partition_name, image_size, hash_algorithm
                );
            }
            AvbDescriptorInspectInfo::ChainPartition {
                partition_name,
                rollback_index_location,
            } => {
                println!(
                    "  [chain]        {} (rollback_location={})",
                    partition_name, rollback_index_location
                );
            }
            AvbDescriptorInspectInfo::Property { key, value } => {
                println!("  [prop]         {key} = {value}");
            }
            AvbDescriptorInspectInfo::KernelCmdline { flags, cmdline } => {
                println!("  [cmdline]      (flags={flags}) {cmdline}");
            }
            AvbDescriptorInspectInfo::Unknown { tag, size } => {
                println!("  [tag={tag}]      {size} bytes");
            }
        }
    }
}

/// Safely clean and recreate the unpack output directory so stale files from
/// previous runs cannot leak into subsequent `amg pack` invocations.
///
/// Refuses to wipe root, current working directory, or home directory even with `force = true`.
/// When `out_dir` exists and is non-empty, requires a valid `amg.json` manifest unless
/// `force = true`. Emits an explicit `INFO` log immediately before deleting `out_dir`.
fn prepare_clean_output_dir(out_dir: &Path, force: bool) -> Result<()> {
    if out_dir.exists() {
        if !out_dir.is_dir() {
            return Err(AmgError::InvalidArgument(format!(
                "output path exists and is not a directory: {}",
                out_dir.display()
            )));
        }

        let canonical = fs::canonicalize(out_dir)?;
        if canonical.parent().is_none() {
            return Err(AmgError::InvalidArgument(format!(
                "refusing to clean root directory: {}",
                out_dir.display()
            )));
        }
        if let Ok(cwd) = std::env::current_dir().and_then(fs::canonicalize) {
            if canonical == cwd {
                return Err(AmgError::InvalidArgument(
                    "refusing to clean current working directory; specify a subdirectory such as ./out"
                        .to_string(),
                ));
            }
        }
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            if let Ok(home_canon) = fs::canonicalize(home) {
                if canonical == home_canon {
                    return Err(AmgError::InvalidArgument(
                        "refusing to clean home directory".to_string(),
                    ));
                }
            }
        }

        let is_non_empty = fs::read_dir(out_dir)?.next().is_some();
        if is_non_empty && !force {
            let manifest_path = out_dir.join(AmgManifest::FILENAME);
            if !manifest_path.exists() {
                return Err(AmgError::OutputDir(format!(
                    "output directory '{}' is not empty\n  hint: use -o <DIR> for another path, or -f/--force to replace",
                    out_dir.display(),
                )));
            }
            if AmgManifest::load(out_dir).is_err() {
                return Err(AmgError::OutputDir(format!(
                    "output directory '{}' is not empty (invalid {})\n  hint: use -o <DIR> for another path, or -f/--force to replace",
                    out_dir.display(),
                    AmgManifest::FILENAME,
                )));
            }
        }

        info!("Removing existing output directory: {}", out_dir.display());
        fs::remove_dir_all(out_dir)?;
    }

    fs::create_dir_all(out_dir)?;
    Ok(())
}

fn log_unpacked_avb_key(avb_cfg: Option<&AvbFooterConfig>) {
    match avb_cfg {
        Some(cfg) => {
            let label = cfg
                .original
                .as_ref()
                .and_then(|o| o.signing_key.as_deref())
                .unwrap_or("unknown");
            let sha1 = cfg
                .original
                .as_ref()
                .and_then(|o| o.public_key_sha1.as_deref());
            info!(
                "Signing key (AVB, {}): {}",
                cfg.algorithm.as_str(),
                format_key_line(label, sha1)
            );
        }
        None => {
            info!("Signing key (AVB): none (no AVB footer)");
        }
    }
}

fn format_orig_key_brief(orig_label: Option<&str>, orig_sha1: Option<&str>) -> String {
    let known_name = orig_label.and_then(|l| l.strip_prefix("known release key: "));
    let sha1_short = orig_sha1
        .filter(|s| !s.is_empty())
        .map(|s| &s[..s.len().min(12)]);
    match (known_name, sha1_short) {
        (Some(name), Some(s)) => format!("{name}, sha1: {s}"),
        (Some(name), None) => name.to_string(),
        (None, Some(s)) => format!("sha1: {s}"),
        (None, None) => "unknown".to_string(),
    }
}

fn short_fallback_key_name(effective_key: &str) -> &str {
    effective_key
        .split(" (")
        .next()
        .unwrap_or(effective_key)
}

fn avb_pack_status_note(avb: Option<&AvbFooterConfig>, key_path: Option<&Path>) -> &'static str {
    match avb {
        None => ", no AVB footer",
        Some(cfg) if cfg.algorithm == AvbAlgorithmType::None && key_path.is_none() => {
            ", AVB footer unsigned"
        }
        Some(_) => ", AVB footer signed",
    }
}

fn log_pack_signing_status(avb_cfg: &AvbFooterConfig, key_path: Option<&Path>) -> Result<()> {
    if avb_cfg.algorithm == AvbAlgorithmType::None && key_path.is_none() {
        return Ok(());
    }
    let (effective_key, matches_original) = describe_pack_signing_key(avb_cfg, key_path)?;
    if matches_original {
        info!("AVB re-signed with matching key: {effective_key}");
    } else {
        let orig_label = avb_cfg
            .original
            .as_ref()
            .and_then(|o| o.signing_key.as_deref());
        let orig_sha1 = avb_cfg
            .original
            .as_ref()
            .and_then(|o| o.public_key_sha1.as_deref());
        let orig_brief = format_orig_key_brief(orig_label, orig_sha1);
        if key_path.is_none() {
            let fallback_name = short_fallback_key_name(&effective_key);
            warn!(
                "Original private key not available ({orig_brief}); re-signed with {fallback_name}.\n  hint: pass --key <PEM> to specify a private key"
            );
        } else {
            warn!(
                "Signing with custom key ({effective_key}), differs from original ({orig_brief})."
            );
        }
    }
    Ok(())
}

fn run_unpack(args: UnpackArgs) -> Result<()> {
    linked::guard_inputs(&args)?;
    // Fast streaming path for potentially multi-GB Android sparse images.
    if is_sparse_file(&args.image)? {
        let source_name = args
            .image
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("sparse");

        prepare_clean_output_dir(&args.output, args.force)?;
        let sparse_manifest = unpack_sparse_file(&args.image, source_name, &args.output)?;
        let logical_size =
            u64::from(sparse_manifest.total_blocks) * u64::from(sparse_manifest.block_size);
        let manifest = AmgManifest::Sparse(sparse_manifest);
        manifest.save(&args.output)?;

        info!(
            "Unpacked sparse ({} bytes raw) -> {}",
            logical_size,
            args.output.display()
        );
        return Ok(());
    }
    if is_payload_or_ota_zip_file(&args.image)? {
        let source_name = args
            .image
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("payload");

        prepare_clean_output_dir(&args.output, args.force)?;
        let payload_manifest =
            unpack_payload_file(&args.image, source_name, &args.output, &args.partitions)?;
        let part_count = payload_manifest.partitions.len();
        let manifest = AmgManifest::Payload(payload_manifest);
        manifest.save(&args.output)?;

        info!(
            "Unpacked OTA payload ({} partition(s)) -> {}",
            part_count,
            args.output.display()
        );
        return Ok(());
    }
    if is_legacy_ota_zip_file(&args.image)? {
        prepare_clean_output_dir(&args.output, args.force)?;
        let (legacy_manifest, extracted_count) =
            unpack_legacy_ota_file(&args.image, &args.output)?;
        let ota_type = legacy_manifest
            .ota_type
            .clone()
            .unwrap_or_else(|| "LEGACY".to_string());
        let manifest = AmgManifest::LegacyOta(legacy_manifest);
        manifest.save(&args.output)?;

        info!(
            "Unpacked legacy OTA ({ota_type}, {extracted_count} file(s)) -> {}",
            args.output.display()
        );
        return Ok(());
    }
    if is_ext4_file(&args.image)? {
        return Err(AmgError::InvalidArgument(format!(
            "ext4 filesystem unpack/repack is not supported yet (planned for Phase 3): '{}' — use `amg inspect` to view ext4 and AVB metadata",
            args.image.display()
        )));
    }

    let data = fs::read(&args.image)?;
    if crate::format::frp::has_marker(&data) {
        let image = crate::format::frp::FrpImage::parse(&data, &args.image)?;
        prepare_clean_output_dir(&args.output, args.force)?;
        image.unpack_to(&args.output)?;
        let manifest = image.manifest();
        if !manifest.digest_valid {
            warn!("FRP digest mismatch; preserving the original image unchanged");
        }
        AmgManifest::Frp(manifest.clone()).save(&args.output)?;
        info!("Unpacked FRP ({} bytes) -> {}", data.len(), args.output.display());
        return Ok(());
    }
    let kind = detect_image_kind_with_path(&data, Some(&args.image));
    let association = linked::discover(&args, kind, &data)?;
    match kind {
        Some(ImageKind::Boot | ImageKind::InitBoot) => {
            let htc = detect_htc_volantis_wrapper(&data);
            let boot_bytes = htc.as_ref().map(|w| w.payload).unwrap_or(&data);
            let image = BootImage::parse(boot_bytes)?;
            let avb_cfg = extract_avb_footer_config(boot_bytes)?;
            let vb1_extracted = if avb_cfg.is_none() {
                extract_vb1_config(boot_bytes, image.payload_end_offset())?
            } else {
                None
            };
            let default_name = if image.is_init_boot() {
                "init_boot"
            } else {
                "boot"
            };
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(default_name);

            prepare_clean_output_dir(&args.output, args.force)?;
            let mut boot_manifest = image.unpack_to(source_name, &args.output)?;
            boot_manifest.avb = avb_cfg;
            if let Some((vb1_cfg, cert_der)) = vb1_extracted {
                fs::write(args.output.join(&vb1_cfg.cert_file), &cert_der)?;
                boot_manifest.vb1 = Some(vb1_cfg);
            }
            boot_manifest.samsung_trailer =
                unpack_samsung_trailer(boot_bytes, image.payload_end_offset(), &args.output)?;
            if let Some(ref w) = htc {
                boot_manifest.htc_wrapper = Some(unpack_htc_volantis_wrapper(w, &args.output)?);
            }
            let manifest = AmgManifest::from_boot_image(&image, boot_manifest.clone());
            linked::save(association, manifest, &args.output, &data)?;

            info!(
                "Unpacked {} (v{}) -> {}",
                if image.is_init_boot() {
                    "init_boot"
                } else {
                    "boot"
                },
                image.header_version,
                args.output.display()
            );
            if let Some(htc_meta) = &boot_manifest.htc_wrapper {
                info!(
                    "HTC Volantis wrapper: 256 B header -> {}, 256 B trailer -> {}",
                    htc_meta.header_file, htc_meta.trailer_file
                );
            }
            if let Some(st) = &boot_manifest.samsung_trailer {
                info!("Samsung trailer: {} -> {}", st.kind, st.file);
            }
            if !image.extra_dt.is_empty() {
                info!(
                    "Legacy boot extra DT ({}, {} bytes) -> {}",
                    crate::format::boot::detect_extra_dt_kind(&image.extra_dt),
                    image.extra_dt.len(),
                    crate::format::boot::EXTRA_DT_FILENAME
                );
            }
            if let Some(vb1) = &boot_manifest.vb1 {
                info!(
                    "Signing key (VB 1.0, {}): target={}, cert_sha1={}",
                    vb1.algorithm,
                    vb1.target,
                    &vb1.cert_sha1[..vb1.cert_sha1.len().min(12)]
                );
            } else {
                log_unpacked_avb_key(boot_manifest.avb.as_ref());
            }
            if !image.gki_signature.is_empty() {
                for vb in parse_gki_signature_blobs(&image.gki_signature) {
                    let part = vb
                        .descriptors
                        .iter()
                        .find_map(|d| match d {
                            AvbDescriptor::Hash(h) => Some(h.partition_name.as_str()),
                            _ => None,
                        })
                        .unwrap_or("unknown");
                    let k = identify_signing_key(vb.algorithm, &vb.public_key);
                    info!("Signing key (GKI {part}): {}", k.display_summary());
                }
            }
            Ok(())
        }
        Some(ImageKind::VendorBoot) => {
            let image = VendorBootImage::parse(&data)?;
            let avb_cfg = extract_avb_footer_config(&data)?;
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("vendor_boot");

            prepare_clean_output_dir(&args.output, args.force)?;
            let mut vb_manifest = image.unpack_to(source_name, &args.output)?;
            vb_manifest.avb = avb_cfg;
            vb_manifest.samsung_trailer =
                unpack_samsung_trailer(&data, image.payload_end_offset(), &args.output)?;
            let manifest = AmgManifest::VendorBoot(vb_manifest.clone());
            linked::save(association, manifest, &args.output, &data)?;

            info!(
                "Unpacked vendor_boot (v{}, {} ramdisk(s)) -> {}",
                image.header_version,
                image.ramdisks.len(),
                args.output.display()
            );
            if let Some(st) = &vb_manifest.samsung_trailer {
                info!("Samsung trailer: {} -> {}", st.kind, st.file);
            }
            log_unpacked_avb_key(vb_manifest.avb.as_ref());
            Ok(())
        }
        Some(ImageKind::Vbmeta) => {
            let vb = VbmetaImage::parse(&data)?;
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("vbmeta");
            let vb_manifest = vb.to_manifest(source_name)?;

            prepare_clean_output_dir(&args.output, args.force)?;
            let manifest = AmgManifest::Vbmeta(vb_manifest.clone());
            manifest.save(&args.output)?;

            info!("Unpacked vbmeta -> {}", args.output.display());
            info!(
                "Signing key (vbmeta, {}): {}",
                vb_manifest.algorithm.as_str(),
                format_key_line(
                    vb_manifest
                        .original_signing_key
                        .as_deref()
                        .unwrap_or("unknown"),
                    vb_manifest.original_public_key_sha1.as_deref()
                )
            );
            Ok(())
        }
        Some(ImageKind::Ramdisk) => {
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("ramdisk");

            prepare_clean_output_dir(&args.output, args.force)?;
            let ramdisk_dir = args.output.join("ramdisk");
            let ramdisk_manifest = unpack_ramdisk(&data, &ramdisk_dir)?;
            let raw_manifest = RawRamdiskManifest {
                source_name: source_name.to_string(),
                original_size: data.len(),
                ramdisk: ramdisk_manifest.clone(),
            };
            let manifest = AmgManifest::Ramdisk(raw_manifest);
            manifest.save(&args.output)?;

            info!(
                "Unpacked ramdisk ({}, {} entries) -> {}",
                ramdisk_manifest.compression.as_str(),
                ramdisk_manifest.entries.len(),
                args.output.display()
            );
            Ok(())
        }
        Some(ImageKind::Misc) => {
            let misc = MiscImage::parse(&data)?;
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("misc");

            prepare_clean_output_dir(&args.output, args.force)?;
            let misc_manifest = misc.unpack_to(source_name, &args.output)?;
            let manifest = AmgManifest::Misc(misc_manifest);
            manifest.save(&args.output)?;

            info!(
                "Unpacked misc ({} bytes, command='{}') -> {}",
                data.len(),
                misc.bcb.command,
                args.output.display()
            );
            Ok(())
        }
        Some(ImageKind::Dtbo) => {
            let dtbo = DtboImage::parse(&data)?;
            let avb_cfg = extract_avb_footer_config(&data)?;
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("dtbo");

            prepare_clean_output_dir(&args.output, args.force)?;
            let mut dtbo_manifest = dtbo.unpack_to(source_name, &args.output)?;
            dtbo_manifest.avb = avb_cfg;
            let manifest = AmgManifest::Dtbo(dtbo_manifest.clone());
            linked::save(association, manifest, &args.output, &data)?;

            info!(
                "Unpacked dtbo (v{}, {} entries) -> {}",
                dtbo.version,
                dtbo.entries.len(),
                args.output.display()
            );
            log_unpacked_avb_key(dtbo_manifest.avb.as_ref());
            Ok(())
        }
        Some(ImageKind::Dtb) => {
            let source_name = args
                .image
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("dtb");

            prepare_clean_output_dir(&args.output, args.force)?;
            let entries = unpack_dtb_blob(&data, &args.output, "dtb")?;
            let count = entries.len();
            let dtb_manifest = DtbManifest {
                source_name: source_name.to_string(),
                original_size: data.len(),
                entries,
            };
            let manifest = AmgManifest::Dtb(dtb_manifest);
            manifest.save(&args.output)?;

            info!(
                "Unpacked dtb ({count} DTB(s), decompiled to .dts) -> {}",
                args.output.display()
            );
            Ok(())
        }
        Some(ImageKind::Ext4) => Err(AmgError::InvalidArgument(format!(
            "ext4 filesystem unpack/repack is not supported yet (planned for Phase 3): '{}' — use `amg inspect` to view ext4 and AVB metadata",
            args.image.display()
        ))),
        Some(ImageKind::Sparse | ImageKind::Payload) => {
            unreachable!("handled via streaming path above")
        }
        None => Err(AmgError::UnsupportedFormat(args.image)),
    }
}

fn run_pack(args: PackArgs) -> Result<()> {
    let manifest = AmgManifest::load(&args.dir)?;
    if let AmgManifest::Frp(frp) = &manifest {
        frp.validate_source_name()?;
    }
    let default_ext = match &manifest {
        AmgManifest::Dtb(_) => "dtb",
        AmgManifest::Payload(p) if p.source_is_ota_zip => "zip",
        AmgManifest::LegacyOta(_) => "zip",
        AmgManifest::Payload(_) => "bin",
        _ => "img",
    };
    let out_path = args.output.unwrap_or_else(|| {
        args.dir
            .join(format!("{}.repacked.{default_ext}", manifest.source_name()))
    });

    if !args.images.is_empty() && !matches!(manifest, AmgManifest::Vbmeta(_)) {
        return Err(AmgError::InvalidArgument(
            "--image is only supported when packing vbmeta.img".to_string(),
        ));
    }

    if let Some(link) = linked::association(&manifest) {
        let name = manifest.source_name();
        if Path::new(name).file_name() != Some(std::ffi::OsStr::new(name)) {
            return Err(AmgError::InvalidArgument("invalid partition source name".into()));
        }
        if !args.no_vbmeta {
            return linked::pack(
                &args.dir,
                &manifest,
                link,
                &out_path,
                args.key.as_deref(),
                args.vbmeta_key.as_deref(),
            );
        }
        if out_path.try_exists()? {
            return Err(AmgError::InvalidArgument(format!(
                "refusing to overwrite {}", out_path.display()
            )));
        }
    } else if args.vbmeta_key.is_some() {
        return Err(AmgError::InvalidArgument(
            "--vbmeta-key requires a linked workspace".into(),
        ));
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    match &manifest {
        AmgManifest::Boot(boot_manifest) | AmgManifest::InitBoot(boot_manifest) => {
            let mut image = BootImage::pack_from(&args.dir, boot_manifest)?;
            if !image.extra_dt.is_empty() {
                info!(
                    "Packing legacy boot extra DT ({}, {} bytes, offset 0x28 dt_size)",
                    crate::format::boot::detect_extra_dt_kind(&image.extra_dt),
                    image.extra_dt.len()
                );
            }
            if image.resign_v4_signatures(args.key.as_deref())? {
                info!("Re-signed embedded boot v4 GKI boot_signature (16 KiB)");
            }
            let mut raw_bytes = image.to_bytes()?;
            append_samsung_trailer_if_present(
                &mut raw_bytes,
                &args.dir,
                boot_manifest.samsung_trailer.as_ref(),
            )?;
            let (final_bytes, sig_note) = if let Some(avb_cfg) = &boot_manifest.avb {
                log_pack_signing_status(avb_cfg, args.key.as_deref())?;
                (
                    append_hash_footer(&raw_bytes, avb_cfg, args.key.as_deref())?,
                    avb_pack_status_note(Some(avb_cfg), args.key.as_deref()),
                )
            } else if let Some(vb1_cfg) = &boot_manifest.vb1 {
                let mut resolved_vb1 = vb1_cfg.clone();
                if resolved_vb1.target.is_empty() {
                    let (target, matched_name) =
                        default_target_for_source(&boot_manifest.source_name);
                    if !matched_name {
                        warn!(
                            "VB 1.0 target defaulted to {target} for '{}'; set vb1.target in amg.json if needed",
                            boot_manifest.source_name
                        );
                    }
                    resolved_vb1.target = target.to_string();
                }
                let orig_cert = if resolved_vb1.cert_file.is_empty() {
                    None
                } else {
                    fs::read(args.dir.join(&resolved_vb1.cert_file)).ok()
                };
                let (signed, matched) = append_vb1_signature(
                    &raw_bytes,
                    &resolved_vb1,
                    orig_cert.as_deref(),
                    args.key.as_deref(),
                )?;
                if matched {
                    info!(
                        "VB 1.0 re-signed with matching key (target={})",
                        resolved_vb1.target
                    );
                } else if resolved_vb1.cert_sha1.is_empty() {
                    info!(
                        "VB 1.0 signed with {} (target={})",
                        if args.key.is_some() {
                            "custom key"
                        } else {
                            "AOSP verity_key"
                        },
                        resolved_vb1.target
                    );
                } else if args.key.is_none() {
                    let sha1 = &resolved_vb1.cert_sha1[..resolved_vb1.cert_sha1.len().min(12)];
                    warn!(
                        "Original VB 1.0 private key not available (sha1: {sha1}); re-signed with AOSP verity_key.\n  hint: pass --key <PEM/PK8> to specify a private key"
                    );
                } else {
                    let sha1 = &resolved_vb1.cert_sha1[..resolved_vb1.cert_sha1.len().min(12)];
                    warn!(
                        "VB 1.0 signed with custom key, differs from original (sha1: {sha1})."
                    );
                }
                (signed, ", VB 1.0 signed")
            } else if boot_manifest.htc_wrapper.is_some() {
                let (wrapped, note) = wrap_htc_volantis_if_present(
                    raw_bytes,
                    &args.dir,
                    boot_manifest.htc_wrapper.as_ref(),
                )?;
                (wrapped, note.unwrap_or(avb_pack_status_note(None, None)))
            } else if should_auto_sign_for_os_version(boot_manifest.os_version.as_deref()) {
                let (target, matched_name) = default_target_for_source(&boot_manifest.source_name);
                if !matched_name {
                    warn!(
                        "VB 1.0 target defaulted to {target} for '{}'; set vb1.target in amg.json if needed",
                        boot_manifest.source_name
                    );
                }
                let auto_vb1 = Vb1Config {
                    target: target.to_string(),
                    ..Default::default()
                };
                let (signed, _) =
                    append_vb1_signature(&raw_bytes, &auto_vb1, None, args.key.as_deref())?;
                let os_ver = boot_manifest.os_version.as_deref().unwrap_or("unknown");
                let key_desc = if args.key.is_some() {
                    "custom key"
                } else {
                    "AOSP verity_key"
                };
                info!(
                    "Auto-selected VB 1.0 signing for Android {os_ver} (target={target}, key={key_desc})"
                );
                (signed, ", VB 1.0 signed")
            } else {
                (raw_bytes, avb_pack_status_note(None, None))
            };
            fs::write(&out_path, &final_bytes)?;

            info!(
                "Packed {} (v{}, {} bytes{}) -> {}",
                if image.is_init_boot() {
                    "init_boot"
                } else {
                    "boot"
                },
                image.header_version,
                final_bytes.len(),
                sig_note,
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::VendorBoot(vb_manifest) => {
            let image = VendorBootImage::pack_from(&args.dir, vb_manifest)?;
            let mut raw_bytes = image.to_bytes()?;
            append_samsung_trailer_if_present(
                &mut raw_bytes,
                &args.dir,
                vb_manifest.samsung_trailer.as_ref(),
            )?;
            let final_bytes = match &vb_manifest.avb {
                Some(avb_cfg) => {
                    log_pack_signing_status(avb_cfg, args.key.as_deref())?;
                    append_hash_footer(&raw_bytes, avb_cfg, args.key.as_deref())?
                }
                None => raw_bytes,
            };
            fs::write(&out_path, &final_bytes)?;

            info!(
                "Packed vendor_boot (v{}, {} bytes{}) -> {}",
                image.header_version,
                final_bytes.len(),
                avb_pack_status_note(vb_manifest.avb.as_ref(), args.key.as_deref()),
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Vbmeta(vb_manifest) => {
            if vb_manifest.algorithm != AvbAlgorithmType::None || args.key.is_some() {
                let (effective_key, matches_original) = describe_signing_key_match(
                    vb_manifest.algorithm,
                    vb_manifest.original_public_key_sha1.as_deref(),
                    args.key.as_deref(),
                )?;
                if matches_original {
                    info!("AVB re-signed with matching key: {effective_key}");
                } else {
                    let orig_brief = format_orig_key_brief(
                        vb_manifest.original_signing_key.as_deref(),
                        vb_manifest.original_public_key_sha1.as_deref(),
                    );
                    if args.key.is_none() {
                        let fallback_name = short_fallback_key_name(&effective_key);
                        warn!(
                            "Original private key not available ({orig_brief}); re-signed with {fallback_name}.\n  hint: pass --key <PEM> to specify a private key"
                        );
                    } else {
                        warn!(
                            "Signing with custom key ({effective_key}), differs from original ({orig_brief})."
                        );
                    }
                }
            }

            let mut vb = VbmetaImage::from_manifest_in_dir(vb_manifest, Some(&args.dir))?;
            if !args.images.is_empty() {
                let updates = resolve_pack_image_updates(&args.images)?;
                let names: Vec<&str> = updates.iter().map(|(n, _)| n.as_str()).collect();
                vb.apply_partition_updates(&updates)?;
                info!(
                    "Updated {} partition descriptor(s) in vbmeta: {}",
                    updates.len(),
                    names.join(", ")
                );
            }
            let mut signed = vb.build_and_sign(args.key.as_deref())?;
            if signed.len() < vb_manifest.original_size as usize {
                signed.resize(vb_manifest.original_size as usize, 0);
            }
            fs::write(&out_path, &signed)?;

            info!(
                "Packed vbmeta ({} bytes, {}) -> {}",
                signed.len(),
                vb_manifest.algorithm.as_str(),
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Ramdisk(raw_manifest) => {
            let ramdisk_dir = args.dir.join("ramdisk");
            let packed = pack_ramdisk(&ramdisk_dir, &raw_manifest.ramdisk)?;
            fs::write(&out_path, &packed)?;

            info!(
                "Packed ramdisk ({}, {} bytes) -> {}",
                raw_manifest.ramdisk.compression.as_str(),
                packed.len(),
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Frp(frp) => {
            frp.pack_from(&args.dir, &out_path)?;
            info!("Packed FRP ({} bytes) -> {}", frp.original_size, out_path.display());
            Ok(())
        }
        AmgManifest::Misc(misc_manifest) => {
            let packed = MiscImage::pack_from(&args.dir, misc_manifest)?;
            fs::write(&out_path, &packed)?;

            info!(
                "Packed misc ({} bytes, command='{}') -> {}",
                packed.len(),
                misc_manifest.bcb.command,
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Sparse(sparse_manifest) => {
            let summary = pack_sparse_file(&args.dir, sparse_manifest, &out_path)?;
            info!(
                "Packed sparse ({} bytes sparse / {} bytes raw, {} chunks) -> {}",
                summary.sparse_size,
                summary.logical_size,
                summary.total_chunks,
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Dtbo(dtbo_manifest) => {
            let raw_bytes = DtboImage::pack_from(&args.dir, dtbo_manifest)?;
            let final_bytes = match &dtbo_manifest.avb {
                Some(avb_cfg) => {
                    log_pack_signing_status(avb_cfg, args.key.as_deref())?;
                    append_hash_footer(&raw_bytes, avb_cfg, args.key.as_deref())?
                }
                None => raw_bytes,
            };
            fs::write(&out_path, &final_bytes)?;

            info!(
                "Packed dtbo (v{}, {} bytes{}) -> {}",
                dtbo_manifest.version,
                final_bytes.len(),
                avb_pack_status_note(dtbo_manifest.avb.as_ref(), args.key.as_deref()),
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Dtb(dtb_manifest) => {
            let packed = pack_dtb_blob(&args.dir, &dtb_manifest.entries)?;
            fs::write(&out_path, &packed)?;

            info!(
                "Packed dtb ({} DTB(s), {} bytes) -> {}",
                dtb_manifest.entries.len(),
                packed.len(),
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::Payload(payload_manifest) => {
            let output_is_zip = out_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
            if output_is_zip {
                let summary = pack_ota_zip_file(
                    &args.dir,
                    payload_manifest,
                    &out_path,
                    args.key.as_deref(),
                )?;
                if summary.signed && args.key.is_none() {
                    info!("hint: pass --key <PEM/PK8> to specify a private key");
                }
                info!(
                    "Packed OTA zip ({} partition(s), {} bytes, payload @ {} [4096-aligned]{}) -> {}",
                    summary.partition_count,
                    summary.zip_size,
                    summary.payload_offset,
                    if summary.signed {
                        ", payload RSA + ZIP PKCS#7 signed"
                    } else {
                        ""
                    },
                    out_path.display()
                );
            } else {
                let summary = pack_payload_file(
                    &args.dir,
                    payload_manifest,
                    &out_path,
                    args.key.as_deref(),
                )?;
                if summary.signed && args.key.is_none() {
                    info!("hint: pass --key <PEM/PK8> to specify a private key");
                }
                info!(
                    "Packed OTA payload ({} partition(s), {} bytes{}) -> {}",
                    summary.partition_count,
                    summary.payload_size,
                    if summary.signed { ", RSA signed" } else { "" },
                    out_path.display()
                );
            }
            Ok(())
        }
        AmgManifest::LegacyOta(legacy_manifest) => {
            let signed = legacy_manifest.jar_signed
                || legacy_manifest.whole_file_signed
                || args.key.is_some();
            let zip_size =
                pack_legacy_ota_file(&args.dir, legacy_manifest, &out_path, args.key.as_deref())?;
            if signed && args.key.is_none() {
                info!("hint: pass --key <PEM/PK8> to specify a private key");
            }
            let sig_note = match (
                legacy_manifest.jar_signed || args.key.is_some(),
                legacy_manifest.whole_file_signed || args.key.is_some(),
            ) {
                (true, true) => ", JAR + SignApk whole-file signed",
                (true, false) => ", JAR signed",
                (false, true) => ", SignApk whole-file signed",
                (false, false) => ", unsigned",
            };
            info!(
                "Packed legacy OTA ({} bytes{}) -> {}",
                zip_size,
                sig_note,
                out_path.display()
            );
            Ok(())
        }
    }
}

fn run_pull(args: PullArgs) -> Result<()> {
    let output = args
        .output
        .unwrap_or_else(|| crate::adb::default_pull_output(&args.partition));
    pull_partition(&PullOptions {
        partition: &args.partition,
        output: &output,
        serial: args.serial.as_deref(),
        slot: args.slot.as_deref(),
    })
}

fn run_flash(args: FlashArgs) -> Result<()> {
    flash_partition(&FlashOptions {
        image: &args.image,
        partition: args.partition.as_deref(),
        serial: args.serial.as_deref(),
        slot: args.slot.as_deref(),
    })
}

fn run_avb(args: AvbArgs) -> Result<()> {
    match args.command {
        AvbCommands::Verify(v) => run_avb_verify(v),
        AvbCommands::DisableVerity(dv) => run_avb_disable_verity(dv),
        AvbCommands::ExtractPublicKey(epk) => run_avb_extract_public_key(epk),
        AvbCommands::EraseFooter(ef) => run_avb_erase_footer(ef),
        AvbCommands::CertifyBoot(cb) => run_avb_certify_boot(cb),
    }
}

/// Resolve `amg pack --image <PATH>` arguments into `(partition_name, image_bytes)`.
/// Infers each partition name strictly from the image's AVB footer descriptor.
fn resolve_pack_image_updates(paths: &[PathBuf]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let img_bytes = fs::read(path)?;
        let part_name = infer_partition_name_from_avb_footer(&img_bytes).ok_or_else(|| {
            AmgError::InvalidArgument(format!(
                "cannot infer partition name from AVB footer of '{}'",
                path.display()
            ))
        })?;
        out.push((part_name, img_bytes));
    }
    Ok(out)
}

fn parse_partition_image_specs(specs: &[String]) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let (part, path_str) = spec.split_once('=').ok_or_else(|| {
            AmgError::InvalidArgument(format!(
                "invalid --image mapping '{spec}' (expected <partition>=<path>, e.g. boot=boot_new.img)"
            ))
        })?;
        let part = part.trim();
        let path = PathBuf::from(path_str.trim());
        if part.is_empty() || path.as_os_str().is_empty() {
            return Err(AmgError::InvalidArgument(format!(
                "invalid --image mapping '{spec}'"
            )));
        }
        out.push((part.to_string(), path));
    }
    Ok(out)
}

fn print_avb_verify_report(report: &AvbVerifyReport) {
    println!("Target:        {}", report.target);
    println!("Mode:          {}", report.mode);
    println!("Algorithm:     {}", report.algorithm);
    println!(
        "Signing Key:   {}",
        format_key_line(&report.signing_key, report.public_key_sha1.as_deref())
    );
    println!(
        "Signature:     {}",
        if report.algorithm == "NONE" {
            "UNSIGNED"
        } else if report.signature_ok {
            "VALID"
        } else {
            "INVALID"
        }
    );
    if let Some(matched) = report.expected_key_matched {
        println!(
            "Expected Key:  {}",
            if matched { "MATCHED" } else { "MISMATCH" }
        );
    }
    if !report.partitions.is_empty() {
        println!("Partitions:");
        for p in &report.partitions {
            println!(
                "  - [{}] {} ({}): {}",
                if p.ok { "OK" } else { "FAIL" },
                p.partition_name,
                p.descriptor_type,
                p.detail
            );
        }
    }
    println!(
        "Result:        {}",
        if report.verified { "VERIFIED" } else { "FAILED" }
    );
    for err in &report.errors {
        eprintln!("  Error: {err}");
    }
}

fn run_avb_verify(args: AvbVerifyArgs) -> Result<()> {
    let part_images = parse_partition_image_specs(&args.images)?;
    let report = verify_avb_image(
        &args.image,
        args.key.as_deref(),
        &part_images,
        args.follow_chain,
    )?;

    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| AmgError::Avb(format!("failed to serialize verify report: {e}")))?;
        println!("{json}");
    } else {
        print_avb_verify_report(&report);
    }

    if !report.verified {
        return Err(AmgError::Avb(format!(
            "AVB verification failed for {}: {}",
            args.image.display(),
            report.errors.join("; ")
        )));
    }
    Ok(())
}

fn run_avb_disable_verity(args: DisableVerityArgs) -> Result<()> {
    let data = fs::read(&args.vbmeta)?;
    let patched = disable_verity(&data, args.key.as_deref())?;
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, &patched)?;
    info!(
        "Disabled AVB verification (flags=2, {} bytes) -> {}",
        patched.len(),
        args.output.display()
    );
    Ok(())
}

fn run_avb_extract_public_key(args: AvbExtractPubkeyArgs) -> Result<()> {
    let pubkey = load_avb_public_key_from_path(&args.input)?;
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, &pubkey)?;
    info!(
        "Extracted AVB public key ({} bytes) -> {}",
        pubkey.len(),
        args.output.display()
    );
    Ok(())
}

fn run_avb_erase_footer(args: AvbEraseFooterArgs) -> Result<()> {
    let data = fs::read(&args.image)?;
    let stripped = erase_avb_footer(&data)?;
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, &stripped)?;
    info!(
        "Erased AVB footer ({} -> {} bytes) -> {}",
        data.len(),
        stripped.len(),
        args.output.display()
    );
    Ok(())
}

fn run_avb_certify_boot(args: AvbCertifyBootArgs) -> Result<()> {
    let data = fs::read(&args.boot)?;
    let mut props = Vec::with_capacity(args.props.len());
    for spec in &args.props {
        let (k, v) = spec.split_once('=').ok_or_else(|| {
            AmgError::InvalidArgument(format!(
                "invalid --prop '{spec}' (expected KEY=VALUE)"
            ))
        })?;
        let k = k.trim();
        if k.is_empty() {
            return Err(AmgError::InvalidArgument(format!(
                "invalid --prop '{spec}': empty key"
            )));
        }
        props.push((k.to_string(), v.to_string()));
    }

    let certified = certify_boot_v4_image(&data, args.key.as_deref(), &props, None)?;
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, &certified)?;
    info!(
        "Certified boot v4 image ({} bytes, 16 KiB GKI boot_signature) -> {}",
        certified.len(),
        args.output.display()
    );
    Ok(())
}

fn run_completions(args: CompletionsArgs) -> Result<()> {
    let mut cmd = crate::cli::build_command(crate::i18n::detect_lang());
    let bin_name = cmd.get_name().to_string();
    generate(args.shell, &mut cmd, bin_name, &mut io::stdout());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::avb::{
        compute_hash, AvbAlgorithmType, AvbDescriptor, AvbFooterConfig, AvbHashDescriptor,
        AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED,
    };
    use crate::ramdisk::compress::{compress, CompressionFormat};
    use crate::ramdisk::cpio::{write_cpio, CpioEntry, S_IFREG};
    use tempfile::TempDir;

    #[test]
    fn cli_signed_boot_unpack_pack_inspect_and_vbmeta_update() {
        let entries = vec![CpioEntry {
            path: "init".to_string(),
            ino: 1,
            mode: S_IFREG | 0o750,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: b"#!/system/bin/sh\n".to_vec(),
        }];
        let ramdisk = compress(&write_cpio(&entries).unwrap(), CompressionFormat::Gzip).unwrap();

        let boot = BootImage {
            header_version: 4,
            page_size: 4096,
            os_version: Some("14.0.0".to_string()),
            os_patch_level: Some("2024-06".to_string()),
            cmdline: "console=ttyS0".to_string(),
            name: String::new(),
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            kernel: b"FAKE_KERNEL".to_vec(),
            ramdisk,
            second: Vec::new(),
            extra_dt: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            id_includes_recovery_dtbo: false,
            id_includes_extra_dt: false,
            original_size: 0,
        };

        let raw_boot = boot.to_bytes().unwrap();
        let footer_cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 65536,
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            hash_algorithm: "sha256".to_string(),
            salt_hex: "deadbeef".to_string(),
            rollback_index: 3,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: None,
            props: Default::default(),
            raw_extra_descriptors_hex: Vec::new(),
            original: None,
        };
        let signed_boot = append_hash_footer(&raw_boot, &footer_cfg, None).unwrap();

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("boot.img");
        let out_dir = tmp.path().join("out");
        fs::write(&img_path, &signed_boot).unwrap();

        // inspect
        run_inspect(InspectArgs {
            image: img_path.clone(),
            json: true,
        })
        .unwrap();

        // unpack
        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: img_path,
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();

        // Edit ramdisk
        fs::write(out_dir.join("ramdisk/init"), b"#!/system/bin/sh\necho patched\n").unwrap();

        // pack (automatically re-signs AVB footer!)
        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: out_dir.clone(),
            output: None,
            key: None,
            images: Vec::new(),
        })
        .unwrap();

        let repacked_path = out_dir.join("boot.repacked.img");
        let repacked_bytes = fs::read(&repacked_path).unwrap();
        assert_eq!(repacked_bytes.len(), 65536);

        let footer_info = inspect_avb_footer(&repacked_bytes).unwrap().unwrap();
        assert_eq!(footer_info.signature_valid, Some(true));
        assert_eq!(footer_info.partition_name.as_deref(), Some("boot"));

        // Build vbmeta.img referencing boot, then test disable-verity & update
        let salt = vec![0xDE, 0xAD];
        let vbmeta = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            rollback_index: 1,
            flags: 0,
            rollback_index_location: 0,
            release_string: "test".to_string(),
            descriptors: vec![AvbDescriptor::Hash(AvbHashDescriptor {
                image_size: raw_boot.len() as u64,
                hash_algorithm: "sha256".to_string(),
                partition_name: "boot".to_string(),
                salt: salt.clone(),
                digest: compute_hash("sha256", &salt, &raw_boot).unwrap(),
                flags: 0,
            })],
            public_key: Vec::new(),
            public_key_metadata: Vec::new(),
            hash: Vec::new(),
            signature: Vec::new(),
            signature_valid: None,
            original_size: 0,
        };
        let vbmeta_path = tmp.path().join("vbmeta.img");
        fs::write(&vbmeta_path, vbmeta.build_and_sign(None).unwrap()).unwrap();

        // inspect vbmeta
        run_inspect(InspectArgs {
            image: vbmeta_path.clone(),
            json: true,
        })
        .unwrap();

        // disable-verity
        let disabled_path = tmp.path().join("vbmeta_disabled.img");
        run_avb(AvbArgs {
            command: AvbCommands::DisableVerity(DisableVerityArgs {
                vbmeta: vbmeta_path.clone(),
                output: disabled_path.clone(),
                key: None,
            }),
        })
        .unwrap();
        let parsed_disabled = VbmetaImage::parse(&fs::read(&disabled_path).unwrap()).unwrap();
        assert_eq!(
            parsed_disabled.flags,
            AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED
        );
        assert_eq!(parsed_disabled.signature_valid, Some(true));

        // unpack vbmeta.img and pack with --image (auto-inferred partition name from AVB footer)
        let vbmeta_out_dir = tmp.path().join("vbmeta_out");
        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: vbmeta_path,
            output: vbmeta_out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        let updated_path = tmp.path().join("vbmeta_updated.img");
        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: vbmeta_out_dir,
            output: Some(updated_path.clone()),
            key: None,
            images: vec![repacked_path.clone()],
        })
        .unwrap();
        let parsed_updated = VbmetaImage::parse(&fs::read(&updated_path).unwrap()).unwrap();
        assert_eq!(parsed_updated.signature_valid, Some(true));
        match &parsed_updated.descriptors[0] {
            AvbDescriptor::Hash(h) => {
                assert_eq!(h.image_size, footer_info.original_image_size);
                let expected = compute_hash(
                    "sha256",
                    &salt,
                    &repacked_bytes[..footer_info.original_image_size as usize],
                )
                .unwrap();
                assert_eq!(h.digest, expected);
            }
            _ => panic!("expected hash descriptor"),
        }
    }

    #[test]
    fn cli_vendor_boot_unpack_pack_inspect_roundtrip() {
        use crate::format::vendor_boot::{VendorRamdiskFragment, VendorRamdiskType};

        let entries = vec![CpioEntry {
            path: "fstab.vendor".to_string(),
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
            data: b"/dev/block/vendor\n".to_vec(),
        }];
        let ramdisk =
            compress(&write_cpio(&entries).unwrap(), CompressionFormat::Lz4Legacy).unwrap();

        let vb = VendorBootImage {
            header_version: 4,
            page_size: 4096,
            kernel_addr: 0x0000_8000,
            ramdisk_addr: 0x0100_0000,
            tags_addr: 0x0000_0100,
            dtb_addr: 0x01F0_0000,
            name: "gki".to_string(),
            cmdline: "androidboot.hardware=test".to_string(),
            ramdisks: vec![VendorRamdiskFragment {
                ramdisk_type: VendorRamdiskType::Platform,
                name: "platform".to_string(),
                board_id: [0u32; 16],
                data: ramdisk,
            }],
            has_ramdisk_table: true,
            dtb: b"\xd0\x0d\xfe\xedDTB".to_vec(),
            bootconfig: b"androidboot.foo = \"bar\"\n".to_vec(),
            original_size: 0,
        };

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("vendor_boot.img");
        let out_dir = tmp.path().join("out");
        fs::write(&img_path, vb.to_bytes().unwrap()).unwrap();

        run_inspect(InspectArgs {
            image: img_path.clone(),
            json: true,
        })
        .unwrap();

        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: img_path,
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());
        assert!(out_dir.join("dtb").exists());
        assert!(out_dir.join("bootconfig").exists());
        assert!(out_dir.join("ramdisk/fstab.vendor").exists());

        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: out_dir.clone(),
            output: None,
            key: None,
            images: Vec::new(),
        })
        .unwrap();

        let repacked_path = out_dir.join("vendor_boot.repacked.img");
        assert!(repacked_path.exists());
        let repacked = VendorBootImage::parse(&fs::read(&repacked_path).unwrap()).unwrap();
        assert_eq!(repacked.header_version, 4);
        assert_eq!(repacked.bootconfig, b"androidboot.foo = \"bar\"\n");
        assert_eq!(repacked.dtb, b"\xd0\x0d\xfe\xedDTB");
    }

    #[test]
    fn unpack_cleans_stale_files_and_guards_cwd() {
        let entries = vec![CpioEntry {
            path: "init".to_string(),
            ino: 1,
            mode: S_IFREG | 0o750,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: b"#!/system/bin/sh\n".to_vec(),
        }];
        let ramdisk = compress(&write_cpio(&entries).unwrap(), CompressionFormat::Gzip).unwrap();

        let boot = BootImage {
            header_version: 4,
            page_size: 4096,
            os_version: None,
            os_patch_level: None,
            cmdline: String::new(),
            name: String::new(),
            kernel_addr: 0,
            ramdisk_addr: 0,
            second_addr: 0,
            tags_addr: 0,
            dtb_addr: 0,
            kernel: b"KERNEL".to_vec(),
            ramdisk,
            second: Vec::new(),
            extra_dt: Vec::new(),
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            id_includes_recovery_dtbo: false,
            id_includes_extra_dt: false,
            original_size: 0,
        };

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("boot.img");
        let out_dir = tmp.path().join("out");
        fs::write(&img_path, boot.to_bytes().unwrap()).unwrap();

        // First unpack + create stale files
        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: img_path.clone(),
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        fs::write(out_dir.join("stale_root.txt"), b"old").unwrap();
        fs::write(out_dir.join("ramdisk/stale_ramdisk.txt"), b"old").unwrap();

        // Second unpack must wipe stale files
        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: img_path,
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        assert!(!out_dir.join("stale_root.txt").exists());
        assert!(!out_dir.join("ramdisk/stale_ramdisk.txt").exists());
        assert!(out_dir.join("ramdisk/init").exists());

        // Safety guard: must refuse to wipe current working directory even with force = true
        let err = prepare_clean_output_dir(Path::new("."), false).unwrap_err();
        assert!(err.to_string().contains("refusing to clean"));
        let err_force = prepare_clean_output_dir(Path::new("."), true).unwrap_err();
        assert!(err_force.to_string().contains("refusing to clean"));
    }

    #[test]
    fn cli_vbmeta_unpack_and_pack_roundtrip() {
        let salt = vec![0x12, 0x34, 0x56, 0x78];
        let payload = b"BOOT_BYTES";
        let vb = VbmetaImage {
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: AvbAlgorithmType::Sha256Rsa2048,
            rollback_index: 9,
            flags: 0,
            rollback_index_location: 0,
            release_string: "avbtool 1.2.0".to_string(),
            descriptors: vec![AvbDescriptor::Hash(AvbHashDescriptor {
                image_size: payload.len() as u64,
                hash_algorithm: "sha256".to_string(),
                partition_name: "boot".to_string(),
                salt: salt.clone(),
                digest: compute_hash("sha256", &salt, payload).unwrap(),
                flags: 0,
            })],
            public_key: Vec::new(),
            public_key_metadata: Vec::new(),
            hash: Vec::new(),
            signature: Vec::new(),
            signature_valid: None,
            original_size: 0,
        };
        let mut orig_bytes = vb.build_and_sign(None).unwrap();
        orig_bytes.resize(4096, 0);

        let tmp = TempDir::new().unwrap();
        let vb_path = tmp.path().join("vbmeta.img");
        let out_dir = tmp.path().join("out");
        fs::write(&vb_path, &orig_bytes).unwrap();

        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: vb_path,
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());

        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: out_dir.clone(),
            output: None,
            key: None,
            images: Vec::new(),
        })
        .unwrap();

        let repacked = fs::read(out_dir.join("vbmeta.repacked.img")).unwrap();
        assert_eq!(repacked, orig_bytes);
    }

    #[test]
    fn cli_raw_ramdisk_inspect_unpack_pack_zero_diff() {
        let entries = vec![CpioEntry {
            path: "init".to_string(),
            ino: 100,
            mode: S_IFREG | 0o750,
            uid: 0,
            gid: 2000,
            nlink: 1,
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: b"#!/system/bin/sh\necho raw_ramdisk\n".to_vec(),
        }];
        let raw_cpio = write_cpio(&entries).unwrap();
        let orig_lz4 = compress(&raw_cpio, CompressionFormat::Lz4Legacy).unwrap();

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("ramdisk.img");
        let out_dir = tmp.path().join("out");
        fs::write(&img_path, &orig_lz4).unwrap();

        run_inspect(InspectArgs {
            image: img_path.clone(),
            json: true,
        })
        .unwrap();

        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: img_path,
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());
        assert_eq!(
            fs::read_to_string(out_dir.join("ramdisk/init")).unwrap(),
            "#!/system/bin/sh\necho raw_ramdisk\n"
        );

        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: out_dir.clone(),
            output: None,
            key: None,
            images: Vec::new(),
        })
        .unwrap();
        let repacked = fs::read(out_dir.join("ramdisk.repacked.img")).unwrap();
        assert_eq!(repacked, orig_lz4);
    }

    #[test]
    fn cli_misc_inspect_unpack_edit_pack_zero_diff() {
        let mut orig = vec![0u8; 4096];
        orig[0..13].copy_from_slice(b"boot-recovery");

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("misc.img");
        let out_dir = tmp.path().join("out");
        fs::write(&img_path, &orig).unwrap();

        run_inspect(InspectArgs {
            image: img_path.clone(),
            json: true,
        })
        .unwrap();

        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: img_path,
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());
        assert!(out_dir.join("misc.bin").exists());
        assert!(out_dir.join("misc_samples.json").exists());

        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: out_dir.clone(),
            output: None,
            key: None,
            images: Vec::new(),
        })
        .unwrap();
        let repacked = fs::read(out_dir.join("misc.repacked.img")).unwrap();
        assert_eq!(repacked, orig);

        // Verify all-zero blank misc.img detected via filename fallback.
        let blank_named = tmp.path().join("misc.img");
        let blank = vec![0u8; 4096];
        fs::write(&blank_named, &blank).unwrap();
        assert_eq!(
            detect_image_kind_with_path(&blank, Some(&blank_named)),
            Some(ImageKind::Misc)
        );
    }

    #[test]
    fn cli_sparse_inspect_unpack_pack_zero_diff() {
        use crate::format::sparse::SparseManifest;

        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let blk = 4096usize;
        let mut raw = vec![0u8; 4 * blk];
        raw[0..8].copy_from_slice(b"EXT4DATA");
        raw[3 * blk..3 * blk + 8].copy_from_slice(b"TAILMARK");
        fs::write(src_dir.join("system.raw.img"), &raw).unwrap();

        let seed = SparseManifest {
            source_name: "system".to_string(),
            raw_file: "system.raw.img".to_string(),
            major_version: 1,
            minor_version: 0,
            block_size: blk as u32,
            total_blocks: 4,
            original_sparse_size: 0,
            has_crc32_chunk: false,
        };
        let sparse_path = tmp.path().join("system.img");
        pack_sparse_file(&src_dir, &seed, &sparse_path).unwrap();

        run_inspect(InspectArgs {
            image: sparse_path.clone(),
            json: true,
        })
        .unwrap();

        let out_dir = tmp.path().join("out");
        run_unpack(UnpackArgs {
            no_vbmeta: false,
            vbmeta: None,
            image: sparse_path.clone(),
            output: out_dir.clone(),
            partitions: Vec::new(),
            force: false,
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());
        assert_eq!(fs::read(out_dir.join("system.raw.img")).unwrap(), raw);

        run_pack(PackArgs {
            no_vbmeta: false,
            vbmeta_key: None,
            dir: out_dir.clone(),
            output: None,
            key: None,
            images: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            fs::read(out_dir.join("system.repacked.img")).unwrap(),
            fs::read(&sparse_path).unwrap()
        );
    }

    #[test]
    fn pack_key_warning_formats_known_and_unknown_keys() {
        assert_eq!(
            format_orig_key_brief(
                Some("unknown private release key"),
                Some("69bd1549c035abcdef1234567890")
            ),
            "sha1: 69bd1549c035"
        );
        assert_eq!(
            format_orig_key_brief(
                Some("known release key: 'Pixel 7' by Google"),
                Some("572d31e590179862f896f8d71b93a39e93403d5f")
            ),
            "'Pixel 7' by Google, sha1: 572d31e59017"
        );
        assert_eq!(
            short_fallback_key_name(
                "AOSP testkey_rsa4096 (built-in dev key) (sha1: 2597c218aae4)"
            ),
            "AOSP testkey_rsa4096"
        );
    }
}
