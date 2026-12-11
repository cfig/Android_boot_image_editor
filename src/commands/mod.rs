use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap_complete::generate;
use tracing::{info, warn};

use crate::adb::{flash_partition, pull_partition, FlashOptions, PullOptions};
use crate::cli::{
    AvbArgs, AvbCommands, AvbUpdateArgs, Commands, CompletionsArgs, DisableVerityArgs, FlashArgs,
    InspectArgs, PackArgs, PullArgs, UnpackArgs,
};
use crate::error::{AmgError, Result};
use crate::format::avb::{
    append_hash_footer, describe_pack_signing_key, describe_signing_key_match, disable_verity,
    extract_avb_footer_config, identify_signing_key, inspect_avb_footer, update_vbmeta_hashes,
    AvbAlgorithmType, AvbDescriptor, AvbDescriptorInspectInfo, AvbFooterConfig,
    AvbFooterInspectInfo, VbmetaImage, VbmetaInspectInfo,
};
use crate::format::boot::{parse_gki_signature_blobs, BootImage, BootInspectInfo};
use crate::format::vendor_boot::{VendorBootImage, VendorBootInspectInfo};
use crate::format::{detect_image_kind, AmgManifest, ImageKind};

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

fn run_inspect(args: InspectArgs) -> Result<()> {
    let data = fs::read(&args.image)?;
    match detect_image_kind(&data) {
        Some(ImageKind::Boot | ImageKind::InitBoot) => {
            let image = BootImage::parse(&data)?;
            let mut info = image.inspect_info();
            info.avb = inspect_avb_footer(&data)?;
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
        None => Err(AmgError::UnsupportedFormat(args.image)),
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
fn prepare_clean_output_dir(out_dir: &Path) -> Result<()> {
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
            .and_then(|o| o.signing_key.as_deref())
            .unwrap_or("unknown private release key");
        let orig_sha1 = avb_cfg
            .original
            .as_ref()
            .and_then(|o| o.public_key_sha1.as_deref());
        let orig_desc = format_key_line(orig_label, orig_sha1);
        if key_path.is_none() {
            warn!(
                "Original private key is NOT available (original image was signed with: {orig_desc}). \
                 Re-signed using fallback {effective_key}. \
                 Pass `--key <PEM>` if you have the original private key, or update/disable vbmeta before flashing."
            );
        } else {
            warn!(
                "Signing with custom key ({effective_key}), which differs from original image's key ({orig_desc})."
            );
        }
    }
    Ok(())
}

fn run_unpack(args: UnpackArgs) -> Result<()> {
    let data = fs::read(&args.image)?;
    match detect_image_kind(&data) {
        Some(ImageKind::Boot | ImageKind::InitBoot) => {
            let image = BootImage::parse(&data)?;
            let avb_cfg = extract_avb_footer_config(&data)?;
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

            prepare_clean_output_dir(&args.output)?;
            let mut boot_manifest = image.unpack_to(source_name, &args.output)?;
            boot_manifest.avb = avb_cfg;
            let manifest = AmgManifest::from_boot_image(&image, boot_manifest.clone());
            manifest.save(&args.output)?;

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
            log_unpacked_avb_key(boot_manifest.avb.as_ref());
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

            prepare_clean_output_dir(&args.output)?;
            let mut vb_manifest = image.unpack_to(source_name, &args.output)?;
            vb_manifest.avb = avb_cfg;
            let manifest = AmgManifest::VendorBoot(vb_manifest.clone());
            manifest.save(&args.output)?;

            info!(
                "Unpacked vendor_boot (v{}, {} ramdisk(s)) -> {}",
                image.header_version,
                image.ramdisks.len(),
                args.output.display()
            );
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

            prepare_clean_output_dir(&args.output)?;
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
        None => Err(AmgError::UnsupportedFormat(args.image)),
    }
}

fn run_pack(args: PackArgs) -> Result<()> {
    let manifest = AmgManifest::load(&args.dir)?;
    let out_path = args.output.unwrap_or_else(|| {
        args.dir
            .join(format!("{}.repacked.img", manifest.source_name()))
    });

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    match &manifest {
        AmgManifest::Boot(boot_manifest) | AmgManifest::InitBoot(boot_manifest) => {
            let image = BootImage::pack_from(&args.dir, boot_manifest)?;
            let raw_bytes = image.to_bytes()?;
            let final_bytes = match &boot_manifest.avb {
                Some(avb_cfg) => {
                    log_pack_signing_status(avb_cfg, args.key.as_deref())?;
                    append_hash_footer(&raw_bytes, avb_cfg, args.key.as_deref())?
                }
                None => raw_bytes,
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
                if boot_manifest.avb.is_some() {
                    ", AVB signed"
                } else {
                    ""
                },
                out_path.display()
            );
            Ok(())
        }
        AmgManifest::VendorBoot(vb_manifest) => {
            let image = VendorBootImage::pack_from(&args.dir, vb_manifest)?;
            let raw_bytes = image.to_bytes()?;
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
                if vb_manifest.avb.is_some() {
                    ", AVB signed"
                } else {
                    ""
                },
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
                    let orig_desc = format_key_line(
                        vb_manifest
                            .original_signing_key
                            .as_deref()
                            .unwrap_or("unknown private release key"),
                        vb_manifest.original_public_key_sha1.as_deref(),
                    );
                    if args.key.is_none() {
                        warn!(
                            "Original private key is NOT available (original vbmeta was signed with: {orig_desc}). \
                             Re-signed using fallback {effective_key}. \
                             Pass `--key <PEM>` if you have the original private key."
                        );
                    } else {
                        warn!(
                            "Signing with custom key ({effective_key}), which differs from original vbmeta's key ({orig_desc})."
                        );
                    }
                }
            }

            let vb = VbmetaImage::from_manifest(vb_manifest)?;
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
    }
}

fn run_pull(args: PullArgs) -> Result<()> {
    let output = args
        .output
        .unwrap_or_else(|| PathBuf::from(format!("{}.img", args.partition)));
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
        AvbCommands::DisableVerity(dv) => run_avb_disable_verity(dv),
        AvbCommands::Update(upd) => run_avb_update(upd),
    }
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

fn run_avb_update(args: AvbUpdateArgs) -> Result<()> {
    let vbmeta_bytes = fs::read(&args.vbmeta)?;
    let mut updates: Vec<(String, Vec<u8>)> = Vec::with_capacity(args.images.len());

    for spec in &args.images {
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
        let img_bytes = fs::read(&path)?;
        updates.push((part.to_string(), img_bytes));
    }

    let updated = update_vbmeta_hashes(&vbmeta_bytes, &updates, args.key.as_deref())?;
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, &updated)?;
    info!(
        "Updated {} partition descriptor(s) in vbmeta ({} bytes) -> {}",
        updates.len(),
        updated.len(),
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
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            original_size: 0,
        };

        let raw_boot = boot.to_bytes().unwrap();
        let footer_cfg = AvbFooterConfig {
            partition_name: "boot".to_string(),
            partition_size: 65536,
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
            image: img_path,
            output: out_dir.clone(),
        })
        .unwrap();

        // Edit ramdisk
        fs::write(out_dir.join("ramdisk/init"), b"#!/system/bin/sh\necho patched\n").unwrap();

        // pack (automatically re-signs AVB footer!)
        run_pack(PackArgs {
            dir: out_dir.clone(),
            output: None,
            key: None,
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

        // avb update from repacked signed boot image
        let updated_path = tmp.path().join("vbmeta_updated.img");
        run_avb(AvbArgs {
            command: AvbCommands::Update(AvbUpdateArgs {
                vbmeta: vbmeta_path,
                images: vec![format!("boot={}", repacked_path.display())],
                output: updated_path.clone(),
                key: None,
            }),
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
            image: img_path,
            output: out_dir.clone(),
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());
        assert!(out_dir.join("dtb").exists());
        assert!(out_dir.join("bootconfig").exists());
        assert!(out_dir.join("ramdisk/fstab.vendor").exists());

        run_pack(PackArgs {
            dir: out_dir.clone(),
            output: None,
            key: None,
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
            recovery_dtbo: Vec::new(),
            dtb: Vec::new(),
            boot_signature: Vec::new(),
            gki_signature: Vec::new(),
            original_size: 0,
        };

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("boot.img");
        let out_dir = tmp.path().join("out");
        fs::write(&img_path, boot.to_bytes().unwrap()).unwrap();

        // First unpack + create stale files
        run_unpack(UnpackArgs {
            image: img_path.clone(),
            output: out_dir.clone(),
        })
        .unwrap();
        fs::write(out_dir.join("stale_root.txt"), b"old").unwrap();
        fs::write(out_dir.join("ramdisk/stale_ramdisk.txt"), b"old").unwrap();

        // Second unpack must wipe stale files
        run_unpack(UnpackArgs {
            image: img_path,
            output: out_dir.clone(),
        })
        .unwrap();
        assert!(!out_dir.join("stale_root.txt").exists());
        assert!(!out_dir.join("ramdisk/stale_ramdisk.txt").exists());
        assert!(out_dir.join("ramdisk/init").exists());

        // Safety guard: must refuse to wipe current working directory
        let err = prepare_clean_output_dir(Path::new(".")).unwrap_err();
        assert!(err.to_string().contains("refusing to clean"));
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
            image: vb_path,
            output: out_dir.clone(),
        })
        .unwrap();
        assert!(out_dir.join("amg.json").exists());

        run_pack(PackArgs {
            dir: out_dir.clone(),
            output: None,
            key: None,
        })
        .unwrap();

        let repacked = fs::read(out_dir.join("vbmeta.repacked.img")).unwrap();
        assert_eq!(repacked, orig_bytes);
    }
}
