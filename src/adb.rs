use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use tracing::{info, warn};

use crate::error::{AmgError, Result};
use crate::format::{detect_image_kind, ImageKind};

const REMOTE_TMP_FLASH_PATH: &str = "/data/local/tmp/.amg_flash.img";

/// Detected transport mode for `amg flash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceMode {
    Adb,
    Fastboot,
}

/// Parsed `--slot` target for `amg flash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotTarget {
    Auto,
    None,
    Single(String),
    All,
}

/// Options for `amg pull`.
pub struct PullOptions<'a> {
    pub partition: &'a str,
    pub output: &'a Path,
    pub serial: Option<&'a str>,
    pub slot: Option<&'a str>,
}

/// Options for `amg flash`.
pub struct FlashOptions<'a> {
    pub image: &'a Path,
    pub partition: Option<&'a str>,
    pub serial: Option<&'a str>,
    pub slot: Option<&'a str>,
}

/// Normalize an explicit `--slot` option for `amg pull` (`a` -> `_a`, `_b` -> `_b`, `none` -> `""`).
pub fn normalize_slot(slot: Option<&str>) -> Option<String> {
    let raw = slot?.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        Some(String::new())
    } else if raw.starts_with('_') {
        Some(raw.to_string())
    } else {
        Some(format!("_{raw}"))
    }
}

/// Parse an explicit `--slot` option for `amg flash` (`a`/`b`/`_a`/`_b`/`all`/`none`).
pub fn parse_flash_slot(slot: Option<&str>) -> SlotTarget {
    let Some(raw) = slot else {
        return SlotTarget::Auto;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        SlotTarget::None
    } else if trimmed.eq_ignore_ascii_case("all") {
        SlotTarget::All
    } else if trimmed.starts_with('_') {
        SlotTarget::Single(trimmed.to_string())
    } else {
        SlotTarget::Single(format!("_{trimmed}"))
    }
}

/// Infer the target Android partition name from magic bytes and filename stem.
pub fn infer_partition_name(image_path: &Path, data: &[u8]) -> String {
    match detect_image_kind(data) {
        Some(ImageKind::InitBoot) => return "init_boot".to_string(),
        Some(ImageKind::VendorBoot) => return "vendor_boot".to_string(),
        Some(ImageKind::Vbmeta) => {
            if let Some(stem) = image_path.file_stem().and_then(|s| s.to_str()) {
                let clean = stem.strip_suffix(".repacked").unwrap_or(stem);
                if clean.starts_with("vbmeta_") {
                    return clean.to_string();
                }
            }
            return "vbmeta".to_string();
        }
        Some(ImageKind::Boot) => {
            if let Some(stem) = image_path.file_stem().and_then(|s| s.to_str()) {
                let clean = stem.strip_suffix(".repacked").unwrap_or(stem);
                if clean == "recovery" || clean.starts_with("recovery_") {
                    return "recovery".to_string();
                }
            }
            return "boot".to_string();
        }
        Some(ImageKind::Misc) => return "misc".to_string(),
        Some(ImageKind::Ramdisk) => return "ramdisk".to_string(),
        Some(ImageKind::Dtbo) => return "dtbo".to_string(),
        Some(ImageKind::Sparse | ImageKind::Payload | ImageKind::Dtb | ImageKind::Ext4) | None => {}
    }

    image_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.strip_suffix(".repacked").unwrap_or(s).to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "boot".to_string())
}

/// Build standard Android `/dev/block/by-name/<partition><slot_suffix>` path.
pub fn build_block_device_path(partition: &str, slot_suffix: &str) -> String {
    format!("/dev/block/by-name/{partition}{slot_suffix}")
}

/// Pull a partition image from a connected Android device via `adb`.
pub fn pull_partition(opts: &PullOptions<'_>) -> Result<()> {
    let use_su = ensure_adb_root(opts.serial)?;
    let slot_suffix = resolve_slot_suffix(opts.serial, opts.partition, opts.slot)?;

    pull_single_partition(opts.serial, use_su, opts.partition, &slot_suffix, opts.output)?;

    if matches!(
        opts.partition,
        "boot" | "init_boot" | "vendor_boot" | "recovery"
    ) {
        let vbmeta_out = opts
            .output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("vbmeta.img"))
            .unwrap_or_else(|| Path::new("vbmeta.img").to_path_buf());
        let vb_slot = resolve_slot_suffix(opts.serial, "vbmeta", opts.slot)?;
        if let Err(err) =
            pull_single_partition(opts.serial, use_su, "vbmeta", &vb_slot, &vbmeta_out)
        {
            warn!("Could not pull vbmeta.img alongside {}: {err}", opts.partition);
        }
    }

    Ok(())
}

/// Flash a local image to a connected Android device, automatically detecting `adb`
/// (preferred) or `fastboot` mode.
pub fn flash_partition(opts: &FlashOptions<'_>) -> Result<()> {
    if !opts.image.is_file() {
        return Err(AmgError::InvalidArgument(format!(
            "image file does not exist: {}",
            opts.image.display()
        )));
    }

    let head = read_file_head(opts.image, 64)?;
    let partition = match opts.partition {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => infer_partition_name(opts.image, &head),
    };

    match detect_device_mode(opts.serial)? {
        DeviceMode::Adb => flash_via_adb(opts, &partition),
        DeviceMode::Fastboot => flash_via_fastboot(opts, &partition),
    }
}

/// Auto-detect connected device mode: prefer `adb` if online, otherwise fall back to `fastboot`.
fn detect_device_mode(serial: Option<&str>) -> Result<DeviceMode> {
    if is_adb_device_online(serial) {
        return Ok(DeviceMode::Adb);
    }
    if is_fastboot_device_online(serial) {
        return Ok(DeviceMode::Fastboot);
    }
    let hint = match serial {
        Some(s) => format!("no online adb or fastboot device found for serial '{s}'"),
        None => "no online adb or fastboot device detected".to_string(),
    };
    Err(AmgError::Device(hint))
}

fn is_adb_device_online(serial: Option<&str>) -> bool {
    let Ok(output) = build_tool_cmd("adb", serial).arg("get-state").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let state = String::from_utf8_lossy(&output.stdout);
    matches!(state.trim(), "device" | "recovery")
}

fn is_fastboot_device_online(serial: Option<&str>) -> bool {
    let Ok(output) = Command::new("fastboot").arg("devices").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    has_fastboot_device(&stdout, serial)
}

fn has_fastboot_device(devices_stdout: &str, serial: Option<&str>) -> bool {
    for line in devices_stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev_serial) = parts.next() else {
            continue;
        };
        let Some(state) = parts.next() else {
            continue;
        };
        if !state.eq_ignore_ascii_case("fastboot") {
            continue;
        }
        match serial {
            Some(target) if dev_serial == target => return true,
            None => return true,
            _ => {}
        }
    }
    false
}

fn flash_via_adb(opts: &FlashOptions<'_>, partition: &str) -> Result<()> {
    let use_su = ensure_adb_root(opts.serial)?;
    let slot_target = parse_flash_slot(opts.slot);

    let suffixes: Vec<String> = match slot_target {
        SlotTarget::All if partition != "misc" => vec!["_a".to_string(), "_b".to_string()],
        SlotTarget::All | SlotTarget::None => vec![String::new()],
        SlotTarget::Single(s) => vec![s],
        SlotTarget::Auto => vec![resolve_slot_suffix(opts.serial, partition, None)?],
    };

    let mut block_devs = Vec::with_capacity(suffixes.len());
    for suffix in &suffixes {
        let dev = resolve_block_device(opts.serial, use_su, partition, suffix)?;
        block_devs.push((suffix.as_str(), dev));
    }

    info!(
        "Pushing {} -> {} ...",
        opts.image.display(),
        REMOTE_TMP_FLASH_PATH
    );
    let img_str = opts.image.to_str().ok_or_else(|| {
        AmgError::InvalidArgument("image path contains non-UTF8 characters".to_string())
    })?;
    run_tool_checked("adb", opts.serial, &["push", img_str, REMOTE_TMP_FLASH_PATH])?;

    let mut flash_err: Option<AmgError> = None;
    for (suffix, block_dev) in &block_devs {
        info!("Flashing {} -> {block_dev} ...", opts.image.display());
        let dd_cmd = format!("dd if={REMOTE_TMP_FLASH_PATH} of={block_dev} bs=1048576");
        if let Err(err) = run_adb_shell(opts.serial, use_su, &dd_cmd) {
            flash_err = Some(err);
            break;
        }
        info!("Flashed {partition}{suffix} successfully");
    }

    // Always sync & remove temporary remote file.
    let _ = run_adb_shell(
        opts.serial,
        use_su,
        &format!("sync; rm -f {REMOTE_TMP_FLASH_PATH}"),
    );

    if let Some(err) = flash_err {
        return Err(err);
    }
    Ok(())
}

fn flash_via_fastboot(opts: &FlashOptions<'_>, partition: &str) -> Result<()> {
    let img_str = opts.image.to_str().ok_or_else(|| {
        AmgError::InvalidArgument("image path contains non-UTF8 characters".to_string())
    })?;

    match parse_flash_slot(opts.slot) {
        SlotTarget::All => {
            info!(
                "Flashing {} -> fastboot --slot all {partition} ...",
                opts.image.display()
            );
            run_tool_checked(
                "fastboot",
                opts.serial,
                &["--slot", "all", "flash", partition, img_str],
            )?;
            info!("Flashed {partition} (all slots) via fastboot successfully");
        }
        SlotTarget::Single(suffix) => {
            let target = format!("{partition}{suffix}");
            info!("Flashing {} -> fastboot:{target} ...", opts.image.display());
            run_tool_checked("fastboot", opts.serial, &["flash", &target, img_str])?;
            info!("Flashed {target} via fastboot successfully");
        }
        SlotTarget::None | SlotTarget::Auto => {
            info!(
                "Flashing {} -> fastboot:{partition} ...",
                opts.image.display()
            );
            run_tool_checked("fastboot", opts.serial, &["flash", partition, img_str])?;
            info!("Flashed {partition} via fastboot successfully");
        }
    }
    Ok(())
}

fn pull_single_partition(
    serial: Option<&str>,
    use_su: bool,
    partition: &str,
    slot_suffix: &str,
    output: &Path,
) -> Result<()> {
    let block_dev = resolve_block_device(serial, use_su, partition, slot_suffix)?;
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    info!("Pulling {block_dev} -> {} ...", output.display());
    let mut cmd = build_tool_cmd("adb", serial);
    cmd.arg("exec-out");
    let dd_script = format!("dd if={block_dev} bs=1048576 2>/dev/null");
    if use_su {
        cmd.args(["su", "-c", &dd_script]);
    } else {
        cmd.args(["sh", "-c", &dd_script]);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| {
        AmgError::Device(format!(
            "failed to invoke `adb` (is adb installed on PATH?): {e}"
        ))
    })?;

    let mut out_file = File::create(output)?;
    let bytes_copied = {
        let stdout = child
            .stdout
            .as_mut()
            .ok_or_else(|| AmgError::Device("failed to capture adb stdout".into()))?;
        io::copy(stdout, &mut out_file)?
    };

    let status = child.wait()?;
    if !status.success() || bytes_copied == 0 {
        let _ = fs::remove_file(output);
        return Err(AmgError::Device(format!(
            "failed to pull {block_dev} (exit={status}, bytes={bytes_copied})"
        )));
    }

    info!(
        "Pulled {partition}{slot_suffix} ({bytes_copied} bytes) -> {}",
        output.display()
    );
    Ok(())
}

/// Ensure root access over `adb`. Returns `Ok(false)` if `adbd` runs as root,
/// or `Ok(true)` if commands should be wrapped with `su -c`.
fn ensure_adb_root(serial: Option<&str>) -> Result<bool> {
    // Try `adb root` (ignore non-fatal failure on user builds that use Magisk/KernelSU `su`).
    let _ = build_tool_cmd("adb", serial).arg("root").output();

    let uid = run_tool_stdout("adb", serial, &["shell", "id", "-u"])?;
    if uid.trim() == "0" {
        return Ok(false);
    }

    let su_uid =
        run_tool_stdout("adb", serial, &["shell", "su", "-c", "id -u"]).unwrap_or_default();
    if su_uid.trim() == "0" {
        return Ok(true);
    }

    Err(AmgError::Device(
        "root privileges required on device (`adb root` and `su -c id -u` both failed)".to_string(),
    ))
}

fn resolve_slot_suffix(
    serial: Option<&str>,
    partition: &str,
    explicit_slot: Option<&str>,
) -> Result<String> {
    if let Some(s) = normalize_slot(explicit_slot) {
        return Ok(s);
    }
    if partition == "misc" {
        return Ok(String::new());
    }

    let ab_update = run_tool_stdout("adb", serial, &["shell", "getprop", "ro.build.ab_update"])
        .unwrap_or_default();
    if ab_update.trim() == "true" {
        let suffix =
            run_tool_stdout("adb", serial, &["shell", "getprop", "ro.boot.slot_suffix"])
                .unwrap_or_default();
        Ok(suffix.trim().to_string())
    } else {
        Ok(String::new())
    }
}

fn resolve_block_device(
    serial: Option<&str>,
    use_su: bool,
    partition: &str,
    slot_suffix: &str,
) -> Result<String> {
    let primary = build_block_device_path(partition, slot_suffix);
    let fallback = format!("/dev/block/bootdevice/by-name/{partition}{slot_suffix}");
    let check_cmd = format!(
        "if [ -e {primary} ]; then echo {primary}; elif [ -e {fallback} ]; then echo {fallback}; else exit 1; fi"
    );
    let out = run_adb_shell(serial, use_su, &check_cmd).map_err(|_| {
        AmgError::Device(format!(
            "partition block device not found on device: tried {primary} and {fallback}"
        ))
    })?;
    Ok(out.trim().to_string())
}

fn build_tool_cmd(tool: &str, serial: Option<&str>) -> Command {
    let mut cmd = Command::new(tool);
    if let Some(s) = serial {
        cmd.args(["-s", s]);
    }
    cmd
}

fn run_adb_shell(serial: Option<&str>, use_su: bool, script: &str) -> Result<String> {
    if use_su {
        run_tool_stdout("adb", serial, &["shell", "su", "-c", script])
    } else {
        run_tool_stdout("adb", serial, &["shell", script])
    }
}

fn run_tool_checked(tool: &str, serial: Option<&str>, args: &[&str]) -> Result<()> {
    let _ = run_tool_stdout(tool, serial, args)?;
    Ok(())
}

fn run_tool_stdout(tool: &str, serial: Option<&str>, args: &[&str]) -> Result<String> {
    let output = build_tool_cmd(tool, serial).args(args).output().map_err(|e| {
        AmgError::Device(format!(
            "failed to invoke `{tool}` (is `{tool}` installed on PATH?): {e}"
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(AmgError::Device(format!(
            "`{tool} {}` failed ({}): {detail}",
            args.join(" "),
            output.status
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn read_file_head(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; max_bytes];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_slot_handles_variants() {
        assert_eq!(normalize_slot(None), None);
        assert_eq!(normalize_slot(Some("a")), Some("_a".to_string()));
        assert_eq!(normalize_slot(Some("_b")), Some("_b".to_string()));
        assert_eq!(normalize_slot(Some("none")), Some(String::new()));
        assert_eq!(normalize_slot(Some("")), Some(String::new()));
    }

    #[test]
    fn parse_flash_slot_handles_all_and_single() {
        assert_eq!(parse_flash_slot(None), SlotTarget::Auto);
        assert_eq!(parse_flash_slot(Some("all")), SlotTarget::All);
        assert_eq!(parse_flash_slot(Some("ALL")), SlotTarget::All);
        assert_eq!(parse_flash_slot(Some("none")), SlotTarget::None);
        assert_eq!(
            parse_flash_slot(Some("a")),
            SlotTarget::Single("_a".to_string())
        );
        assert_eq!(
            parse_flash_slot(Some("_b")),
            SlotTarget::Single("_b".to_string())
        );
    }

    #[test]
    fn has_fastboot_device_parses_output() {
        let sample = "1A2B3C4D\tfastboot\nDEADBEEF\tfastboot\n";
        assert!(has_fastboot_device(sample, None));
        assert!(has_fastboot_device(sample, Some("DEADBEEF")));
        assert!(!has_fastboot_device(sample, Some("MISSING")));
        assert!(!has_fastboot_device("", None));
    }

    #[test]
    fn infer_partition_from_magic_and_filename() {
        let mut vb = vec![0u8; 64];
        vb[0..8].copy_from_slice(b"VNDRBOOT");
        assert_eq!(
            infer_partition_name(Path::new("anything.img"), &vb),
            "vendor_boot"
        );

        let mut avb = vec![0u8; 64];
        avb[0..4].copy_from_slice(b"AVB0");
        assert_eq!(
            infer_partition_name(Path::new("vbmeta_system.repacked.img"), &avb),
            "vbmeta_system"
        );
        assert_eq!(
            infer_partition_name(Path::new("custom.img"), &avb),
            "vbmeta"
        );

        let mut ib = vec![0u8; 64];
        ib[0..8].copy_from_slice(b"ANDROID!");
        ib[12..16].copy_from_slice(&1024u32.to_le_bytes());
        ib[40..44].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            infer_partition_name(Path::new("my.repacked.img"), &ib),
            "init_boot"
        );

        assert_eq!(
            infer_partition_name(Path::new("dtbo.repacked.img"), &[0u8; 16]),
            "dtbo"
        );
    }

    #[test]
    fn build_block_device_path_formats_correctly() {
        assert_eq!(
            build_block_device_path("boot", "_a"),
            "/dev/block/by-name/boot_a"
        );
        assert_eq!(
            build_block_device_path("misc", ""),
            "/dev/block/by-name/misc"
        );
    }
}
