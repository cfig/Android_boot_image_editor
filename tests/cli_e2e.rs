use std::fs;
use std::process::Command;

use android_boot_image_editor::format::avb::{
    append_hash_footer, compute_hash, AvbAlgorithmType, AvbDescriptor, AvbFooterConfig,
    AvbHashDescriptor, AvbKernelCmdlineDescriptor, VbmetaImage,
};
use android_boot_image_editor::format::boot::BootImage;
use android_boot_image_editor::format::vendor_boot::{
    VendorBootImage, VendorRamdiskFragment, VendorRamdiskType,
};
use android_boot_image_editor::ramdisk::compress::{compress, CompressionFormat};
use android_boot_image_editor::ramdisk::cpio::{
    write_cpio, CpioEntry, S_IFCHR, S_IFDIR, S_IFLNK, S_IFREG,
};
use tempfile::TempDir;

fn amg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_amg")
}

fn make_sample_ramdisk(fmt: CompressionFormat) -> Vec<u8> {
    let entries = vec![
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
            mtime: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            data: b"#!/system/bin/sh\necho orig\n".to_vec(),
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
    ];
    compress(&write_cpio(&entries).unwrap(), fmt).unwrap()
}

#[test]
fn e2e_help_timezone_localization() {
    let shanghai = Command::new(amg_bin())
        .arg("--help")
        .env("TZ", "Asia/Shanghai")
        .output()
        .unwrap();
    assert!(shanghai.status.success());
    let zh_out = String::from_utf8_lossy(&shanghai.stdout);
    assert!(zh_out.contains("Android Boot Image Editor (amg) v"));
    assert!(zh_out.contains("by cfig"));
    assert!(zh_out.contains("Build:"));
    assert!(zh_out.contains("Homepage: https://github.com/cfig/Android_boot_image_editor"));
    assert!(zh_out.contains("查看镜像元信息"));

    for tz in ["Asia/Taipei", "Asia/Singapore", "UTC"] {
        let out = Command::new(amg_bin())
            .arg("--help")
            .env("TZ", tz)
            .output()
            .unwrap();
        assert!(out.status.success());
        let en_out = String::from_utf8_lossy(&out.stdout);
        assert!(
            en_out.contains("Android Boot Image Editor"),
            "expected English help for TZ={tz}"
        );
    }
}

#[test]
fn e2e_developer_commands_only_in_full_help() {
    for tz in ["UTC", "Asia/Shanghai"] {
        for flag in ["-h", "--help", "help", "--help-all"] {
            let output = Command::new(amg_bin())
                .arg(flag)
                .env("TZ", tz)
                .output()
                .unwrap();
            assert!(output.status.success(), "{tz} {flag}: {output:?}");
            let help = String::from_utf8(output.stdout).unwrap();
            assert!(help.contains("inspect"));
            for command in ["pull", "flash", "avb"] {
                let listed = help.lines().any(|line| line.split_whitespace().next() == Some(command));
                assert_eq!(listed, flag == "--help-all", "{tz} {flag}: {help}");
            }
        }
    }
}

#[test]
fn e2e_completions_generation() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = Command::new(amg_bin())
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(out.status.success(), "completions {shell} failed");
        assert!(!out.stdout.is_empty());
    }
}

#[test]
fn e2e_boot_unpack_edit_pack_and_vbmeta_workflow() {
    let tmp = TempDir::new().unwrap();

    // 1. Create a signed boot.img v4 with AVB hash footer.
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
        kernel: b"FAKE_GKI_KERNEL".to_vec(),
        ramdisk: make_sample_ramdisk(CompressionFormat::Lz4Legacy),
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
    let avb_cfg = AvbFooterConfig {
        partition_name: "boot".to_string(),
        partition_size: 65536,
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        algorithm: AvbAlgorithmType::Sha256Rsa2048,
        hash_algorithm: "sha256".to_string(),
        salt_hex: "01020304".to_string(),
        rollback_index: 7,
        rollback_index_location: 0,
        flags: 0,
        hash_flags: 0,
        release_string: Some("avbtool 1.2.0".to_string()),
        props: Default::default(),
        raw_extra_descriptors_hex: Vec::new(),
        original: None,
    };
    let signed_boot = append_hash_footer(&raw_boot, &avb_cfg, None).unwrap();
    let boot_path = tmp.path().join("boot.img");
    fs::write(&boot_path, &signed_boot).unwrap();

    // 2. amg inspect boot.img --json
    let inspect_out = Command::new(amg_bin())
        .args(["inspect", boot_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_json: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(inspect_json["image_type"], "boot");
    assert_eq!(inspect_json["header_version"], 4);
    assert_eq!(inspect_json["ramdisk_compression"], "lz4_legacy");
    assert_eq!(inspect_json["avb"]["signature_valid"], true);

    // 3. amg unpack boot.img -o <out>
    let out_dir = tmp.path().join("out");
    let unpack_out = Command::new(amg_bin())
        .args([
            "unpack",
            boot_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        unpack_out.status.success(),
        "unpack stderr: {}",
        String::from_utf8_lossy(&unpack_out.stderr)
    );
    assert!(out_dir.join("amg.json").exists());
    assert!(out_dir.join("kernel").exists());
    assert!(out_dir.join("ramdisk/init").exists());

    // 4. Edit ramdisk/init & amg.json cmdline
    fs::write(
        out_dir.join("ramdisk/init"),
        b"#!/system/bin/sh\necho e2e_patched\n",
    )
    .unwrap();
    let mut amg_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(out_dir.join("amg.json")).unwrap()).unwrap();
    amg_json["cmdline"] = serde_json::Value::String("console=ttyS0 amg.e2e=1".to_string());
    fs::write(
        out_dir.join("amg.json"),
        serde_json::to_string_pretty(&amg_json).unwrap(),
    )
    .unwrap();

    // 5. amg pack <out> (auto re-signs AVB footer and writes <out>/boot.repacked.img)
    let pack_out = Command::new(amg_bin())
        .args(["pack", out_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        pack_out.status.success(),
        "pack stderr: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let repacked_path = out_dir.join("boot.repacked.img");
    assert!(repacked_path.exists());

    // 6. Inspect repacked image and verify AVB signature + cmdline
    let reinspect_out = Command::new(amg_bin())
        .args(["inspect", repacked_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(reinspect_out.status.success());
    let reinspect_json: serde_json::Value = serde_json::from_slice(&reinspect_out.stdout).unwrap();
    assert_eq!(reinspect_json["cmdline"], "console=ttyS0 amg.e2e=1");
    assert_eq!(reinspect_json["avb"]["signature_valid"], true);

    // 7. Create vbmeta.img and test `amg avb disable-verity` and `amg pack --image`
    let salt = vec![0xCA, 0xFE];
    let vbmeta = VbmetaImage {
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        algorithm: AvbAlgorithmType::Sha256Rsa2048,
        rollback_index: 2,
        flags: 0,
        rollback_index_location: 0,
        release_string: "e2e".to_string(),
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

    // disable-verity
    let vb_disabled = tmp.path().join("vbmeta_disabled.img");
    let dv_out = Command::new(amg_bin())
        .args([
            "avb",
            "disable-verity",
            vbmeta_path.to_str().unwrap(),
            "-o",
            vb_disabled.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dv_out.status.success());

    let dv_inspect = Command::new(amg_bin())
        .args(["inspect", vb_disabled.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(dv_inspect.status.success());
    let dv_json: serde_json::Value = serde_json::from_slice(&dv_inspect.stdout).unwrap();
    assert_eq!(dv_json["flags"], 2);
    assert_eq!(dv_json["verification_disabled"], true);
    assert_eq!(dv_json["signature_valid"], true);

    // unpack vbmeta.img and repack with --image <PATH> (partition name inferred from AVB footer)
    let vb_out_dir = tmp.path().join("vbmeta_out");
    let vb_unpack = Command::new(amg_bin())
        .args([
            "unpack",
            vbmeta_path.to_str().unwrap(),
            "-o",
            vb_out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(vb_unpack.status.success());

    let vb_updated = tmp.path().join("vbmeta_updated.img");
    let upd_out = Command::new(amg_bin())
        .args([
            "pack",
            vb_out_dir.to_str().unwrap(),
            "--image",
            repacked_path.to_str().unwrap(),
            "-o",
            vb_updated.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        upd_out.status.success(),
        "pack vbmeta --image failed: {}",
        String::from_utf8_lossy(&upd_out.stderr)
    );

    let upd_inspect = Command::new(amg_bin())
        .args(["inspect", vb_updated.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(upd_inspect.status.success());
    let upd_json: serde_json::Value = serde_json::from_slice(&upd_inspect.stdout).unwrap();
    assert_eq!(upd_json["signature_valid"], true);
    assert_eq!(upd_json["descriptors"][0]["partition_name"], "boot");

    // Verify the updated vbmeta against the repacked boot image.
    let verify_out = Command::new(amg_bin())
        .args([
            "avb",
            "verify",
            vb_updated.to_str().unwrap(),
            "--image",
            &format!("boot={}", repacked_path.display()),
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "avb verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn e2e_vendor_boot_v4_workflow() {
    let tmp = TempDir::new().unwrap();
    let vb = VendorBootImage {
        header_version: 4,
        page_size: 4096,
        kernel_addr: 0x0000_8000,
        ramdisk_addr: 0x0100_0000,
        tags_addr: 0x0000_0100,
        dtb_addr: 0x01F0_0000,
        name: "e2e_v4".to_string(),
        cmdline: "androidboot.hardware=e2e".to_string(),
        ramdisks: vec![
            VendorRamdiskFragment {
                ramdisk_type: VendorRamdiskType::Platform,
                name: "platform".to_string(),
                board_id: [0u32; 16],
                data: make_sample_ramdisk(CompressionFormat::Gzip),
            },
            VendorRamdiskFragment {
                ramdisk_type: VendorRamdiskType::Dlkm,
                name: "dlkm".to_string(),
                board_id: [0u32; 16],
                data: make_sample_ramdisk(CompressionFormat::Lz4),
            },
        ],
        has_ramdisk_table: true,
        dtb: b"\xd0\x0d\xfe\xedE2E_DTB".to_vec(),
        bootconfig: b"androidboot.e2e = \"true\"\n".to_vec(),
        original_size: 0,
    };

    let vb_path = tmp.path().join("vendor_boot.img");
    fs::write(&vb_path, vb.to_bytes().unwrap()).unwrap();

    let out_dir = tmp.path().join("vb_out");
    let unpack = Command::new(amg_bin())
        .args([
            "unpack",
            vb_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(unpack.status.success());
    assert!(out_dir.join("ramdisk_00_platform/init").exists());
    assert!(out_dir.join("ramdisk_01_dlkm/init").exists());
    assert!(out_dir.join("bootconfig").exists());
    assert!(out_dir.join("dtb").exists());

    let pack = Command::new(amg_bin())
        .args(["pack", out_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(pack.status.success());

    let repacked = out_dir.join("vendor_boot.repacked.img");
    let inspect = Command::new(amg_bin())
        .args(["inspect", repacked.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let json: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(json["image_type"], "vendor_boot");
    assert_eq!(json["header_version"], 4);
    assert_eq!(json["vendor_ramdisks"].as_array().unwrap().len(), 2);
}

#[test]
fn e2e_vbmeta_edit_and_avb_verify_helpers() {
    let tmp = TempDir::new().unwrap();

    // Create a footer-signed boot.img.
    let raw_boot = vec![0x42u8; 8192];
    let boot_cfg = AvbFooterConfig {
        partition_name: "boot".to_string(),
        partition_size: 65536,
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        algorithm: AvbAlgorithmType::Sha256Rsa2048,
        hash_algorithm: "sha256".to_string(),
        salt_hex: "aabbccdd".to_string(),
        rollback_index: 0,
        rollback_index_location: 0,
        flags: 0,
        hash_flags: 0,
        release_string: None,
        props: Vec::new(),
        raw_extra_descriptors_hex: Vec::new(),
        original: None,
    };
    let signed_boot = append_hash_footer(&raw_boot, &boot_cfg, None).unwrap();
    let boot_path = tmp.path().join("boot.img");
    fs::write(&boot_path, &signed_boot).unwrap();

    // 1. amg avb verify boot.img --json
    let verify_boot = Command::new(amg_bin())
        .args(["avb", "verify", boot_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        verify_boot.status.success(),
        "avb verify boot.img failed: {}",
        String::from_utf8_lossy(&verify_boot.stderr)
    );
    let vj: serde_json::Value = serde_json::from_slice(&verify_boot.stdout).unwrap();
    assert_eq!(vj["verified"], true);
    assert_eq!(vj["mode"], "footer");

    // 2. amg avb extract-public-key + verify with --key
    let pubkey_path = tmp.path().join("boot.avbpubkey");
    let extract = Command::new(amg_bin())
        .args([
            "avb",
            "extract-public-key",
            boot_path.to_str().unwrap(),
            "-o",
            pubkey_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(extract.status.success());

    let verify_with_key = Command::new(amg_bin())
        .args([
            "avb",
            "verify",
            boot_path.to_str().unwrap(),
            "--key",
            pubkey_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify_with_key.status.success());

    // 3. amg avb erase-footer
    let stripped_path = tmp.path().join("boot.stripped.img");
    let erase = Command::new(amg_bin())
        .args([
            "avb",
            "erase-footer",
            boot_path.to_str().unwrap(),
            "-o",
            stripped_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(erase.status.success());
    assert_eq!(fs::read(&stripped_path).unwrap(), raw_boot);

    // 4. Unpack vbmeta.img -> edit KernelCmdline in amg.json -> pack -> inspect & verify
    let salt = vec![0x11, 0x22];
    let digest = compute_hash("sha256", &salt, &raw_boot).unwrap();
    let vb = VbmetaImage {
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        algorithm: AvbAlgorithmType::Sha256Rsa2048,
        rollback_index: 0,
        flags: 0,
        rollback_index_location: 0,
        release_string: "amg e2e".to_string(),
        descriptors: vec![
            AvbDescriptor::Hash(AvbHashDescriptor {
                image_size: raw_boot.len() as u64,
                hash_algorithm: "sha256".to_string(),
                partition_name: "boot".to_string(),
                salt,
                digest,
                flags: 0,
            }),
            AvbDescriptor::KernelCmdline(AvbKernelCmdlineDescriptor {
                flags: 1,
                cmdline: "androidboot.mode=normal".to_string(),
            }),
        ],
        public_key: Vec::new(),
        public_key_metadata: Vec::new(),
        hash: Vec::new(),
        signature: Vec::new(),
        signature_valid: None,
        original_size: 0,
    };
    let vb_path = tmp.path().join("vbmeta.img");
    fs::write(&vb_path, vb.build_and_sign(None).unwrap()).unwrap();

    let out_dir = tmp.path().join("vb_unpack");
    let unpack = Command::new(amg_bin())
        .args([
            "unpack",
            vb_path.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(unpack.status.success());

    let amg_json_path = out_dir.join("amg.json");
    let raw_json = fs::read_to_string(&amg_json_path).unwrap();
    let edited_json = raw_json.replace("androidboot.mode=normal", "androidboot.mode=edited");
    fs::write(&amg_json_path, edited_json).unwrap();

    let pack = Command::new(amg_bin())
        .args(["pack", out_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(pack.status.success());

    let repacked_vb = out_dir.join("vbmeta.repacked.img");
    let inspect = Command::new(amg_bin())
        .args(["inspect", repacked_vb.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let ij: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(ij["descriptors"][1]["cmdline"], "androidboot.mode=edited");

    let verify_vb = Command::new(amg_bin())
        .args([
            "avb",
            "verify",
            repacked_vb.to_str().unwrap(),
            "--image",
            &format!("boot={}", boot_path.display()),
        ])
        .output()
        .unwrap();
    assert!(
        verify_vb.status.success(),
        "avb verify repacked vbmeta failed: {}",
        String::from_utf8_lossy(&verify_vb.stderr)
    );
}

/// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/178
#[test]
fn e2e_issue_178_unpack_guards_non_empty_dir_and_logs_deletion() {
    let tmp = TempDir::new().unwrap();

    let boot = BootImage {
        header_version: 4,
        page_size: 4096,
        os_version: Some("14.0.0".to_string()),
        os_patch_level: Some("2025-01".to_string()),
        cmdline: "console=ttyMSM0".to_string(),
        name: String::new(),
        kernel_addr: 0,
        ramdisk_addr: 0,
        second_addr: 0,
        tags_addr: 0,
        dtb_addr: 0,
        kernel: b"FAKE_KERNEL".to_vec(),
        ramdisk: make_sample_ramdisk(CompressionFormat::Gzip),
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
    let boot_path = tmp.path().join("boot.img");
    fs::write(&boot_path, boot.to_bytes().unwrap()).unwrap();

    // 1. Non-empty default ./out without amg.json -> must fail and preserve out/keep.txt.
    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let keep_file = out_dir.join("keep.txt");
    fs::write(&keep_file, b"important user data").unwrap();

    let res_no_manifest = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args(["unpack", "boot.img"])
        .output()
        .unwrap();
    assert!(!res_no_manifest.status.success());
    let stderr1 = String::from_utf8_lossy(&res_no_manifest.stderr);
    assert!(stderr1.contains("error: output directory './out' is not empty\n"));
    assert!(stderr1.contains("hint: use -o <DIR> for another path, or -f/--force to replace"));
    assert!(!stderr1.contains("invalid amg.json"));
    assert!(!stderr1.contains("Removing existing output directory:"));
    assert_eq!(fs::read(&keep_file).unwrap(), b"important user data");

    // 2. Malformed out/amg.json -> must fail and preserve all files.
    fs::write(out_dir.join("amg.json"), b"{not valid json").unwrap();
    let res_bad_json = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args(["unpack", "boot.img"])
        .output()
        .unwrap();
    assert!(!res_bad_json.status.success());
    let stderr2 = String::from_utf8_lossy(&res_bad_json.stderr);
    assert!(stderr2.contains("error: output directory './out' is not empty (invalid amg.json)\n"));
    assert!(stderr2.contains("hint: use -o <DIR> for another path, or -f/--force to replace"));
    assert!(!stderr2.contains("Removing existing output directory:"));
    assert_eq!(fs::read(&keep_file).unwrap(), b"important user data");

    // 3. Valid JSON that is not a supported AMG manifest -> must fail and preserve all files.
    fs::write(out_dir.join("amg.json"), br#"{"format":"other_tool"}"#).unwrap();
    let res_wrong_schema = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args(["unpack", "boot.img"])
        .output()
        .unwrap();
    assert!(!res_wrong_schema.status.success());
    let stderr3 = String::from_utf8_lossy(&res_wrong_schema.stderr);
    assert!(stderr3.contains("error: output directory './out' is not empty (invalid amg.json)\n"));
    assert_eq!(fs::read(&keep_file).unwrap(), b"important user data");

    // 4. `amg unpack -f boot.img` -> succeeds, logs deletion, replaces contents, writes valid amg.json.
    let res_force = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args(["unpack", "-f", "boot.img"])
        .output()
        .unwrap();
    assert!(
        res_force.status.success(),
        "unpack -f failed: {}",
        String::from_utf8_lossy(&res_force.stderr)
    );
    let log_force = format!(
        "{}{}",
        String::from_utf8_lossy(&res_force.stdout),
        String::from_utf8_lossy(&res_force.stderr)
    );
    assert!(
        log_force.contains("Removing existing output directory: ./out"),
        "expected INFO deletion log, got:\n{log_force}"
    );
    assert!(!keep_file.exists());
    assert!(out_dir.join("amg.json").is_file());
    assert!(out_dir.join("ramdisk/init").is_file());

    // 5. Re-unpacking into a valid AMG workspace WITHOUT -f succeeds and logs deletion.
    let res_valid_ws = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args(["unpack", "boot.img"])
        .output()
        .unwrap();
    assert!(res_valid_ws.status.success());
    let log_valid_ws = format!(
        "{}{}",
        String::from_utf8_lossy(&res_valid_ws.stdout),
        String::from_utf8_lossy(&res_valid_ws.stderr)
    );
    assert!(log_valid_ws.contains("Removing existing output directory: ./out"));

    // 6. Explicit -o DIR obeys the same rule (empty succeeds; non-empty without amg.json fails unless --force).
    let custom_dir = tmp.path().join("custom_out");
    fs::create_dir_all(&custom_dir).unwrap();
    fs::write(custom_dir.join("foreign.txt"), b"keep me").unwrap();
    let res_custom_fail = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args(["unpack", "boot.img", "-o", custom_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!res_custom_fail.status.success());
    assert_eq!(fs::read(custom_dir.join("foreign.txt")).unwrap(), b"keep me");

    let res_custom_force = Command::new(amg_bin())
        .current_dir(tmp.path())
        .args([
            "unpack",
            "--force",
            "boot.img",
            "-o",
            custom_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(res_custom_force.status.success());
    assert!(!custom_dir.join("foreign.txt").exists());
    assert!(custom_dir.join("amg.json").is_file());
}

/// Regression test for https://github.com/cfig/Android_boot_image_editor/issues/183:
/// Images declaring Android 7.x or earlier without an AVB/VB1 config automatically
/// receive an AOSP VB 1.0 signature using the bundled verity key/cert and AOSP target
/// conventions (`/boot` for boot images, `/recovery` for recovery images). Images with
/// missing/zero `os_version` or Android 8.0+ remain unsigned when no signing config exists.
#[test]
fn e2e_issue_183_auto_vb1_for_android_7_boot_and_recovery() {
    let tmp = TempDir::new().unwrap();

    let make_boot_v0 = |os_version: Option<&str>| -> Vec<u8> {
        let img = BootImage {
            header_version: 0,
            page_size: 2048,
            os_version: os_version.map(str::to_string),
            os_patch_level: os_version.map(|_| "2017-10".to_string()),
            cmdline: "console=ttyS0".to_string(),
            name: String::new(),
            kernel_addr: 0x0000_8000,
            ramdisk_addr: 0x0100_0000,
            second_addr: 0x00F0_0000,
            tags_addr: 0x0000_0100,
            dtb_addr: 0,
            kernel: b"FAKE_KERNEL_ISSUE_183".to_vec(),
            ramdisk: make_sample_ramdisk(CompressionFormat::Gzip),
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
        img.to_bytes().unwrap()
    };

    // 1. Android 7.1.1 boot.img (with unrecognized trailing vendor bytes) -> auto VB1 target=/boot
    let mut boot7 = make_boot_v0(Some("7.1.1"));
    let boot7_payload_len = boot7.len();
    boot7.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    let boot7_path = tmp.path().join("boot.img");
    fs::write(&boot7_path, &boot7).unwrap();

    let boot7_out = tmp.path().join("out_boot7");
    let unpack = Command::new(amg_bin())
        .args(["unpack", boot7_path.to_str().unwrap(), "-o", boot7_out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(unpack.status.success());

    let boot7_signed = tmp.path().join("boot7.signed.img");
    let pack = Command::new(amg_bin())
        .args(["pack", boot7_out.to_str().unwrap(), "-o", boot7_signed.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(pack.status.success());
    let pack_log = format!(
        "{}{}",
        String::from_utf8_lossy(&pack.stdout),
        String::from_utf8_lossy(&pack.stderr)
    );
    assert!(pack_log.contains("Auto-selected VB 1.0 signing for Android 7.1.1"));
    assert!(pack_log.contains("target=/boot"));

    let inspect = Command::new(amg_bin())
        .args(["inspect", boot7_signed.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let json: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(json["vb1"]["target"], "/boot");
    assert_eq!(json["vb1"]["signature_valid"], true);
    assert_eq!(json["vb1"]["authenticated_length"], boot7_payload_len);
    assert!(json["vb1"]["cert_sha1"].as_str().unwrap().starts_with("14a33cebe3e8"));

    // 2. Android 7.1.1 recovery.img -> auto VB1 target=/recovery (AOSP spec)
    let rec7 = make_boot_v0(Some("7.1.1"));
    let rec7_path = tmp.path().join("recovery.img");
    fs::write(&rec7_path, &rec7).unwrap();

    let rec7_out = tmp.path().join("out_rec7");
    assert!(Command::new(amg_bin())
        .args(["unpack", rec7_path.to_str().unwrap(), "-o", rec7_out.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let rec7_signed = tmp.path().join("recovery7.signed.img");
    assert!(Command::new(amg_bin())
        .args(["pack", rec7_out.to_str().unwrap(), "-o", rec7_signed.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let inspect_rec = Command::new(amg_bin())
        .args(["inspect", rec7_signed.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(inspect_rec.status.success());
    let rec_json: serde_json::Value = serde_json::from_slice(&inspect_rec.stdout).unwrap();
    assert_eq!(rec_json["vb1"]["target"], "/recovery");
    assert_eq!(rec_json["vb1"]["signature_valid"], true);
    assert!(rec_json["vb1"]["cert_sha1"].as_str().unwrap().starts_with("14a33cebe3e8"));

    // 3. Missing/zero os_version (like Fugu 5.0) and Android 8.0.0 stay unsigned (0-diff)
    for (label, os_ver) in [("zero", None), ("android8", Some("8.0.0"))] {
        let raw = make_boot_v0(os_ver);
        let img_path = tmp.path().join(format!("boot_{label}.img"));
        fs::write(&img_path, &raw).unwrap();
        let out_dir = tmp.path().join(format!("out_{label}"));
        let repacked = tmp.path().join(format!("repacked_{label}.img"));

        assert!(Command::new(amg_bin())
            .args(["unpack", img_path.to_str().unwrap(), "-o", out_dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success());
        assert!(Command::new(amg_bin())
            .args(["pack", out_dir.to_str().unwrap(), "-o", repacked.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success());
        assert_eq!(
            fs::read(&repacked).unwrap(),
            raw,
            "{label} unsigned boot image must remain unsigned (0-diff)"
        );
    }
}


#[test]
fn frp_inspect_cli() {
    use sha2::{Digest, Sha256};
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("renamed.bin");
    let mut data = vec![0; 65536];
    data[32..40].copy_from_slice(&[0x19, 0x90, 0x18, 0x73, 0, 0, 0, 6]);
    data[40..46].copy_from_slice(b"hidden");
    let digest = Sha256::digest(&data);
    data[..32].copy_from_slice(&digest);
    fs::write(&path, data).unwrap();
    for json in [false, true] {
        let mut cmd = Command::new(amg_bin());
        cmd.arg("inspect").arg(&path);
        if json {
            cmd.arg("--json");
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("hidden"));
        if json {
            let info: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(info["digest_valid"], true);
            assert_eq!(info["data_size"], 6);
            assert_eq!(info["endian"], "big");
            assert_eq!(info["secret_magic_present"], false);
            assert!(info.get("segments").is_none());
            assert!(info.get("source_name").is_none());
            let out = tmp.path().join("frp_out");
            let unpack = Command::new(amg_bin())
                .arg("unpack").arg(&path).arg("-o").arg(&out).output().unwrap();
            assert!(unpack.status.success(), "{unpack:?}");
            let manifest: serde_json::Value =
                serde_json::from_slice(&fs::read(out.join("amg.json")).unwrap()).unwrap();
            assert_eq!(manifest["source_name"], "renamed");
            assert_eq!(manifest["segments"][2]["value"], info["data_size"]);
            assert_eq!(manifest["digest_valid"], info["digest_valid"]);
            assert_eq!(fs::read(out.join("frp_data.bin")).unwrap(), b"hidden");
            assert!(!out.join("frp.bin").exists());
            let pack = Command::new(amg_bin()).arg("pack").arg(&out).output().unwrap();
            assert!(pack.status.success(), "{pack:?}");
            assert_eq!(
                fs::read(out.join("renamed.repacked.img")).unwrap(),
                fs::read(&path).unwrap()
            );
        } else {
            assert!(text.contains("SHA-256 Digest:     valid"));
            assert!(text.contains("FRP Data Size:      6 bytes"));
            assert!(text.contains("Secret Magic:       absent"));
            assert!(text.contains("OEM Unlock Allowed: false"));
        }
    }
}

#[test]
fn e2e_pack_rejects_avb_partition_overflow_without_output_file() {
    let tmp = TempDir::new().unwrap();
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
        kernel: vec![0xAAu8; 4096],
        ramdisk: Vec::new(),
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
    let avb_cfg = AvbFooterConfig {
        partition_name: "boot".to_string(),
        partition_size: 131_072,
        required_libavb_version_major: 1,
        required_libavb_version_minor: 4,
        algorithm: AvbAlgorithmType::MlDsa65,
        hash_algorithm: "sha256".to_string(),
        salt_hex: "01020304".to_string(),
        rollback_index: 0,
        rollback_index_location: 0,
        flags: 0,
        hash_flags: 0,
        release_string: Some("avbtool 1.3.0".to_string()),
        props: Vec::new(),
        raw_extra_descriptors_hex: Vec::new(),
        original: None,
    };
    let signed_boot = append_hash_footer(&raw_boot, &avb_cfg, None).unwrap();
    let boot_path = tmp.path().join("boot.img");
    fs::write(&boot_path, &signed_boot).unwrap();

    let work_dir = tmp.path().join("unpacked");
    let unpack = Command::new(amg_bin())
        .args(["unpack", boot_path.to_str().unwrap(), "-o", work_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(unpack.status.success(), "{unpack:?}");

    // Enlarge kernel so raw boot payload becomes 4096 (header) + 122880 (kernel) = 126976 bytes,
    // leaving only 4096 bytes for a 5760-byte ML-DSA-65 VBMeta + 64-byte Footer.
    fs::write(work_dir.join("kernel"), vec![0xBBu8; 122_880]).unwrap();

    let out_img = tmp.path().join("boot_overflow.img");
    let pack = Command::new(amg_bin())
        .args(["pack", work_dir.to_str().unwrap(), "-o", out_img.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!pack.status.success(), "pack unexpectedly succeeded");
    let stderr = String::from_utf8_lossy(&pack.stderr);
    assert!(stderr.contains("131072"), "stderr: {stderr}");
    assert!(stderr.contains("135168"), "stderr: {stderr}");
    assert!(stderr.contains("4096"), "stderr: {stderr}");
    assert!(
        !out_img.exists(),
        "overflow pack must not leave behind an output image"
    );
}
