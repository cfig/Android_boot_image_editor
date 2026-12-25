use android_boot_image_editor::format::avb::*;
use android_boot_image_editor::format::vendor_boot::VendorBootImage;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::TempDir;

#[allow(dead_code)]
#[path = "../src/format/avb_keys.rs"]
mod keys;

fn cli(dir: &Path, args: &[&str], success: bool) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_amg"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.success(), success, "{args:?}: {output:?}");
    output
}

const UNPACK: &[&str] = &["unpack", "../vendor_kernel_boot.img"];

fn fixture(chain: bool) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("work")).unwrap();
    fs::write(dir.join("key.pem"), keys::DEFAULT_TESTKEY_RSA2048_PEM).unwrap();
    fs::write(dir.join("other.pem"), keys::DEFAULT_TESTKEY_RSA4096_PEM).unwrap();
    let raw = VendorBootImage {
        header_version: 4,
        page_size: 4096,
        kernel_addr: 0,
        ramdisk_addr: 0,
        tags_addr: 0,
        dtb_addr: 0,
        name: "test".into(),
        cmdline: "original".into(),
        ramdisks: vec![],
        has_ramdisk_table: true,
        dtb: vec![],
        bootconfig: b"example=1\n".to_vec(),
        original_size: 0,
    }
    .to_bytes()
    .unwrap();
    let name = "vendor_kernel_boot";
    let image = append_hash_footer(
        &raw,
        &AvbFooterConfig {
            partition_name: name.into(),
            partition_size: 65536,
            required_libavb_version_major: 1,
            required_libavb_version_minor: 0,
            algorithm: if chain {
                AvbAlgorithmType::Sha256Rsa2048
            } else {
                AvbAlgorithmType::None
            },
            hash_algorithm: "sha256".into(),
            salt_hex: "01020304".into(),
            rollback_index: 7,
            rollback_index_location: 0,
            flags: 0,
            hash_flags: 0,
            release_string: Some("avbtool 1.2.0".into()),
            props: Default::default(),
            raw_extra_descriptors_hex: Vec::new(),
            original: None,
        },
        None,
    )
    .unwrap();
    fs::write(dir.join("vendor_kernel_boot.img"), &image).unwrap();
    let target = if chain {
        AvbDescriptor::ChainPartition(AvbChainPartitionDescriptor {
            partition_name: name.into(),
            rollback_index_location: 5,
            public_key: extract_public_key_from_bytes(&image).unwrap(),
            flags: 0,
        })
    } else {
        AvbDescriptor::Hash(AvbHashDescriptor {
            partition_name: name.into(),
            image_size: raw.len() as u64,
            hash_algorithm: "sha256".into(),
            salt: vec![8],
            digest: compute_hash("sha256", &[8], &raw).unwrap(),
            flags: 1,
        })
    };
    let mut root = VbmetaImage {
        required_libavb_version_major: 1,
        required_libavb_version_minor: 0,
        algorithm: AvbAlgorithmType::Sha256Rsa2048,
        rollback_index: 21,
        flags: 1,
        rollback_index_location: 3,
        release_string: "test".into(),
        descriptors: vec![
            AvbDescriptor::Property {
                key: "prop".into(),
                value: "keep".into(),
                raw: encode_property_descriptor("prop", "keep").unwrap(),
            },
            target,
        ],
        public_key: vec![],
        public_key_metadata: vec![1, 2],
        hash: vec![],
        signature: vec![],
        signature_valid: None,
        original_size: 0,
    }
    .build_and_sign(None)
    .unwrap();
    root.resize(8192, 0xa5);
    fs::write(dir.join("vbmeta.img"), root).unwrap();
    tmp
}

#[test]
fn hash_updates_offline_and_preserves_other_descriptors() {
    let tmp = fixture(false);
    let dir = tmp.path();
    let work = dir.join("work");
    cli(&work, UNPACK, true);
    let out = work.join("out");
    let orig = fs::read(dir.join("vbmeta.img")).unwrap();
    let partition = fs::read(dir.join("vendor_kernel_boot.img")).unwrap();
    fs::remove_file(dir.join("vendor_kernel_boot.img")).unwrap();
    fs::write(dir.join("vbmeta.img"), b"no external discovery").unwrap();
    cli(&work, &["pack", "-o", "initial/main.img"], true);
    assert_eq!(fs::read(work.join("initial/main.img")).unwrap(), partition);
    assert_eq!(
        fs::read(work.join("initial/vbmeta.repacked.img")).unwrap(),
        orig
    );
    fs::write(out.join("bootconfig"), b"example=2\n").unwrap();
    // Missing --key falls back to built-in AOSP test key (which matches this fixture's key).
    let fb = cli(&work, &["pack", "-o", "fallback/vkb.img"], true);
    let fb_out = String::from_utf8_lossy(&fb.stdout);
    assert!(
        fb_out.contains("with matching original key"),
        "stdout: {fb_out}"
    );
    cli(
        &work,
        &[
            "avb",
            "verify",
            "fallback/vbmeta.repacked.img",
            "--image",
            "vendor_kernel_boot=fallback/vkb.img",
        ],
        true,
    );
    // Incompatible algorithm/key-size (RSA-4096 for RSA-2048 vbmeta) still fails cleanly.
    cli(&work, &["pack", "--key", "../other.pem"], false);
    assert!(!out.join("vendor_kernel_boot.repacked.img").exists());
    assert!(!out.join("vbmeta.repacked.img").exists());
    let matched = cli(&work, &["pack", "--key", "../key.pem"], true);
    assert!(
        String::from_utf8_lossy(&matched.stdout).contains("with matching original key"),
        "stdout: {}",
        String::from_utf8_lossy(&matched.stdout)
    );
    let updated = fs::read(out.join("vbmeta.repacked.img")).unwrap();
    let before = VbmetaImage::parse(&orig).unwrap();
    let after = VbmetaImage::parse(&updated).unwrap();
    assert_eq!(before.algorithm, after.algorithm);
    assert_eq!(before.rollback_index, after.rollback_index);
    assert_eq!(
        before.rollback_index_location,
        after.rollback_index_location
    );
    assert_eq!(before.flags, after.flags);
    assert_eq!(before.public_key_metadata, after.public_key_metadata);
    assert_eq!(before.descriptors[0], after.descriptors[0]);
    assert_ne!(before.descriptors[1], after.descriptors[1]);
    assert_eq!(after.signature_valid, Some(true));
    assert_eq!(&updated[4096..], &orig[4096..]);
    cli(
        &work,
        &[
            "avb",
            "verify",
            "out/vbmeta.repacked.img",
            "--image",
            "vendor_kernel_boot=out/vendor_kernel_boot.repacked.img",
        ],
        true,
    );
    cli(&work, &["pack", "--key", "../key.pem"], false);
    assert_eq!(fs::read(out.join("vbmeta.repacked.img")).unwrap(), updated);
}

#[test]
fn explicit_chain_changed_partition_reuses_root() {
    let tmp = fixture(true);
    let dir = tmp.path();
    let work = dir.join("work");
    fs::rename(dir.join("vbmeta.img"), dir.join("custom.img")).unwrap();
    cli(
        &work,
        &[
            "unpack",
            "../vendor_kernel_boot.img",
            "--vbmeta",
            "../custom.img",
        ],
        true,
    );
    fs::write(work.join("out/bootconfig"), b"new\n").unwrap();
    // Missing --key falls back to built-in AOSP test key (matches this fixture's key).
    let fb = cli(&work, &["pack", "-o", "fallback/vkb.img"], true);
    assert!(
        String::from_utf8_lossy(&fb.stdout).contains("with matching original key"),
        "stdout: {}",
        String::from_utf8_lossy(&fb.stdout)
    );
    cli(
        &work,
        &[
            "avb",
            "verify",
            "fallback/vbmeta.repacked.img",
            "--image",
            "vendor_kernel_boot=fallback/vkb.img",
        ],
        true,
    );
    // Matching --key re-signs child with original key and reuses root vbmeta unchanged.
    let matched = cli(&work, &["pack", "--key", "../key.pem"], true);
    assert!(
        String::from_utf8_lossy(&matched.stdout).contains("with matching original key"),
        "stdout: {}",
        String::from_utf8_lossy(&matched.stdout)
    );
    assert_eq!(
        fs::read(work.join("out/vbmeta.repacked.img")).unwrap(),
        fs::read(dir.join("custom.img")).unwrap()
    );
    cli(
        &work,
        &[
            "avb",
            "verify",
            "out/vbmeta.repacked.img",
            "--image",
            "vendor_kernel_boot=out/vendor_kernel_boot.repacked.img",
        ],
        true,
    );
}

#[test]
fn discovery_errors_and_opt_out() {
    let tmp = fixture(false);
    let dir = tmp.path();
    let work = dir.join("work");
    let path = dir.join("vbmeta.img");
    let mut vb = VbmetaImage::parse(&fs::read(&path).unwrap()).unwrap();
    fs::write(&path, b"corrupt").unwrap();
    cli(&work, UNPACK, false);
    assert!(!work.join("out").exists());
    cli(
        &work,
        &["unpack", "../vendor_kernel_boot.img", "--no-vbmeta"],
        true,
    );
    assert!(!work.join("out/vbmeta").exists());
    if let AvbDescriptor::Hash(h) = &mut vb.descriptors[1] {
        h.digest[0] ^= 1;
    }
    fs::write(&path, vb.build_and_sign(None).unwrap()).unwrap();
    let result = cli(&work, UNPACK, true);
    assert!(String::from_utf8_lossy(&result.stdout).contains("digest mismatch"));
    assert!(!work.join("out/vbmeta").exists());
    vb.descriptors.pop();
    fs::write(&path, vb.build_and_sign(None).unwrap()).unwrap();
    let result = cli(&work, UNPACK, true);
    assert!(String::from_utf8_lossy(&result.stdout).contains("no matching descriptor"));
    cli(
        &work,
        &[
            "unpack",
            "../vendor_kernel_boot.img",
            "--vbmeta",
            "../vbmeta.img",
        ],
        false,
    );
    cli(
        &work,
        &[
            "unpack",
            "../vendor_kernel_boot.img",
            "--vbmeta",
            "../missing.img",
        ],
        false,
    );
}

#[test]
fn bad_signature_warns_or_fails_before_cleanup() {
    let tmp = fixture(false);
    let dir = tmp.path();
    let work = dir.join("work");
    let path = dir.join("vbmeta.img");
    let mut damaged = fs::read(&path).unwrap();
    damaged[256] ^= 1;
    fs::write(&path, damaged).unwrap();
    let output = cli(&work, UNPACK, true);
    assert!(String::from_utf8_lossy(&output.stdout).contains("signature verification failed"));
    assert!(!work.join("out/vbmeta").exists());
    fs::write(work.join("out/keep"), b"keep").unwrap();
    cli(
        &work,
        &[
            "unpack",
            "../vendor_kernel_boot.img",
            "--vbmeta",
            "../vbmeta.img",
        ],
        false,
    );
    fs::write(&path, b"corrupt").unwrap();
    cli(&work, UNPACK, false);
    assert!(work.join("out/keep").exists());
}

#[test]
fn protect_inputs_and_require_complete_workspace() {
    let tmp = fixture(false);
    let dir = tmp.path();
    let work = dir.join("work");
    let original = fs::read(dir.join("vendor_kernel_boot.img")).unwrap();
    cli(&work, UNPACK, true);
    cli(&work, &["pack", "-o", "../vendor_kernel_boot.img"], false);
    assert_eq!(
        fs::read(dir.join("vendor_kernel_boot.img")).unwrap(),
        original
    );
    fs::write(work.join("out/vbmeta.repacked.img"), b"keep").unwrap();
    cli(&work, &["pack"], false);
    assert_eq!(
        fs::read(work.join("out/vbmeta.repacked.img")).unwrap(),
        b"keep"
    );
    assert!(!work.join("out/vendor_kernel_boot.repacked.img").exists());
    fs::remove_file(work.join("out/vbmeta/original.bin")).unwrap();
    cli(&work, &["pack", "-o", "lost/main.img"], false);
    assert!(!work.join("lost/main.img").exists());
    cli(
        &work,
        &["pack", "--no-vbmeta", "-o", "single/main.img"],
        true,
    );
    assert!(!work.join("single/vbmeta.repacked.img").exists());
}

#[test]
fn separate_keys_resign_child_and_parent_after_size_change() {
    let tmp = fixture(false);
    let dir = tmp.path();
    let work = dir.join("work");
    let path = dir.join("vendor_kernel_boot.img");
    let old = fs::read(&path).unwrap();
    let raw = erase_avb_footer(&old).unwrap();
    let mut cfg = extract_avb_footer_config(&old).unwrap().unwrap();
    cfg.algorithm = AvbAlgorithmType::Sha512Rsa4096;
    let image = append_hash_footer(&raw, &cfg, Some(&dir.join("other.pem"))).unwrap();
    fs::write(&path, image).unwrap();
    cli(&work, UNPACK, true);
    fs::write(work.join("out/bootconfig"), vec![b'x'; 8192]).unwrap();
    cli(&work, &["pack", "--key", "../other.pem"], false);
    cli(
        &work,
        &[
            "pack",
            "--key",
            "../other.pem",
            "--vbmeta-key",
            "../key.pem",
        ],
        true,
    );
    let child = work.join("out/vendor_kernel_boot.repacked.img");
    let result = verify_avb_image(&child, Some(&dir.join("other.pem")), &[], false).unwrap();
    assert!(result.verified, "{:?}", result.errors);
    let result = verify_avb_image(
        &work.join("out/vbmeta.repacked.img"),
        Some(&dir.join("key.pem")),
        &[("vendor_kernel_boot".into(), child)],
        false,
    )
    .unwrap();
    assert!(result.verified, "{:?}", result.errors);
    assert_eq!(result.partitions.len(), 1);
}

#[test]
fn footerless_fallback_and_ambiguous_descriptor() {
    let tmp = fixture(false);
    let dir = tmp.path();
    let work = dir.join("work");
    let path = dir.join("vendor_kernel_boot.img");
    let raw = erase_avb_footer(&fs::read(&path).unwrap()).unwrap();
    fs::write(&path, &raw).unwrap();
    cli(&work, UNPACK, true);
    cli(&work, &["pack"], true);
    assert_eq!(
        fs::read(work.join("out/vendor_kernel_boot.repacked.img")).unwrap(),
        raw
    );
    let root = dir.join("vbmeta.img");
    let mut vb = VbmetaImage::parse(&fs::read(&root).unwrap()).unwrap();
    vb.descriptors.push(vb.descriptors[1].clone());
    fs::write(root, vb.build_and_sign(None).unwrap()).unwrap();
    let result = cli(&work, UNPACK, true);
    assert!(String::from_utf8_lossy(&result.stdout).contains("ambiguous descriptors"));
    assert!(!work.join("out/vbmeta").exists());
}

#[test]
fn fallback_to_testkey_warns_when_original_private_key_missing() {
    for chain in [false, true] {
        let tmp = fixture(chain);
        let dir = tmp.path();
        let work = dir.join("work");
        let vkb_path = dir.join("vendor_kernel_boot.img");
        let vb_path = dir.join("vbmeta.img");

        let raw = erase_avb_footer(&fs::read(&vkb_path).unwrap()).unwrap();
        let mut cfg = extract_avb_footer_config(&fs::read(&vkb_path).unwrap())
            .unwrap()
            .unwrap();
        let mut vb = VbmetaImage::parse(&fs::read(&vb_path).unwrap()).unwrap();

        // Generate a fresh RSA-2048 key simulating an OEM private key not built into amg.
        let oem_key_path = dir.join("oem_rsa2048.pem");
        let gen = Command::new("openssl")
            .args(["genrsa", "-out", oem_key_path.to_str().unwrap(), "2048"])
            .output()
            .unwrap();
        assert!(gen.status.success(), "{gen:?}");

        cfg.algorithm = if chain {
            AvbAlgorithmType::Sha256Rsa2048
        } else {
            AvbAlgorithmType::None
        };
        let signed_vkb = append_hash_footer(
            &raw,
            &cfg,
            if chain { Some(&oem_key_path) } else { None },
        )
        .unwrap();
        fs::write(&vkb_path, &signed_vkb).unwrap();

        vb.algorithm = AvbAlgorithmType::Sha256Rsa2048;
        if chain {
            let child_pk = android_boot_image_editor::format::avb::extract_public_key_from_bytes(
                &signed_vkb,
            )
            .unwrap();
            if let AvbDescriptor::ChainPartition(cp) = &mut vb.descriptors[1] {
                cp.public_key = child_pk;
            }
        }
        let signed_vb = vb.build_and_sign(Some(&oem_key_path)).unwrap();
        fs::write(&vb_path, &signed_vb).unwrap();

        cli(&work, UNPACK, true);
        fs::write(work.join("out/bootconfig"), b"edited=1\n").unwrap();

        // Pack without --key: must succeed using built-in AOSP testkey_rsa2048 with WARNING.
        let res = cli(&work, &["pack"], true);
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(
            stdout.contains("fell back to built-in AOSP test key"),
            "chain={chain}, stdout: {stdout}"
        );
        cli(
            &work,
            &[
                "avb",
                "verify",
                "out/vbmeta.repacked.img",
                "--image",
                "vendor_kernel_boot=out/vendor_kernel_boot.repacked.img",
            ],
            true,
        );
    }
}
