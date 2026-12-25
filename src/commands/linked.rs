//! Link exactly one partition to a verified standalone vbmeta in the workspace.
use super::*;
use crate::format::avb::{
    compute_hash, update_linked_chain_pubkey, update_linked_hash, AvbFooter, LinkedSignOutcome,
    LinkedVbmeta, AVB_FOOTER_SIZE,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

fn err(s: impl Into<String>) -> AmgError {
    AmgError::Avb(s.into())
}
fn sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
fn supported(kind: Option<ImageKind>) -> bool {
    matches!(
        kind,
        Some(ImageKind::Boot | ImageKind::InitBoot | ImageKind::VendorBoot | ImageKind::Dtbo)
    )
}

fn guard_path(output: &Path, path: &Path) -> Result<()> {
    if output.exists() && path.canonicalize()?.starts_with(output.canonicalize()?) {
        return Err(AmgError::InvalidArgument(format!(
            "unpack would delete input {}",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn guard_inputs(args: &UnpackArgs) -> Result<()> {
    guard_path(&args.output, &args.image)?;
    if args.vbmeta.is_some() {
        let mut header = [0; 64];
        fs::File::open(&args.image)?.read_exact(&mut header)?;
        if !supported(detect_image_kind_with_path(&header, None)) {
            return Err(err("--vbmeta requires a boot, vendor boot or dtbo image"));
        }
    }
    Ok(())
}

fn descriptor(vb: &VbmetaImage, name: &str) -> Result<(usize, &'static str)> {
    let mut found = None;
    for (i, d) in vb.descriptors.iter().enumerate() {
        let kind = match d {
            AvbDescriptor::Hash(h) if h.partition_name == name => "hash",
            AvbDescriptor::ChainPartition(c) if c.partition_name == name => "chain_partition",
            AvbDescriptor::Hashtree(h) if h.partition_name == name => {
                return Err(err(format!("unsupported Hashtree descriptor for {name}")))
            }
            _ => continue,
        };
        if found.replace((i, kind)).is_some() {
            return Err(err(format!("ambiguous descriptors for {name}")));
        }
    }
    found.ok_or_else(|| err(format!("no matching descriptor for {name}")))
}

fn check_hash(desc: &AvbDescriptor, payload: &[u8]) -> Result<()> {
    let AvbDescriptor::Hash(h) = desc else {
        return Err(err("expected a Hash descriptor"));
    };
    if h.image_size != payload.len() as u64
        || h.digest != compute_hash(&h.hash_algorithm, &h.salt, payload)?
    {
        return Err(err(format!(
            "{} payload size or digest mismatch",
            h.partition_name
        )));
    }
    Ok(())
}

fn embedded(data: &[u8]) -> Result<Option<(AvbFooter, VbmetaImage)>> {
    let Some(f) = AvbFooter::parse_from_image(data).transpose()? else {
        return Ok(None);
    };
    if f.original_image_size > f.vbmeta_offset {
        return Err(err("overlapping footer payload and vbmeta"));
    }
    let range = f.vbmeta_offset as usize..(f.vbmeta_offset + f.vbmeta_size) as usize;
    let vb = VbmetaImage::parse(&data[range])?;
    Ok(Some((f, vb)))
}

// Require a positive match, not just the absence of errors for skipped descriptors.
fn verify(vb: &VbmetaImage, name: &str, image: &[u8]) -> Result<(usize, &'static str)> {
    if vb.algorithm != AvbAlgorithmType::None && vb.signature_valid != Some(true) {
        return Err(err("top-level vbmeta signature verification failed"));
    }
    let (index, kind) = descriptor(vb, name)?;
    let target = &vb.descriptors[index];
    let mut payload = image;
    if let Some((f, inner)) = embedded(image)? {
        payload = &image[..f.original_image_size as usize];
        if inner.algorithm != AvbAlgorithmType::None && inner.signature_valid != Some(true) {
            return Err(err("partition vbmeta signature verification failed"));
        }
        let (i, _) = descriptor(&inner, name)?;
        check_hash(&inner.descriptors[i], payload)?;
        if let AvbDescriptor::ChainPartition(c) = target {
            if inner.signature_valid != Some(true) || inner.public_key != c.public_key {
                return Err(err(format!("chain key or signature mismatch for {name}")));
            }
        }
    } else if kind == "chain_partition" {
        return Err(err(format!(
            "{name} has no signed footer for chain verification"
        )));
    }
    if kind == "hash" {
        check_hash(target, payload)?;
    }
    Ok((index, kind))
}

pub(super) struct Pending {
    source: PathBuf,
    bytes: Vec<u8>,
    vb: VbmetaImage,
    link: LinkedVbmeta,
}

pub(super) fn discover(
    args: &UnpackArgs,
    kind: Option<ImageKind>,
    image: &[u8],
) -> Result<Option<Pending>> {
    if args.no_vbmeta || !supported(kind) {
        return Ok(None);
    }
    let path = args
        .vbmeta
        .clone()
        .unwrap_or_else(|| args.image.with_file_name("vbmeta.img"));
    if args.vbmeta.is_none() && !path.try_exists()? {
        return Ok(None);
    }
    guard_path(&args.output, &path)?;
    let bytes = fs::read(&path).map_err(|e| err(format!("cannot read {}: {e}", path.display())))?;
    let vb =
        VbmetaImage::parse(&bytes).map_err(|e| err(format!("invalid {}: {e}", path.display())))?;
    if vb.required_libavb_version_major == 0
        || vb
            .descriptors
            .iter()
            .any(|d| matches!(d, AvbDescriptor::Unknown { tag: 0..=4, .. }))
    {
        return Err(err(format!(
            "malformed vbmeta header or descriptor in {}",
            path.display()
        )));
    }
    let name = infer_partition_name_from_avb_footer(image)
        .unwrap_or_else(|| crate::adb::infer_partition_name(&args.image, image));
    let (index, kind) = match verify(&vb, &name, image) {
        Ok(v) => v,
        Err(e) if args.vbmeta.is_none() => {
            warn!(
                "{}: {e}; unpacking {} independently",
                path.display(),
                args.image.display()
            );
            return Ok(None);
        }
        Err(e) => return Err(err(format!("{}: {e}", path.display()))),
    };
    if vb.algorithm == AvbAlgorithmType::None {
        warn!(
            "{} is unsigned; only descriptor consistency was checked",
            path.display()
        );
    }
    let link = LinkedVbmeta {
        partition_name: name,
        descriptor_index: index,
        descriptor_type: kind.into(),
        vbmeta_sha256: sha(&bytes),
        image_sha256: sha(image),
        baseline_sha256: String::new(),
    };
    Ok(Some(Pending {
        source: path,
        bytes,
        vb,
        link,
    }))
}

pub(super) fn association(m: &AmgManifest) -> Option<&LinkedVbmeta> {
    match m {
        AmgManifest::Boot(b) | AmgManifest::InitBoot(b) => b.linked_vbmeta.as_ref(),
        AmgManifest::VendorBoot(v) => v.linked_vbmeta.as_ref(),
        AmgManifest::Dtbo(d) => d.linked_vbmeta.as_ref(),
        _ => None,
    }
}

// Rebuild the unsigned payload at both ends. Its baseline may differ from the
// original bytes due to compression or discarded padding. No-op packs use the snapshot.
fn payload(dir: &Path, m: &AmgManifest) -> Result<Vec<u8>> {
    match m {
        AmgManifest::Boot(b) | AmgManifest::InitBoot(b) => {
            if b.htc_wrapper.is_some() || b.vb1.is_some() {
                return Err(err("legacy wrapped or VB1 boot images cannot be linked"));
            }
            let mut raw = BootImage::pack_from(dir, b)?.to_bytes()?;
            append_samsung_trailer_if_present(&mut raw, dir, b.samsung_trailer.as_ref())?;
            Ok(raw)
        }
        AmgManifest::VendorBoot(v) => {
            let mut raw = VendorBootImage::pack_from(dir, v)?.to_bytes()?;
            append_samsung_trailer_if_present(&mut raw, dir, v.samsung_trailer.as_ref())?;
            Ok(raw)
        }
        AmgManifest::Dtbo(d) => DtboImage::pack_from(dir, d),
        _ => Err(err("unsupported linked image")),
    }
}

pub(super) fn save(
    pending: Option<Pending>,
    mut manifest: AmgManifest,
    dir: &Path,
    data: &[u8],
) -> Result<()> {
    if let Some(Pending {
        source,
        bytes,
        vb,
        mut link,
    }) = pending
    {
        link.baseline_sha256 = sha(&payload(dir, &manifest)?);
        let sub = dir.join("vbmeta");
        fs::create_dir(&sub)?;
        AmgManifest::Vbmeta(vb.to_manifest("vbmeta")?).save(&sub)?;
        fs::write(sub.join("original.bin"), bytes)?;
        fs::write(sub.join("partition.bin"), data)?;
        info!(
            "Linked vbmeta {} ({}, {}) -> {}",
            source.display(),
            link.partition_name,
            link.descriptor_type,
            sub.display()
        );
        match &mut manifest {
            AmgManifest::Boot(b) | AmgManifest::InitBoot(b) => b.linked_vbmeta = Some(link),
            AmgManifest::VendorBoot(v) => v.linked_vbmeta = Some(link),
            AmgManifest::Dtbo(d) => d.linked_vbmeta = Some(link),
            _ => return Err(err("unsupported linked image")),
        }
    }
    manifest.save(dir)
}

fn log_linked_sign_outcome(target: &str, outcome: &LinkedSignOutcome) {
    match outcome {
        LinkedSignOutcome::Unsigned => {}
        LinkedSignOutcome::MatchedOriginal {
            algorithm,
            key_label,
        } => {
            info!("Re-signed {target} ({algorithm}) with matching original key ({key_label})");
        }
        LinkedSignOutcome::KeyChanged {
            algorithm,
            original_label,
            new_label,
            fallback_testkey,
        } => {
            if *fallback_testkey {
                warn!(
                    "No private key for {target} ({algorithm}); fell back to built-in AOSP test key ({original_label} -> {new_label})"
                );
            } else {
                warn!(
                    "Re-signed {target} ({algorithm}) with supplied key (key changed: {original_label} -> {new_label})"
                );
            }
        }
    }
}

fn sign_boot_if_needed(
    dir: &Path,
    m: &AmgManifest,
    raw: &mut Vec<u8>,
    key: Option<&Path>,
) -> Result<()> {
    let (AmgManifest::Boot(b) | AmgManifest::InitBoot(b)) = m else {
        return Ok(());
    };
    if !b.has_boot_signature && !b.has_gki_signature {
        return Ok(());
    }
    let mut image = BootImage::pack_from(dir, b)?;
    let blobs = |img: &BootImage| {
        parse_gki_signature_blobs(if img.boot_signature.is_empty() {
            &img.gki_signature
        } else {
            &img.boot_signature
        })
    };
    let old = blobs(&image);
    if image.resign_v4_signatures(key)? {
        let new = blobs(&image);
        if new.len() != old.len()
            || old
                .iter()
                .zip(&new)
                .any(|(a, b)| a.algorithm != b.algorithm || b.signature_valid != Some(true))
        {
            return Err(err("failed to re-sign GKI boot_signature"));
        }
        let all_matched = old
            .iter()
            .zip(&new)
            .all(|(a, b)| a.public_key == b.public_key);
        if all_matched {
            info!("Re-signed GKI boot_signature with matching original key");
        } else if key.is_none() {
            warn!("No private key for GKI boot_signature; fell back to built-in AOSP test key");
        } else {
            warn!("Re-signed GKI boot_signature with supplied key (signing key changed)");
        }
        let mut signed = image.to_bytes()?;
        append_samsung_trailer_if_present(&mut signed, dir, b.samsung_trailer.as_ref())?;
        *raw = signed;
    }
    Ok(())
}

fn rebuild_image(
    mut original: Vec<u8>,
    raw: &[u8],
    name: &str,
    key: Option<&Path>,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let Some((mut f, inner)) = embedded(&original)? else {
        return Ok((raw.to_vec(), None));
    };
    let (i, _) = descriptor(&inner, name)?;
    let old = f.vbmeta_offset as usize;
    let size = f.vbmeta_size as usize;
    let mut block = original[old..old + size].to_vec();
    let outcome = update_linked_hash(&mut block, i, raw, key)?;
    log_linked_sign_outcome(name, &outcome);
    let new_pk = VbmetaImage::parse(&block)?.public_key;
    let start = if raw.len() == f.original_image_size as usize {
        old
    } else {
        raw.len().next_multiple_of(4096)
    };
    let footer_pos = original.len() - AVB_FOOTER_SIZE;
    if start + size > footer_pos {
        return Err(err("edited payload exceeds original partition capacity"));
    }
    original[..old + size].fill(0);
    original[..raw.len()].copy_from_slice(raw);
    original[start..start + size].copy_from_slice(&block);
    f.original_image_size = raw.len() as u64;
    f.vbmeta_offset = start as u64;
    original[footer_pos..].copy_from_slice(&f.to_bytes());
    Ok((original, Some(new_pk)))
}

fn write_pair(path: &Path, image: &[u8], root: &[u8]) -> Result<()> {
    let companion = path.with_file_name("vbmeta.repacked.img");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Exclusive creation also protects symlink targets and user-selected original files.
    let create = |p: &Path| {
        fs::File::options()
            .write(true)
            .create_new(true)
            .open(p)
            .map_err(|e| err(format!("cannot create {}: {e}", p.display())))
    };
    let write = |mut file: fs::File, bytes: &[u8]| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    };
    let first = create(path)?;
    let result = (|| {
        let second = create(&companion)?;
        let result = write(first, image).and_then(|_| write(second, root));
        if result.is_err() {
            let _ = fs::remove_file(&companion);
        }
        result
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result?;
    info!(
        "Packed and verified {} + {}",
        path.display(),
        companion.display()
    );
    Ok(())
}

pub(super) fn pack(
    dir: &Path,
    m: &AmgManifest,
    link: &LinkedVbmeta,
    out: &Path,
    key: Option<&Path>,
    vbmeta_key: Option<&Path>,
) -> Result<()> {
    let sub = dir.join("vbmeta");
    let snapshot = |file: &str| {
        let path = sub.join(file);
        fs::read(&path).map_err(|e| {
            err(format!(
                "cannot read linked snapshot {}: {e}",
                path.display()
            ))
        })
    };
    let mut root = snapshot("original.bin")?;
    let mut image = snapshot("partition.bin")?;
    if sha(&root) != link.vbmeta_sha256 || sha(&image) != link.image_sha256 {
        return Err(err("linked workspace snapshot checksum mismatch"));
    }
    let vb = VbmetaImage::parse(&root)?;
    if AmgManifest::load(&sub)? != AmgManifest::Vbmeta(vb.to_manifest("vbmeta")?) {
        return Err(err(
            "linked vbmeta manifest was edited; use standalone vbmeta packing for manual changes",
        ));
    }
    let name = &link.partition_name;
    let (i, kind) = verify(&vb, name, &image)?;
    if i != link.descriptor_index || kind != link.descriptor_type {
        return Err(err("inconsistent linked descriptor"));
    }
    let config = match m {
        AmgManifest::Boot(b) | AmgManifest::InitBoot(b) => &b.avb,
        AmgManifest::VendorBoot(v) => &v.avb,
        AmgManifest::Dtbo(d) => &d.avb,
        _ => return Err(err("unsupported linked image")),
    };
    if &extract_avb_footer_config(&image)? != config {
        return Err(err("linked packing requires unchanged AVB settings"));
    }
    let mut raw = payload(dir, m)?;
    if sha(&raw) != link.baseline_sha256 {
        sign_boot_if_needed(dir, m, &mut raw, key)?;
        let (rebuilt_image, new_child_pk) = rebuild_image(image, &raw, name, key)?;
        image = rebuilt_image;
        if kind == "hash" {
            let outcome = update_linked_hash(&mut root, i, &raw, vbmeta_key.or(key))?;
            log_linked_sign_outcome("vbmeta", &outcome);
        } else if kind == "chain_partition" {
            if let Some(child_pk) = new_child_pk {
                let outcome =
                    update_linked_chain_pubkey(&mut root, i, &child_pk, vbmeta_key.or(key))?;
                log_linked_sign_outcome("vbmeta", &outcome);
            }
        }
    }
    let rebuilt = VbmetaImage::parse(&root)?;
    verify(&rebuilt, name, &image)?;
    write_pair(out, &image, &root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::avb::AvbHashDescriptor;

    #[test]
    fn hash_checks_both_size_and_digest() {
        let mut h = AvbHashDescriptor {
            image_size: 3,
            partition_name: "boot".into(),
            hash_algorithm: "sha256".into(),
            salt: vec![42],
            digest: compute_hash("sha256", &[42], b"abc").unwrap(),
            flags: 0,
        };
        assert!(check_hash(&AvbDescriptor::Hash(h.clone()), b"abc").is_ok());
        assert!(check_hash(&AvbDescriptor::Hash(h.clone()), b"xyz").is_err());
        h.image_size = 2;
        assert!(check_hash(&AvbDescriptor::Hash(h), b"abc").is_err());
    }

    #[test]
    fn protect_input_inside_output_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vbmeta.img");
        fs::write(&path, b"original").unwrap();
        assert!(guard_path(tmp.path(), &path).is_err());
    }
}
