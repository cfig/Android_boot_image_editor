# ![Android Boot Image Editor (amg)](assets/readme-title.svg)

[![CI](https://github.com/cfig/Android_boot_image_editor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cfig/Android_boot_image_editor/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40cfig%2Famg?style=flat-square)](https://www.npmjs.com/package/@cfig/amg)
[![PyPI](https://img.shields.io/pypi/v/amg-cli?style=flat-square)](https://pypi.org/project/amg-cli/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=flat-square)](https://www.apache.org/licenses/LICENSE-2.0.html)

A fast, zero-dependency CLI for reverse engineering Android ROM images.

> [!IMPORTANT]
> **Migrated from Gradle to `amg`**
>
> `Android_boot_image_editor` has transitioned to **`amg`**, a ground-up Rust rewrite — single static binary, zero external dependencies.
>
> | Legacy Gradle | New `amg` |
> |---|---|
> | `./gradlew unpack` | `amg unpack boot.img` |
> | `./gradlew pack` | `amg pack` |
>
> Need the legacy Gradle workflow? Switch to the [`master` branch](https://github.com/cfig/Android_boot_image_editor/tree/master) or historical Releases.

![amg demo](assets/demo.gif)

## Installation (No Admin Required)

**npm (Linux / macOS / Windows):**
```bash
npm install -g @cfig/amg
```

**PyPI (`pip`):**
```bash
pip install amg-cli
```

**AI Agent Skill (Claude Code / Codex / Antigravity):**
```bash
npx skills add cfig/Android_boot_image_editor
```

## Quick Start

```bash
# Inspect any Android image or OTA package (add --json for scripts)
amg inspect boot.img
amg inspect vendor_boot.img --json
amg inspect dtbo.img
amg inspect super.img
amg inspect ota.zip

# Unpack into ./out
amg unpack boot.img
amg unpack ota.zip -p boot,init_boot      # extract only selected partitions

# Edit ./out/* or ./out/amg.json, then repack (auto AVB 2.0 / VB 1.0 / OTA v2 signing)
amg pack
amg pack --key /path/to/rsa4096.pem
# -> ./out/<name>.repacked.img (or .dtb / .bin)

# Verify AVB signatures / hashes / hashtrees
amg avb verify out/boot.repacked.img

# Disable AVB verification in vbmeta.img (flags = 2)
amg avb disable-verity vbmeta.img -o vbmeta_disabled.img

# Generate shell completions
amg completions bash > ~/.local/share/bash-completion/completions/amg
amg completions zsh > ~/.oh-my-zsh/completions/_amg   # Oh My Zsh
```

## Supported Formats

`amg` supports `inspect`, `unpack`, and `pack` across common Android firmware formats, including:

- **Boot & Ramdisk**: `boot.img` / `recovery.img` (v0–v4, GKI 2.0), `init_boot.img`, `vendor_boot.img` / `vendor_kernel_boot.img`, and standalone `ramdisk.img` (CPIO + `gzip`/`lz4`/`lz4_legacy`/`xz`/`zstd`/`bzip2`).
- **Verified Boot**: `vbmeta.img` / `vbmeta_*.img`, AVB 2.0 (RSA-2048/4096/8192 & ML-DSA-65/87, Hash & dm-verity Hashtree), and Verified Boot 1.0.
- **Device Tree**: `dtbo.img` and single/multi-`.dtb` with built-in pure-Rust FDT→DTS decompilation.
- **OTA & System**: full OTA `payload.bin` / `ota.zip`, Android Sparse images (`system`/`vendor`/`super`), `misc.img` (BCB), and `frp.img`.

Run `amg --help` (or `amg --help-all`) for the latest commands and options.

## Key Features

- **Zero external CLI dependencies**: built-in compression, lossless CPIO `newc` codec, pure-Rust FDT→DTS decompiler, AVB 2.0 / VB 1.0 signing & verification, and streaming ZIP/Protobuf/Sparse engines.
- **0-byte-diff repacking**: preserves CPIO metadata/order, AVB descriptor order, GKI 2.0 signatures, and DTBO deduplication so unmodified repacks match original binaries byte-for-byte with matching keys.
- **Lossless rootfs editing without root**: preserves POSIX permissions, `uid`/`gid`, symlinks, and device nodes via `out/amg.json`.
- **Timezone-aware CLI help**: outputs Simplified Chinese `--help` automatically on Mainland China UTC+8 machines, and English everywhere else.

## License

Apache-2.0
