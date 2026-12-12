# ![Android Boot Image Editor (amg)](assets/readme-title.svg)

> [!IMPORTANT]
> **🚀 Next-Gen Rewrite Coming Soon: `amg` (Rust Preview)**
>
> We are rewriting `Android_boot_image_editor` in Rust as **`amg`** — a **single static binary with zero external dependencies** (no JDK, no Gradle, no Python, no `lz4`/`avbtool`/`simg2img` needed). Once stabilized, this repository will transition to `amg` as the primary tool.
>
> **Try the preview right now (Linux / macOS / Windows):**
> ```bash
> # install globally
> npm install -g @cfig/amg
> amg inspect boot.img
> amg unpack boot.img && amg pack
> ```
> Feedback and bug reports are welcome in [Issues](https://github.com/cfig/Android_boot_image_editor/issues)! The existing Gradle workflow is available on the [master branch](https://github.com/cfig/Android_boot_image_editor/tree/master).

## Build and test from source

With Rust and Cargo installed, run these commands from the repository root.

```sh
cargo test --locked
cargo build --release --locked
./target/release/amg --version
```
