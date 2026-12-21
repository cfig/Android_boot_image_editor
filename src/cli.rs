use std::path::PathBuf;

use clap::{Arg, ArgAction, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand};
use clap_complete::Shell;

use crate::i18n::Lang;

/// Default working directory for unpack/pack operations.
pub const DEFAULT_OUT_DIR: &str = "./out";

const ABOUT_HEADER: &str = concat!(
    "Android Boot Image Editor (amg) v",
    env!("CARGO_PKG_VERSION"),
    " — by cfig"
);

const AFTER_HELP: &str = concat!(
    "Build:    ",
    env!("AMG_BUILD_TIME"),
    " (",
    env!("AMG_GIT_HASH"),
    ")\nHomepage: https://github.com/cfig/Android_boot_image_editor"
);

const VERSION_INFO: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("AMG_GIT_HASH"),
    ", built ",
    env!("AMG_BUILD_TIME"),
    ")"
);

#[derive(Debug, Parser)]
#[command(
    name = "amg",
    version = VERSION_INFO,
    long_version = VERSION_INFO,
    about = ABOUT_HEADER,
    long_about = ABOUT_HEADER,
    after_help = AFTER_HELP
)]
pub struct Cli {
    /// Enable verbose debug logging
    #[arg(short, long, global = true, conflicts_with = "quiet")]
    pub verbose: bool,

    /// Suppress non-essential output
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Inspect image metadata (header version, cmdline, sizes, AVB signature, etc.)
    Inspect(InspectArgs),

    /// Unpack an image into a directory (auto-detects boot/init_boot/vendor_boot/vbmeta/frp)
    Unpack(UnpackArgs),

    /// Repack an unpacked directory and re-sign according to original AVB settings
    Pack(PackArgs),

    /// Pull a partition image from a connected Android device via adb
    #[command(hide = true)]
    Pull(PullArgs),

    /// Flash an image to a connected Android device via adb or fastboot
    #[command(hide = true)]
    Flash(FlashArgs),

    /// AVB helper commands (disable verity, update vbmeta hash descriptors)
    #[command(hide = true)]
    Avb(AvbArgs),

    /// Generate shell completion scripts (bash/zsh/fish/powershell)
    Completions(CompletionsArgs),
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// Path to the Android image file
    pub image: PathBuf,

    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UnpackArgs {
    /// Skip discovery of vbmeta.img beside the input image
    #[arg(long, conflicts_with = "vbmeta")]
    pub no_vbmeta: bool,

    /// Require a verified link to this vbmeta image
    #[arg(long, value_name = "PATH")]
    pub vbmeta: Option<PathBuf>,

    /// Path to the Android image file (boot, init_boot, vendor_boot, vbmeta, dtbo, dtb, ramdisk, misc, frp, sparse, payload.bin, ota.zip)
    pub image: PathBuf,

    /// Output directory for unpacked contents
    #[arg(short, long, default_value = DEFAULT_OUT_DIR)]
    pub output: PathBuf,

    /// Extract only specific partition(s) from OTA payload.bin / ota.zip (comma-separated or repeatable)
    #[arg(short = 'p', long = "partition", value_delimiter = ',')]
    pub partitions: Vec<String>,

    /// Replace an existing non-empty output directory even if it does not contain a valid amg.json
    #[arg(short, long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct PackArgs {
    /// Pack only the main image without updating its linked vbmeta
    #[arg(long, conflicts_with = "vbmeta_key")]
    pub no_vbmeta: bool,

    /// Private key for linked vbmeta (defaults to --key)
    #[arg(long, value_name = "PATH")]
    pub vbmeta_key: Option<PathBuf>,

    /// Directory containing amg.json and unpacked artifacts
    #[arg(default_value = DEFAULT_OUT_DIR)]
    pub dir: PathBuf,

    /// Output path for the repacked image (defaults to <dir>/<name>.repacked.img)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Path to a custom PEM/PK8 private key for AVB/VB1 signing
    #[arg(long)]
    pub key: Option<PathBuf>,

    /// Updated partition image(s) to refresh descriptors when packing vbmeta.img
    #[arg(long = "image", value_name = "PATH")]
    pub images: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AvbArgs {
    #[command(subcommand)]
    pub command: AvbCommands,
}

#[derive(Debug, Subcommand)]
pub enum AvbCommands {
    /// Verify AVB 2.0 signature, footer hash digest, and optional chained/partition images
    Verify(AvbVerifyArgs),

    /// Disable AVB verification and dm-verity (sets vbmeta flags = 2)
    DisableVerity(DisableVerityArgs),

    /// Extract AOSP AVB public key binary (.avbpubkey) from a PEM key, vbmeta.img, or signed image
    ExtractPublicKey(AvbExtractPubkeyArgs),

    /// Strip trailing AVB footer and padding from a signed partition image
    EraseFooter(AvbEraseFooterArgs),

    /// Certify or re-sign a boot.img v4 GKI 2.0 16 KiB boot_signature (AOSP certify_bootimg)
    CertifyBoot(AvbCertifyBootArgs),
}

#[derive(Debug, Args)]
pub struct AvbVerifyArgs {
    /// Path to vbmeta.img or an AVB-signed partition image (e.g. boot.img, vendor_boot.img)
    pub image: PathBuf,

    /// Optional expected key (.pem private/public key, .avbpubkey, or vbmeta.img)
    #[arg(long)]
    pub key: Option<PathBuf>,

    /// Optional partition image mappings for vbmeta verification (<partition>=<path>)
    #[arg(long = "image", value_name = "PART=PATH")]
    pub images: Vec<String>,

    /// Auto-discover and verify sibling <partition>.img files next to vbmeta.img
    #[arg(long)]
    pub follow_chain: bool,

    /// Output machine-readable JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DisableVerityArgs {
    /// Path to vbmeta.img
    pub vbmeta: PathBuf,

    /// Output path for the patched vbmeta image
    #[arg(short, long)]
    pub output: PathBuf,

    /// Optional custom PEM private key for re-signing
    #[arg(long)]
    pub key: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AvbExtractPubkeyArgs {
    /// Path to RSA PEM key, vbmeta.img, or AVB-signed partition image
    pub input: PathBuf,

    /// Output path for the .avbpubkey binary
    #[arg(short, long)]
    pub output: PathBuf,
}

#[derive(Debug, Args)]
pub struct AvbEraseFooterArgs {
    /// Path to an AVB-signed partition image
    pub image: PathBuf,

    /// Output path for the stripped image without AVB footer
    #[arg(short, long)]
    pub output: PathBuf,
}

#[derive(Debug, Args)]
pub struct AvbCertifyBootArgs {
    /// Path to a boot.img (header v4)
    pub boot: PathBuf,

    /// Output path for the certified boot.img
    #[arg(short, long)]
    pub output: PathBuf,

    /// Optional custom PEM private key for signing (defaults to AOSP testkey_rsa4096)
    #[arg(long)]
    pub key: Option<PathBuf>,

    /// Optional extra AVB properties to embed (KEY=VALUE, repeatable)
    #[arg(long = "prop", value_name = "KEY=VALUE")]
    pub props: Vec<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  amg pull boot\n  amg pull frp\n  amg pull init_boot\n  amg pull vendor_boot\n  amg pull fdt -o device.dtb\n  amg pull vbmeta -o my_vbmeta.img\n\nNote: Pulling boot/init_boot/vendor_boot/vendor_kernel_boot/recovery automatically pulls vbmeta.img too.\n      Pulling `fdt` (or `devicetree`) extracts live /sys/firmware/fdt as .dtb + decompiled .dts."
)]
pub struct PullArgs {
    /// Partition name with optional .img suffix (e.g. vendor_boot or vendor_boot.img), or fdt
    #[arg(value_parser = parse_pull_target)]
    pub partition: String,

    /// Output file path (defaults to ./<partition>.img, or ./fdt.dtb for fdt/devicetree)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Target adb device serial
    #[arg(short, long)]
    pub serial: Option<String>,

    /// Explicit A/B slot suffix (_a, _b, or none; auto-detected by default)
    #[arg(long)]
    pub slot: Option<String>,
}

fn parse_pull_target(target: &str) -> Result<String, String> {
    let name = target.strip_suffix(".img").unwrap_or(target);
    if name.is_empty() {
        return Err("missing partition name".into());
    }
    Ok(name.to_owned())
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  amg flash ./out/boot.repacked.img\n  amg flash ./out/boot.repacked.img --slot all\n  amg flash ./out/vendor_boot.repacked.img -p vendor_boot --slot a\n  amg flash vbmeta_disabled.img -s 1234567890"
)]
pub struct FlashArgs {
    /// Path to the image file to flash (e.g. ./out/boot.repacked.img)
    pub image: PathBuf,

    /// Target partition name (auto-detected from image magic/filename if omitted)
    #[arg(short, long)]
    pub partition: Option<String>,

    /// Target adb/fastboot device serial
    #[arg(short, long)]
    pub serial: Option<String>,

    /// Explicit A/B slot (a / b / _a / _b / all / none; auto-detected by default)
    #[arg(long)]
    pub slot: Option<String>,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Target shell
    #[arg(value_enum)]
    pub shell: Shell,
}

/// Build the clap `Command` localized to `lang`.
pub fn build_command(lang: Lang) -> Command {
    let cmd = Cli::command().arg(
        Arg::new("help-all")
            .long("help-all")
            .hide(true)
            .action(ArgAction::HelpLong),
    );
    match lang {
        Lang::En => cmd,
        Lang::ZhCn => localize_zh_cn(cmd),
    }
}

/// Parse CLI arguments using localized help output.
pub fn parse_localized(lang: Lang) -> Cli {
    // Clap renders help during parsing. Only opt in before the subcommand,
    // so a literal --help-all in a subcommand's arguments cannot change help.
    let mut cmd = build_command(lang);
    let full_help = std::env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--" && arg.as_encoded_bytes().starts_with(b"-"))
        .any(|arg| arg == "--help-all");
    if full_help {
        for name in ["pull", "flash", "avb"] {
            cmd = cmd.mut_subcommand(name, |sub| sub.hide(false));
        }
    }
    let matches = cmd.get_matches();
    Cli::from_arg_matches(&matches).unwrap_or_else(|err| err.exit())
}

fn localize_zh_cn(cmd: Command) -> Command {
    let zh_help_arg = Arg::new("help")
        .short('h')
        .long("help")
        .action(ArgAction::Help)
        .global(true)
        .help("显示帮助信息");

    let zh_version_arg = Arg::new("version")
        .short('V')
        .long("version")
        .action(ArgAction::Version)
        .help("显示版本信息");

    cmd.disable_help_flag(true)
        .disable_version_flag(true)
        .arg(zh_help_arg)
        .arg(zh_version_arg)
        .mut_arg("verbose", |a| a.help("启用详细调试日志"))
        .mut_arg("quiet", |a| a.help("静默模式，仅输出错误信息"))
        .mut_subcommand("inspect", |sub| {
            sub.about("查看镜像元信息（Header 版本、cmdline、各分区大小、AVB 签名等）")
                .disable_help_flag(true)
                .mut_arg("image", |a| a.help("Android 镜像文件路径"))
                .mut_arg("json", |a| a.help("以 JSON 格式输出"))
        })
        .mut_subcommand("unpack", |sub| {
            sub.about("解包镜像到指定目录（自动识别 boot/vendor_boot/vbmeta/dtbo/dtb/ramdisk/misc/frp/sparse/payload.bin/ota.zip）")
                .disable_help_flag(true)
                .mut_arg("no_vbmeta", |a| a.help("不自动关联输入镜像同目录的 vbmeta.img"))
                .mut_arg("vbmeta", |a| a.help("指定必须通过关联验证的 vbmeta 镜像"))
                .mut_arg("image", |a| a.help("Android 镜像或 OTA 包文件路径"))
                .mut_arg("output", |a| a.help("解包输出目录"))
                .mut_arg("partitions", |a| {
                    a.help("仅从 OTA payload.bin / ota.zip 中提取指定分区（逗号分隔或重复传入，如 -p boot,init_boot）")
                })
                .mut_arg("force", |a| {
                    a.help("强制覆盖非空输出目录（即使目录中没有合法的 amg.json）")
                })
        })
        .mut_subcommand("pack", |sub| {
            sub.about("将解包目录重新打包并按原镜像 AVB 规范自动重签名")
                .disable_help_flag(true)
                .mut_arg("no_vbmeta", |a| a.help("仅打包主镜像，不更新关联的 vbmeta"))
                .mut_arg("vbmeta_key", |a| a.help("关联 vbmeta 的私钥（默认使用 --key）"))
                .mut_arg("dir", |a| a.help("包含 amg.json 和解包产物的目录"))
                .mut_arg("output", |a| {
                    a.help("重打包输出路径（默认 <目录>/<名称>.repacked.img）")
                })
                .mut_arg("key", |a| a.help("用于 AVB/VB1 签名的自定义 PEM/PK8 私钥路径"))
                .mut_arg("images", |a| {
                    a.help("重打包 vbmeta.img 时同步更新指定分区镜像的描述符（可重复传入）")
                })
        })
        .mut_subcommand("pull", |sub| {
            sub.about("通过 adb 从已连接的 Android 设备拉取指定分区镜像或运行时 Device Tree（/sys/firmware/fdt）")
                .after_help(
                    "示例:\n  amg pull boot\n  amg pull frp\n  amg pull init_boot\n  amg pull vendor_boot\n  amg pull fdt -o device.dtb\n  amg pull vbmeta -o my_vbmeta.img\n\n说明：拉取 boot/init_boot/vendor_boot/vendor_kernel_boot/recovery 时会自动一并拉取 vbmeta.img；\n      拉取 fdt（或 devicetree）会直接提取运行设备的 /sys/firmware/fdt 并同步反编译为 .dts。",
                )
                .disable_help_flag(true)
                .mut_arg("partition", |a| {
                    a.help("分区名可带 .img 后缀（如 vendor_boot 或 vendor_boot.img），也可指定 fdt")
                })
                .mut_arg("output", |a| {
                    a.help("输出文件路径（默认 ./<分区名>.img，fdt/devicetree 默认 ./fdt.dtb）")
                })
                .mut_arg("serial", |a| a.help("指定 adb 设备序列号"))
                .mut_arg("slot", |a| {
                    a.help("显式指定 A/B 槽位（_a、_b 或 none；默认自动识别）")
                })
        })
        .mut_subcommand("flash", |sub| {
            sub.about("将本地镜像刷写到已连接的 Android 设备（自动识别 adb / fastboot 模式）")
                .after_help(
                    "示例:\n  amg flash ./out/boot.repacked.img\n  amg flash ./out/boot.repacked.img --slot all\n  amg flash ./out/vendor_boot.repacked.img -p vendor_boot --slot a\n  amg flash vbmeta_disabled.img -s 1234567890",
                )
                .disable_help_flag(true)
                .mut_arg("image", |a| a.help("必填：要刷写的本地镜像文件路径"))
                .mut_arg("partition", |a| {
                    a.help("目标分区名（省略时按镜像魔数/文件名自动识别）")
                })
                .mut_arg("serial", |a| a.help("指定 adb/fastboot 设备序列号"))
                .mut_arg("slot", |a| {
                    a.help("显式指定 A/B 槽位（a / b / _a / _b / all / none；默认自动识别）")
                })
        })
        .mut_subcommand("avb", |sub| {
            sub.about("AVB 辅助命令（验签校验、禁用校验、提取公钥、移除 footer、重签 GKI boot_signature）")
                .disable_help_flag(true)
                .mut_subcommand("verify", |s| {
                    s.about("校验 vbmeta.img 或带 AVB footer 的分区镜像（验签、校验哈希与链式分区）")
                        .disable_help_flag(true)
                        .mut_arg("image", |a| a.help("vbmeta.img 或带 AVB footer 的分区镜像路径"))
                        .mut_arg("key", |a| a.help("可选：期望匹配的密钥（.pem / .avbpubkey / vbmeta.img）"))
                        .mut_arg("images", |a| {
                            a.help("可选：校验 vbmeta 引用的分区镜像映射，格式 <分区名>=<路径>")
                        })
                        .mut_arg("follow_chain", |a| {
                            a.help("自动查找并校验 vbmeta.img 同目录下的 <分区名>.img")
                        })
                        .mut_arg("json", |a| a.help("以 JSON 格式输出校验报告"))
                })
                .mut_subcommand("disable-verity", |s| {
                    s.about("禁用 AVB 校验与 dm-verity（将 vbmeta flags 设为 2 并重签）")
                        .disable_help_flag(true)
                        .mut_arg("vbmeta", |a| a.help("vbmeta.img 文件路径"))
                        .mut_arg("output", |a| a.help("修改后的 vbmeta 输出路径"))
                        .mut_arg("key", |a| a.help("可选：用于重签名的自定义 PEM 私钥路径"))
                })
                .mut_subcommand("extract-public-key", |s| {
                    s.about("从 PEM 密钥、vbmeta.img 或已签名镜像中提取 AOSP AVB 公钥（.avbpubkey）")
                        .disable_help_flag(true)
                        .mut_arg("input", |a| a.help("PEM 密钥、vbmeta.img 或带 AVB footer 的镜像路径"))
                        .mut_arg("output", |a| a.help("输出 .avbpubkey 文件路径"))
                })
                .mut_subcommand("erase-footer", |s| {
                    s.about("移除已签名分区镜像尾部的 AVB footer 与填充数据")
                        .disable_help_flag(true)
                        .mut_arg("image", |a| a.help("带 AVB footer 的分区镜像路径"))
                        .mut_arg("output", |a| a.help("移除 footer 后的输出镜像路径"))
                })
                .mut_subcommand("certify-boot", |s| {
                    s.about("为 boot.img v4 生成或重签 16 KiB GKI boot_signature（兼容 AOSP certify_bootimg）")
                        .disable_help_flag(true)
                        .mut_arg("boot", |a| a.help("boot.img (v4) 文件路径"))
                        .mut_arg("output", |a| a.help("签名后的 boot.img 输出路径"))
                        .mut_arg("key", |a| a.help("可选：用于签名的自定义 PEM 私钥路径"))
                        .mut_arg("props", |a| {
                            a.help("可选：附加 AVB 属性（格式 KEY=VALUE，可重复传入）")
                        })
                })
        })
        .mut_subcommand("completions", |sub| {
            sub.about("生成 Shell 自动补全脚本（bash/zsh/fish/powershell）")
                .disable_help_flag(true)
                .mut_arg("shell", |a| a.help("目标 Shell 类型"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cli_structure() {
        build_command(Lang::En).debug_assert();
        build_command(Lang::ZhCn).debug_assert();
    }

    #[test]
    fn help_output_matches_language() {
        let en_help = build_command(Lang::En).render_help().to_string();
        assert!(en_help.contains("Android Boot Image Editor (amg) v"));
        assert!(en_help.contains("by cfig"));
        assert!(en_help.contains("Build:"));
        assert!(en_help.contains("Homepage: https://github.com/cfig/Android_boot_image_editor"));
        assert!(en_help.contains("Inspect image metadata"));

        let zh_help = build_command(Lang::ZhCn).render_help().to_string();
        assert!(zh_help.contains("Android Boot Image Editor (amg) v"));
        assert!(zh_help.contains("by cfig"));
        assert!(zh_help.contains("Build:"));
        assert!(zh_help.contains("Homepage: https://github.com/cfig/Android_boot_image_editor"));
        assert!(zh_help.contains("查看镜像元信息"));
        assert!(zh_help.contains("显示帮助信息"));
    }

    #[test]
    fn unpack_defaults_to_out_dir() {
        let cli = Cli::try_parse_from(["amg", "unpack", "boot.img"]).unwrap();
        match cli.command {
            Commands::Unpack(args) => {
                assert_eq!(args.image, PathBuf::from("boot.img"));
                assert_eq!(args.output, PathBuf::from("./out"));
            }
            _ => panic!("expected unpack command"),
        }
    }

    #[test]
    fn pack_defaults_to_out_dir() {
        let cli = Cli::try_parse_from(["amg", "pack"]).unwrap();
        match cli.command {
            Commands::Pack(args) => {
                assert_eq!(args.dir, PathBuf::from("./out"));
                assert_eq!(args.output, None);
                assert_eq!(args.key, None);
            }
            _ => panic!("expected pack command"),
        }
    }

    #[test]
    fn avb_disable_verity_parses() {
        let cli = Cli::try_parse_from([
            "amg",
            "avb",
            "disable-verity",
            "vbmeta.img",
            "-o",
            "vbmeta_disabled.img",
        ])
        .unwrap();
        match cli.command {
            Commands::Avb(AvbArgs {
                command: AvbCommands::DisableVerity(args),
            }) => {
                assert_eq!(args.vbmeta, PathBuf::from("vbmeta.img"));
                assert_eq!(args.output, PathBuf::from("vbmeta_disabled.img"));
            }
            _ => panic!("expected avb disable-verity command"),
        }
    }

    #[test]
    fn pack_parses_multiple_images() {
        let cli = Cli::try_parse_from([
            "amg",
            "pack",
            "out_vbmeta",
            "--image",
            "boot_new.img",
            "--image",
            "vendor_boot_new.img",
            "-o",
            "vbmeta_new.img",
        ])
        .unwrap();
        match cli.command {
            Commands::Pack(args) => {
                assert_eq!(args.dir, PathBuf::from("out_vbmeta"));
                assert_eq!(args.images.len(), 2);
                assert_eq!(args.images[0], PathBuf::from("boot_new.img"));
                assert_eq!(args.images[1], PathBuf::from("vendor_boot_new.img"));
                assert_eq!(args.output, Some(PathBuf::from("vbmeta_new.img")));
            }
            _ => panic!("expected pack command"),
        }
    }

    #[test]
    fn verbose_and_quiet_conflict() {
        let res = Cli::try_parse_from(["amg", "-v", "-q", "pack"]);
        assert!(res.is_err());
    }

    #[test]
    fn pull_accepts_optional_image_suffix() {
        for target in ["vendor_boot", "vendor_boot.img"] {
            let cli = Cli::try_parse_from(["amg", "pull", target]).unwrap();
            let Commands::Pull(args) = cli.command else {
                panic!("expected pull command");
            };
            assert_eq!(args.partition, "vendor_boot");
            assert_eq!(
                crate::adb::default_pull_output(&args.partition),
                PathBuf::from("vendor_boot.img")
            );
        }
        assert!(Cli::try_parse_from(["amg", "pull", ".img"]).is_err());
    }

    #[test]
    fn pull_and_flash_parse_correctly() {
        assert!(Cli::try_parse_from(["amg", "pull"]).is_err());

        let pull_cli =
            Cli::try_parse_from(["amg", "pull", "vendor_boot", "--slot", "a"]).unwrap();
        match pull_cli.command {
            Commands::Pull(args) => {
                assert_eq!(args.partition, "vendor_boot");
                assert_eq!(args.slot.as_deref(), Some("a"));
            }
            _ => panic!("expected pull command"),
        }

        let flash_cli = Cli::try_parse_from([
            "amg",
            "flash",
            "./out/boot.repacked.img",
            "--slot",
            "all",
        ])
        .unwrap();
        match flash_cli.command {
            Commands::Flash(args) => {
                assert_eq!(args.image, PathBuf::from("./out/boot.repacked.img"));
                assert_eq!(args.slot.as_deref(), Some("all"));
                assert_eq!(args.partition, None);
            }
            _ => panic!("expected flash command"),
        }
    }
}
