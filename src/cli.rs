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

    /// Unpack an image into a directory (auto-detects boot/init_boot/vendor_boot/vbmeta)
    Unpack(UnpackArgs),

    /// Repack an unpacked directory and re-sign according to original AVB settings
    Pack(PackArgs),

    /// Pull a partition image from a connected Android device via adb
    Pull(PullArgs),

    /// Flash an image to a connected Android device via adb or fastboot
    Flash(FlashArgs),

    /// AVB helper commands (disable verity, update vbmeta hash descriptors)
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
    /// Path to the Android image file (boot, init_boot, vendor_boot, vbmeta, dtbo, dtb, ramdisk, misc, sparse, payload.bin, ota.zip)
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
    /// Directory containing amg.json and unpacked artifacts
    #[arg(default_value = DEFAULT_OUT_DIR)]
    pub dir: PathBuf,

    /// Output path for the repacked image (defaults to <dir>/<name>.repacked.img)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Path to a custom PEM private key for AVB signing
    #[arg(long)]
    pub key: Option<PathBuf>,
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

    /// Update hash or chain-partition descriptors in vbmeta.img from modified partition images
    Update(AvbUpdateArgs),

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
pub struct AvbUpdateArgs {
    /// Path to vbmeta.img
    pub vbmeta: PathBuf,

    /// Partition image mappings in the form <partition>=<path> (e.g. boot=boot_new.img)
    #[arg(long = "image", value_name = "PART=PATH", required = true)]
    pub images: Vec<String>,

    /// Output path for the updated vbmeta image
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
    after_help = "Examples:\n  amg pull boot\n  amg pull init_boot\n  amg pull vendor_boot\n  amg pull vbmeta -o my_vbmeta.img\n\nNote: Pulling boot/init_boot/vendor_boot/recovery automatically pulls vbmeta.img too."
)]
pub struct PullArgs {
    /// Required partition name to pull (e.g. boot, init_boot, vendor_boot, vbmeta, dtbo)
    pub partition: String,

    /// Output file path (defaults to ./<partition>.img)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Target adb device serial
    #[arg(short, long)]
    pub serial: Option<String>,

    /// Explicit A/B slot suffix (_a, _b, or none; auto-detected by default)
    #[arg(long)]
    pub slot: Option<String>,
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
    let cmd = Cli::command();
    match lang {
        Lang::En => cmd,
        Lang::ZhCn => localize_zh_cn(cmd),
    }
}

/// Parse CLI arguments using localized help output.
pub fn parse_localized(lang: Lang) -> Cli {
    let matches = build_command(lang).get_matches();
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
            sub.about("解包镜像到指定目录（自动识别 boot/vendor_boot/vbmeta/dtbo/dtb/ramdisk/misc/sparse/payload.bin/ota.zip）")
                .disable_help_flag(true)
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
                .mut_arg("dir", |a| a.help("包含 amg.json 和解包产物的目录"))
                .mut_arg("output", |a| {
                    a.help("重打包输出路径（默认 <目录>/<名称>.repacked.img）")
                })
                .mut_arg("key", |a| a.help("用于 AVB 签名的自定义 PEM 私钥路径"))
        })
        .mut_subcommand("pull", |sub| {
            sub.about("通过 adb 从已连接的 Android 设备拉取指定分区镜像（必须显式指定分区名）")
                .after_help(
                    "示例:\n  amg pull boot\n  amg pull init_boot\n  amg pull vendor_boot\n  amg pull vbmeta -o my_vbmeta.img\n\n说明：拉取 boot/init_boot/vendor_boot/recovery 时会自动一并拉取 vbmeta.img。",
                )
                .disable_help_flag(true)
                .mut_arg("partition", |a| {
                    a.help("必填：要拉取的分区名（如 boot、init_boot、vendor_boot、vbmeta、dtbo）")
                })
                .mut_arg("output", |a| a.help("输出文件路径（默认 ./<分区名>.img）"))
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
            sub.about("AVB 辅助命令（验签校验、禁用校验、更新 vbmeta 描述符、提取公钥、移除 footer）")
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
                .mut_subcommand("update", |s| {
                    s.about("根据修改后的分区镜像更新 vbmeta.img 中的哈希或链式分区描述符并重签")
                        .disable_help_flag(true)
                        .mut_arg("vbmeta", |a| a.help("vbmeta.img 文件路径"))
                        .mut_arg("images", |a| {
                            a.help("分区与镜像映射，格式为 <分区名>=<路径>（如 boot=boot_new.img）")
                        })
                        .mut_arg("output", |a| a.help("更新后的 vbmeta 输出路径"))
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
    fn avb_update_parses_multiple_images() {
        let cli = Cli::try_parse_from([
            "amg",
            "avb",
            "update",
            "vbmeta.img",
            "--image",
            "boot=boot_new.img",
            "--image",
            "vendor_boot=vendor_boot_new.img",
            "-o",
            "vbmeta_new.img",
        ])
        .unwrap();
        match cli.command {
            Commands::Avb(AvbArgs {
                command: AvbCommands::Update(args),
            }) => {
                assert_eq!(args.images.len(), 2);
                assert_eq!(args.images[0], "boot=boot_new.img");
                assert_eq!(args.images[1], "vendor_boot=vendor_boot_new.img");
            }
            _ => panic!("expected avb update command"),
        }
    }

    #[test]
    fn verbose_and_quiet_conflict() {
        let res = Cli::try_parse_from(["amg", "-v", "-q", "pack"]);
        assert!(res.is_err());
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
