use android_boot_image_editor::{cli, commands, i18n};
use tracing_subscriber::EnvFilter;

fn init_logging(verbose: bool, quiet: bool) {
    let default_level = if quiet {
        "error"
    } else if verbose {
        "debug"
    } else {
        "info"
    };

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .without_time()
        .init();
}

fn main() {
    let cli = cli::parse_localized(i18n::detect_lang());
    init_logging(cli.verbose, cli.quiet);

    if let Err(err) = commands::dispatch(cli.command) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
