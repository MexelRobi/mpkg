use clap::{ArgGroup, Parser};

#[derive(Debug, Parser)]
#[command(name = "mpkg", version, about = "macOS GitHub package manager")]
#[command(group(
    ArgGroup::new("command")
        .required(false)
        .args([
            "install",
            "uninstall",
            "update_all",
            "list",
            "clear_cache",
            "check_for_updates",
            "clean",
            "install_root_biometric",
            "remove_root_biometric",
            "update_mpkg",
        ])
))]
pub struct Cli {
    #[arg(short = 'i', value_name = "USER/REPO")]
    pub install: Option<String>,

    #[arg(short = 'u', value_name = "USER/REPO")]
    pub uninstall: Option<String>,

    #[arg(long = "update-all")]
    pub update_all: bool,

    #[arg(short = 'l')]
    pub list: bool,

    #[arg(long = "clear-cache")]
    pub clear_cache: bool,

    #[arg(long = "check-for-updates")]
    pub check_for_updates: bool,

    #[arg(long = "clean")]
    pub clean: bool,

    #[arg(long = "install-root-biometric")]
    pub install_root_biometric: bool,

    #[arg(long = "remove-root-biometric")]
    pub remove_root_biometric: bool,

    #[arg(long = "update-mpkg")]
    pub update_mpkg: bool,

    #[arg(long = "return-to-tui", hide = true)]
    pub return_to_tui: bool,

    #[arg(long, requires = "install")]
    pub noclean: bool,
}
