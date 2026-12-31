mod biometric;
mod cli;
mod installer;
mod privilege;
mod registry;
mod security;
mod tui;

use anyhow::{bail, Result};
use clap::Parser;
use colored::Colorize;
use std::ffi::OsString;
use std::process;

use cli::Cli;

fn preprocess_args(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    args.into_iter()
        .map(|arg| match arg.to_str() {
            Some("-ua") => OsString::from("--update-all"),
            Some("-cc") => OsString::from("--clear-cache"),
            Some("-cfu") => OsString::from("--check-for-updates"),
            Some("-clean") => OsString::from("--clean"),
            Some("-irb") => OsString::from("--install-root-biometric"),
            Some("-rrb") => OsString::from("--remove-root-biometric"),
            Some("-um") => OsString::from("--update-mpkg"),
            Some("-rttui") => OsString::from("--return-to-tui"),
            _ => arg,
        })
        .collect()
}

fn run() -> Result<()> {
    let original_args: Vec<OsString> = std::env::args_os().collect();
    if original_args.len() == 1 {
        return tui::run_tui();
    }
    if privilege::needs_elevation(&original_args) && privilege::is_root() == false {
        privilege::elevate(&original_args[1..])?;
    }

    let cli = Cli::parse_from(preprocess_args(original_args));

    if cli.list {
        installer::list_packages()?;
        return Ok(());
    }

    if cli.update_mpkg {
        installer::update_mpkg()?;
        return Ok(());
    }

    registry::init_system()?;

    if let Some(repo) = cli.install {
        installer::install_package(&repo, cli.noclean)?;
    } else if let Some(repo) = cli.uninstall {
        installer::uninstall_package(&repo, false)?;
    } else if cli.update_all {
        installer::update_all()?;
    } else if cli.clear_cache {
        installer::clear_cache()?;
    } else if cli.check_for_updates {
        installer::check_for_updates()?;
    } else if cli.clean {
        installer::clean_all()?;
    } else if cli.install_root_biometric {
        biometric::install_root_biometric()?;
    } else if cli.remove_root_biometric {
        biometric::remove_root_biometric()?;
    } else {
        bail!("No command specified.");
    }

    if cli.return_to_tui {
        tui::run_tui()?;
    }

    Ok(())
}

fn main() {
    let return_to_tui = std::env::args_os().any(|arg| arg == "-rttui");
    if let Err(error) = run() {
        eprintln!("{} {:#}", "ERROR:".red().bold(), error);
        if return_to_tui {
            if let Err(tui_error) = tui::run_tui() {
                eprintln!("{} {:#}", "ERROR:".red().bold(), tui_error);
            }
        }
        process::exit(1);
    }
}
