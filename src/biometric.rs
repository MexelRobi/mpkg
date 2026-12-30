use anyhow::{bail, Context, Result};
use colored::Colorize;
use std::fs;
use std::path::Path;

const TEMPLATE_PATH: &str = "/etc/pam.d/sudo_local.template";
const TARGET_PATH: &str = "/etc/pam.d/sudo_local";

pub fn install_root_biometric() -> Result<()> {
    println!(
        "{}",
        " mpkg // Installing Root Biometric (Touch ID for sudo)".cyan()
    );
    if !Path::new(TEMPLATE_PATH).exists() {
        bail!(
            "Template '/etc/pam.d/sudo_local.template' not found. This feature requires macOS 14 Sonoma or newer."
        );
    }
    let content =
        fs::read_to_string(TEMPLATE_PATH).context("Could not read sudo_local template")?;
    let mut updated = content.replace(
        "#auth       sufficient     pam_tid.so",
        "auth       sufficient     pam_tid.so",
    );
    if updated == content {
        updated = content.replacen("#auth", "auth", 1);
    }
    fs::write(TARGET_PATH, updated).context("Could not write sudo_local")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(TARGET_PATH, fs::Permissions::from_mode(0o444))
            .context("Could not set sudo_local permissions")?;
    }
    println!(
        "{} Touch ID for sudo has been enabled (/etc/pam.d/sudo_local).",
        "SUCCESS:".green().bold()
    );
    Ok(())
}

pub fn remove_root_biometric() -> Result<()> {
    println!(
        "{}",
        " mpkg // Removing Root Biometric (Touch ID for sudo)".cyan()
    );
    if !Path::new(TARGET_PATH).exists() {
        println!(
            "{} Touch ID for sudo is already disabled ({TARGET_PATH} does not exist).",
            "WARNING:".yellow().bold()
        );
        return Ok(());
    }
    fs::remove_file(TARGET_PATH).context("Failed to remove Touch ID for sudo")?;
    println!(
        "{} Touch ID for sudo has been disabled (/etc/pam.d/sudo_local removed).",
        "SUCCESS:".green().bold()
    );
    Ok(())
}
