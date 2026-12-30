use anyhow::{bail, Context, Result};
use colored::Colorize;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use walkdir::{DirEntry, WalkDir};

use crate::registry::{self, PackageEntry, Registry};
use crate::security::{
    canonical_deepest, check_path_security, is_same_or_inside, normalize_path, path_in_list,
    validate_package_rel_path, BLACKLIST, CACHE_DIR, DB_PATH, MPKG_DIR, MPKG_PROTECTED,
};

fn header(title: &str) {
    println!("{}", "=".repeat(60).cyan());
    println!(" mpkg // {title}");
    println!("{}", "=".repeat(60).cyan());
}

fn success(message: &str) {
    println!("{} {}", "SUCCESS:".green().bold(), message);
}

fn prompt(message: &str) -> Result<String> {
    print!("{message}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

fn validate_repo(repo: &str) -> Result<String> {
    let repo = repo.trim();
    if repo.is_empty() {
        bail!("Repository name cannot be empty.");
    }
    if repo.starts_with('-') {
        bail!("Invalid repository name.");
    }
    if repo.matches('/').count() != 1 {
        bail!("Repository must have the format: user/repository");
    }
    Ok(repo.to_string())
}

fn find_file_owner(path: &Path, db: &Registry, ignore_repo: Option<&str>) -> Option<String> {
    let Ok(path) = normalize_path(path) else {
        return None;
    };
    for (repo, entry) in db {
        if ignore_repo == Some(repo.as_str()) {
            continue;
        }
        for owned in &entry.files {
            if normalize_path(Path::new(owned)).ok() == Some(path.clone()) {
                return Some(repo.clone());
            }
        }
    }
    None
}

fn find_conflicts(
    files: &[(PathBuf, PathBuf)],
    db: &Registry,
    current_repo: &str,
) -> Vec<(PathBuf, String)> {
    let mut conflicts = Vec::new();
    for (_, dest) in files {
        if let Some(owner) = find_file_owner(dest, db, Some(current_repo)) {
            conflicts.push((dest.clone(), owner));
        }
    }
    conflicts
}

fn print_conflicts(conflicts: &[(PathBuf, String)], incoming: &str) {
    println!("\n{}{}", "PACKAGE CONFLICTS DETECTED".red().bold(), "");
    for (path, owner) in conflicts {
        println!("{} {}", "[CONFLICT]".red().bold(), path.display());
        println!("           installed: {owner}");
        println!("           requested: {incoming}");
        println!();
    }
}

fn reject_symlink(entry: &DirEntry) -> Result<()> {
    if entry.file_type().is_symlink() {
        if entry.path().is_dir() {
            bail!(
                "Package contains a symlinked directory: {}",
                entry.path().display()
            );
        }
        bail!(
            "Package contains a symlinked file: {}",
            entry.path().display()
        );
    }
    Ok(())
}

fn analyze_package(source: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(source).follow_links(false) {
        let entry = entry.with_context(|| {
            format!("Could not traverse package directory {}", source.display())
        })?;
        reject_symlink(&entry)?;
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(source)?
            .to_string_lossy()
            .to_string();
        validate_package_rel_path(&rel)?;
        let dest_lexical = Path::new("/").join(&rel);
        let dest = canonical_deepest(&dest_lexical)?;
        if !is_same_or_inside(&dest, Path::new("/"))? {
            return Err(crate::security::SecurityError::EscapesRoot(rel).into());
        }
        files.push((entry.path().to_path_buf(), dest));
    }
    Ok(files)
}

fn remove_empty_parents(mut dirname: PathBuf) -> Result<()> {
    while dirname != Path::new("/") {
        if path_in_list(&dirname, BLACKLIST)?.is_some()
            || path_in_list(&dirname, MPKG_PROTECTED)?.is_some()
        {
            break;
        }
        if !dirname.is_dir() {
            break;
        }
        if fs::read_dir(&dirname)?.next().is_some() {
            break;
        }
        if fs::remove_dir(&dirname).is_err() {
            break;
        }
        println!("Removed empty directory: {}", dirname.display());
        let Some(parent) = dirname.parent() else {
            break;
        };
        dirname = parent.to_path_buf();
    }
    Ok(())
}

pub fn uninstall_package(repo: &str, silent: bool) -> Result<bool> {
    if !silent {
        header(&format!("Uninstalling {repo}"));
    }
    let mut db = registry::load_db()?;
    let Some(entry) = db.remove(repo) else {
        if !silent {
            bail!("Package '{repo}' is not installed.");
        }
        return Ok(false);
    };
    for file in &entry.files {
        let file = normalize_path(Path::new(file))?;
        if !file.exists() {
            if !silent {
                println!("Skipped (already missing): {}", file.display());
            }
            continue;
        }
        let (status, reason) = check_path_security(&file)?;
        if status == "BLOCKED" {
            if !silent {
                println!(
                    "{} Blocked removal: {} ({})",
                    "ERROR:".red(),
                    file.display(),
                    reason.unwrap_or_default()
                );
            }
            continue;
        }
        match fs::remove_file(&file) {
            Ok(_) => {
                if !silent {
                    println!("Removed: {}", file.display());
                }
                if let Err(error) =
                    remove_empty_parents(file.parent().unwrap_or(Path::new("/")).to_path_buf())
                {
                    println!(
                        "{} Could not clean empty directories for {}: {error}",
                        "ERROR:".red(),
                        file.display()
                    );
                }
            }
            Err(error) => {
                if !silent {
                    println!(
                        "{} Could not remove {}: {error}",
                        "ERROR:".red(),
                        file.display()
                    );
                }
            }
        }
    }
    registry::save_db(&db)?;
    if !silent {
        success(&format!("Successfully uninstalled {repo}"));
    }
    Ok(true)
}

fn is_executable_path(dest: &Path) -> bool {
    dest.components()
        .any(|component| component.as_os_str() == "bin" || component.as_os_str() == "sbin")
}

fn executable_by_name(dest: &Path) -> bool {
    let name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.ends_with(".py") || name.ends_with(".sh") || !name.contains('.')
}

fn strip_quarantine(dest: &Path) {
    let _ = Command::new("xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(dest)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn unique_temp(parent: &Path, kind: &str, counter: usize) -> PathBuf {
    let pid = std::process::id();
    parent.join(format!(".mpkg-{kind}-{pid}-{counter}"))
}

fn backup_existing(dest: &Path, counter: usize) -> Result<Option<PathBuf>> {
    if !dest.is_file() {
        return Ok(None);
    }
    let parent = dest.parent().context("Target has no parent")?;
    let backup = unique_temp(parent, "backup", counter);
    if let Err(error) = fs::copy(dest, &backup) {
        let _ = fs::remove_file(&backup);
        return Err(error).with_context(|| format!("Could not backup {}", dest.display()));
    }
    Ok(Some(backup))
}

fn deploy_file(src: &Path, dest: &Path, counter: usize) -> Result<Option<PathBuf>> {
    let parent = dest.parent().context("Target has no parent")?;
    fs::create_dir_all(parent)?;
    let backup = backup_existing(dest, counter)?;
    let stage = unique_temp(parent, "stage", counter);
    if let Err(error) = fs::copy(src, &stage) {
        let _ = fs::remove_file(&stage);
        if let Some(ref backup) = backup {
            let _ = fs::remove_file(backup);
        }
        return Err(error).with_context(|| format!("Could not stage {}", dest.display()));
    }
    if let Err(error) = fs::rename(&stage, dest) {
        let _ = fs::remove_file(&stage);
        if let Some(ref backup) = backup {
            let _ = fs::remove_file(backup);
        }
        return Err(error)
            .with_context(|| format!("Could not atomically deploy {}", dest.display()));
    }
    strip_quarantine(dest);
    if is_executable_path(dest) || executable_by_name(dest) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(error) = fs::set_permissions(dest, fs::Permissions::from_mode(0o755)) {
                if let Some(ref backup) = backup {
                    if let Err(restore_error) = fs::rename(backup, dest) {
                        bail!(
                            "Could not chmod {} ({error}) or restore backup ({restore_error})",
                            dest.display()
                        );
                    }
                } else if let Err(remove_error) = fs::remove_file(dest) {
                    bail!(
                        "Could not chmod {} ({error}) or remove deployed file ({remove_error})",
                        dest.display()
                    );
                }
                return Err(error).with_context(|| format!("Could not chmod {}", dest.display()));
            }
        }
        println!("{} {}", "Deployed & Executable:".green(), dest.display());
    } else {
        println!("Deployed: {}", dest.display());
    }
    Ok(backup)
}

pub fn install_package(repo: &str, noclean: bool) -> Result<()> {
    let repo = validate_repo(repo)?;
    let mut db = registry::load_db()?;
    let is_update = db.contains_key(&repo);
    if is_update {
        println!(
            "{}{}",
            "-> Package '".blue(),
            format!("{repo}' is already installed.").blue()
        );
        println!(
            "{}",
            "-> This installation will replace the existing version.".blue()
        );
    }
    header(&format!(
        "{} {repo}",
        if is_update { "Updating" } else { "Installing" }
    ));

    let url = format!("https://github.com/{repo}.git");
    let target = Path::new(CACHE_DIR).join(repo.replace('/', "_"));
    if target.exists() {
        fs::remove_dir_all(&target)?;
    }
    println!("-> Cloning repository from {url}...");
    let status = Command::new("git")
        .args(["clone", "--depth", "1"])
        .arg(&url)
        .arg(&target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Failed to run git")?;
    if !status.success() {
        bail!("Failed to clone repository. Check the repository name or network connection.");
    }
    let source = target.join("mpkg");
    if !source.is_dir() {
        bail!("The 'mpkg' directory was not found inside the repository.");
    }
    let exec_script = target.join("mpkgexec");
    if exec_script.is_symlink() {
        bail!("The 'mpkgexec' file must not be a symlink.");
    }
    let has_exec_script = exec_script.is_file();
    let git_dir = target.join(".git");
    if git_dir.exists() {
        fs::remove_dir_all(&git_dir)?;
    }
    let files = analyze_package(&source)?;
    if files.is_empty() {
        bail!("No files found inside the 'mpkg' directory.");
    }

    println!("\n{}", "Target Paths Overview:".yellow());
    let mut requires_approval = false;
    for (_, dest) in &files {
        let (status, reason) = check_path_security(dest)?;
        match status.as_str() {
            "BLOCKED" => {
                println!("  {} {}", "[BLOCKED]".red().bold(), dest.display());
                println!("           {}", reason.unwrap_or_default());
                bail!("Installation aborted due to blacklisted/unsafe path.");
            }
            "ASK" => {
                println!("  {} {}", "[SENSITIVE]".magenta().bold(), dest.display());
                println!("           {}", reason.unwrap_or_default());
                requires_approval = true;
            }
            _ => println!("  {} {}", "[OK]".green(), dest.display()),
        }
    }
    let conflicts = find_conflicts(&files, &db, &repo);
    if !conflicts.is_empty() {
        print_conflicts(&conflicts, &repo);
        bail!(
            "Installation aborted because another installed package owns one or more target paths."
        );
    }
    if has_exec_script {
        println!("  {} mpkgexec (will run post-install)", "[SCRIPT]".blue());
    }
    if requires_approval {
        println!(
            "\n{}{}",
            "WARNING: This package modifies protected/sensitive directories."
                .magenta()
                .bold(),
            ""
        );
        println!("The affected paths were shown above.");
        if prompt("\nDo you explicitly allow these modifications? (y/N): ")?.to_lowercase() != "y" {
            bail!("Installation cancelled by user.");
        }
    }
    if prompt("\nDo you want to proceed with the installation? (y/N): ")?.to_lowercase() != "y" {
        bail!("Installation cancelled by user.");
    }
    if is_update {
        println!("\n{}", "-> Removing previous version...".blue());
        if !uninstall_package(&repo, true)? {
            bail!("Failed to remove previous package version.");
        }
        println!("{}", "-> Previous version removed.".blue());
        db = registry::load_db()?;
    }

    let mut installed = Vec::new();
    let mut backups = Vec::new();
    println!("\n{}", "-> Deploying package files...".blue());
    for (counter, (src, dest)) in files.iter().enumerate() {
        let (status, reason) = check_path_security(dest)?;
        if status == "BLOCKED" {
            bail!(
                "Security check failed for {}: {}",
                dest.display(),
                reason.unwrap_or_default()
            );
        }
        match deploy_file(src, dest, counter) {
            Ok(backup) => {
                installed.push(dest.clone());
                if let Some(backup) = backup {
                    backups.push((dest.clone(), backup));
                }
            }
            Err(error) => {
                println!("{} Installation failed: {error}", "ERROR:".red());
                println!("{}", "-> Rolling back installed files...".yellow());
                for installed in installed.iter().rev() {
                    if let Some((_, backup)) = backups.iter().find(|(dest, _)| dest == installed) {
                        if let Err(rollback_error) = fs::rename(backup, installed) {
                            println!(
                                "{} Could not restore {}: {rollback_error}",
                                "ERROR:".red(),
                                installed.display()
                            );
                        }
                    } else if let Err(rollback_error) = fs::remove_file(installed) {
                        println!(
                            "{} Could not remove {}: {rollback_error}",
                            "ERROR:".red(),
                            installed.display()
                        );
                    }
                }
                bail!("Installation rolled back.");
            }
        }
    }
    for (_, backup) in &backups {
        if let Err(error) = fs::remove_file(backup) {
            println!(
                "{} Could not remove rollback backup {}: {error}",
                "WARNING:".yellow(),
                backup.display()
            );
        }
    }
    if has_exec_script {
        println!("-> Running post-install script (mpkgexec)...");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exec_script, fs::Permissions::from_mode(0o755))
                .context("Could not chmod post-install script")?;
        }
        strip_quarantine(&exec_script);
        match Command::new(&exec_script).status() {
            Ok(status) if status.success() => {
                println!("-> Post-install script finished successfully.")
            }
            Ok(_) => println!(
                "{} Post-install script exited with an error.",
                "WARNING:".yellow()
            ),
            Err(error) => bail!("Could not run post-install script: {error}"),
        }
    }
    db.insert(
        repo.clone(),
        PackageEntry {
            files: installed
                .iter()
                .map(|path| path.to_string_lossy().to_string())
                .collect(),
            noclean,
        },
    );
    registry::save_db(&db)?;
    success(&format!(
        "Successfully installed {repo} (noclean={noclean})"
    ));
    if is_update {
        success(&format!("Package {repo} was updated successfully."));
    }
    Ok(())
}

pub fn list_packages() -> Result<()> {
    header("Installed Packages");
    let db = registry::load_db()?;
    if db.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }
    for (repo, entry) in &db {
        let flag = if entry.noclean { " [NO-CLEAN]" } else { "" };
        println!("* {}{flag} ({} files)", repo.green(), entry.files.len());
    }
    Ok(())
}

pub fn clear_cache() -> Result<()> {
    header("Cleaning mpkg Cache");
    if Path::new(CACHE_DIR).exists() {
        fs::remove_dir_all(CACHE_DIR).context("Could not remove cache")?;
    }
    fs::create_dir_all(CACHE_DIR).context("Could not recreate cache")?;
    success("mpkg cache has been completely cleared.");
    Ok(())
}

pub fn clean_all() -> Result<()> {
    header("Deep Cleaning mpkg System");
    let db = registry::load_db()?;
    let manager = std::env::current_exe()?.canonicalize()?;
    if path_in_list(&manager, BLACKLIST)?.is_some() {
        bail!("Could not safely determine the mpkg manager path. Clean aborted.");
    }
    let mut to_delete = Vec::new();
    let mut protected = Vec::new();
    for (repo, entry) in &db {
        if entry.noclean {
            protected.push(repo.clone());
        } else {
            to_delete.push(repo.clone());
        }
    }
    println!(
        "\n{}{}",
        "WARNING: THIS WILL COMPLETELY REMOVE MPKG".red().bold(),
        ""
    );
    println!("\n{}", "The following packages will be removed:".yellow());
    if to_delete.is_empty() {
        println!("  None");
    } else {
        for repo in &to_delete {
            println!("  {} {}", "-".red(), repo);
        }
    }
    println!(
        "\n{}",
        "The following packages have --noclean and will NOT be removed:".green()
    );
    if protected.is_empty() {
        println!("  None");
    } else {
        for repo in &protected {
            println!("  {} {}", "-".green(), repo);
        }
    }
    println!(
        "\n{}",
        "The mpkg manager itself will also be removed:".yellow()
    );
    println!("  {}", manager.display());
    println!("\n{}", "This operation cannot be undone.".red().bold());
    if prompt("\nType 'CLEAN' to continue: ")? != "CLEAN" {
        println!("{}", "Clean cancelled.".yellow());
        return Ok(());
    }
    for repo in &to_delete {
        println!("{} {}", "-> Removing".blue(), repo);
        uninstall_package(repo, true)?;
        println!("{} {}", "-> Removed".green(), repo);
    }
    if Path::new(CACHE_DIR).exists() {
        if let Err(error) = fs::remove_dir_all(CACHE_DIR) {
            println!(
                "{} WARNING: Could not remove cache: {error}",
                "WARNING:".yellow()
            );
        } else {
            println!("{} -> Cache removed.", "SUCCESS:".green());
        }
    }
    if Path::new(DB_PATH).exists() {
        if let Err(error) = fs::remove_file(DB_PATH) {
            println!(
                "{} WARNING: Could not remove registry: {error}",
                "WARNING:".yellow()
            );
        } else {
            println!("{} -> Registry removed.", "SUCCESS:".green());
        }
    }
    let temp_db = format!("{DB_PATH}.tmp");
    if Path::new(&temp_db).exists() {
        let _ = fs::remove_file(&temp_db);
    }
    if Path::new(MPKG_DIR).is_dir() {
        if let Ok(mut entries) = fs::read_dir(MPKG_DIR) {
            if entries.next().is_none() {
                let _ = fs::remove_dir(MPKG_DIR);
            }
        }
    }
    if path_in_list(&manager, BLACKLIST)?.is_some() {
        bail!("Final safety check failed. Manager was NOT removed.");
    }
    fs::remove_file(&manager).context("Could not remove mpkg manager")?;
    success("mpkg has been completely removed.");
    if !protected.is_empty() {
        println!(
            "\n{}",
            "Packages protected by --noclean were left installed.".green()
        );
    }
    println!("\nGoodbye.");
    Ok(())
}

pub fn update_all() -> Result<()> {
    header("Updating All Packages");
    let db = registry::load_db()?;
    if db.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }
    let packages: Vec<(String, bool)> = db
        .iter()
        .map(|(repo, entry)| (repo.clone(), entry.noclean))
        .collect();
    println!("\nFound {} installed package(s).\n", packages.len());
    for (repo, noclean) in packages {
        println!(
            "{} {}{}",
            "-> Updating".blue(),
            repo,
            if noclean { " [NO-CLEAN]" } else { "" }
        );
        install_package(&repo, noclean)?;
        println!("{} {}", "-> Finished updating".green(), repo);
    }
    success("All installed packages have been updated.");
    Ok(())
}

pub fn update_mpkg() -> Result<()> {
    header("Updating mpkg");
    println!("-> Opening a new Terminal window to run the mpkg updater...");
    let script = r#"tell application "Terminal"
    activate
    do script "curl -fsSL https://mexelrobi.github.io/mpkg/install.sh | bash | bash"
end tell"#;
    let status = Command::new("osascript")
        .args(["-e", script])
        .status()
        .context("Failed to launch new Terminal window via osascript")?;
    if !status.success() {
        bail!("Could not open new Terminal window.");
    }
    success("Updater launched in a new Terminal window.");
    Ok(())
}
