use anyhow::{bail, Context, Result};
use colored::Colorize;
use serde::Deserialize;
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

#[derive(Debug, Deserialize)]
struct PackageInfo {
    script: Option<ScriptInfo>,
    #[serde(default)]
    unavailable: Vec<UnavailableInfo>,
}

#[derive(Debug, Deserialize)]
struct ScriptInfo {
    name: Option<String>,
    run: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct UnavailableInfo {
    path: String,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    os_versions: Vec<String>,
}

#[derive(Debug)]
struct ResolvedScript {
    name: String,
    run: String,
    configured: bool,
}

fn validate_script_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        bail!("Invalid script name in mpkginfo: {name}");
    }
    Ok(())
}

fn validate_os_version(version: &str) -> Result<()> {
    if version.is_empty()
        || version
            .split('.')
            .any(|part| part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()))
    {
        bail!("Invalid macOS version in mpkginfo: {version}");
    }
    Ok(())
}

fn load_package_info(target: &Path) -> Result<(ResolvedScript, Vec<UnavailableInfo>)> {
    let info_path = target.join("mpkginfo");
    if !info_path.exists() {
        return Ok((
            ResolvedScript {
                name: "mpkgexec".to_string(),
                run: "post".to_string(),
                configured: false,
            },
            Vec::new(),
        ));
    }
    if info_path.is_symlink() {
        bail!("The 'mpkginfo' file must not be a symlink.");
    }
    let contents = fs::read_to_string(&info_path).context("Could not read mpkginfo")?;
    let info: PackageInfo = toml::from_str(&contents).context("mpkginfo contains invalid TOML")?;
    let script = match info.script {
        Some(script) => {
            let name = script.name.unwrap_or_else(|| "mpkgexec".to_string());
            validate_script_name(&name)?;
            let run = script.run.unwrap_or_else(|| "post".to_string());
            if run != "pre" && run != "post" {
                bail!("Invalid script run mode in mpkginfo: {run}");
            }
            ResolvedScript {
                name,
                run,
                configured: true,
            }
        }
        None => ResolvedScript {
            name: "mpkgexec".to_string(),
            run: "post".to_string(),
            configured: false,
        },
    };
    for unavailable in &info.unavailable {
        if unavailable.path.is_empty() {
            bail!("An unavailable path in mpkginfo cannot be empty.");
        }
        validate_package_rel_path(&unavailable.path)?;
        if unavailable.os_versions.is_empty() {
            bail!(
                "Unavailable path '{}' must specify at least one os_versions entry.",
                unavailable.path
            );
        }
        for version in &unavailable.os_versions {
            validate_os_version(version)?;
        }
    }
    Ok((script, info.unavailable))
}

fn current_macos_version() -> Result<String> {
    let output = Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .context("Could not determine macOS version with sw_vers")?;
    if !output.status.success() {
        bail!("sw_vers could not determine the macOS version.");
    }

    let version = String::from_utf8(output.stdout)
        .context("sw_vers returned a non-UTF-8 macOS version")?
        .trim()
        .to_string();
    validate_os_version(&version)?;
    Ok(version)
}

fn git_output(target: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(target)
        .args(args)
        .output()
        .context("Failed to run git")
}

fn git_head_commit(target: &Path) -> Result<String> {
    let output = git_output(target, &["rev-parse", "HEAD"])?;
    if !output.status.success() {
        bail!("Could not determine repository HEAD commit.");
    }
    let commit = String::from_utf8(output.stdout)
        .context("git returned a non-UTF-8 commit hash")?
        .trim()
        .to_string();
    if commit.is_empty() {
        bail!("git returned an empty commit hash.");
    }
    Ok(commit)
}

fn clone_repo(repo: &str, target: &Path) -> Result<()> {
    let url = format!("https://github.com/{repo}.git");
    println!("-> Cloning repository from {url}...");
    let status = Command::new("git")
        .args(["clone", "--depth", "1"])
        .arg(&url)
        .arg(target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Failed to run git")?;
    if !status.success() {
        bail!("Failed to clone repository. Check the repository name or network connection.");
    }
    Ok(())
}

fn refresh_repo(repo: &str, target: &Path) -> Result<String> {
    let git_dir = target.join(".git");
    if target.exists() && git_dir.is_dir() {
        let status = Command::new("git")
            .args(["-C"])
            .arg(target)
            .args(["pull", "--ff-only", "--depth", "1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("Failed to run git pull")?;
        if status.success() {
            return git_head_commit(target);
        }
        println!(
            "{} Pull failed for {repo}; deleting cache and cloning fresh.",
            "WARNING:".yellow()
        );
        fs::remove_dir_all(target).with_context(|| {
            format!(
                "Could not delete failed cache repository {}",
                target.display()
            )
        })?;
    } else if target.exists() {
        println!(
            "{} Cache repository for {repo} has no .git; deleting and cloning fresh.",
            "WARNING:".yellow()
        );
        fs::remove_dir_all(target)
            .with_context(|| format!("Could not delete cache repository {}", target.display()))?;
    }
    clone_repo(repo, target)?;
    git_head_commit(target)
}

fn update_check_cache_dir() -> Result<PathBuf> {
    let path = if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".cache/mpkg/update-check")
    } else {
        std::env::temp_dir().join("mpkg-update-check")
    };
    fs::create_dir_all(&path).with_context(|| {
        format!(
            "Could not create update-check cache directory {}",
            path.display()
        )
    })?;
    Ok(path)
}

fn git_is_ancestor(target: &Path, ancestor: &str, descendant: &str) -> Result<Option<bool>> {
    let output = git_output(
        target,
        &["merge-base", "--is-ancestor", ancestor, descendant],
    )?;
    match output.status.code() {
        Some(0) => Ok(Some(true)),
        Some(1) => Ok(Some(false)),
        _ => bail!("git merge-base failed while comparing commits."),
    }
}

fn relevant_change_since(
    target: &Path,
    saved: &str,
    head: &str,
    script_name: &str,
) -> Result<bool> {
    let fetch = Command::new("git")
        .args(["-C"])
        .arg(target)
        .args(["fetch", "--depth", "1", "origin", saved])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("Failed to fetch saved commit")?;
    if !fetch.success() {
        return Ok(true);
    }
    if git_is_ancestor(target, saved, head)? == Some(false) {
        if git_is_ancestor(target, head, saved)? == Some(true) {
            return Ok(false);
        }
        return Ok(true);
    }
    let output = git_output(
        target,
        &[
            "diff",
            "--name-only",
            saved,
            head,
            "--",
            "mpkg",
            "mpkginfo",
            "mpkgexec",
            script_name,
        ],
    )?;
    if !output.status.success() {
        bail!("Could not compare saved and remote commits.");
    }
    Ok(!output.stdout.is_empty())
}

pub fn check_for_updates() -> Result<()> {
    header("Checking for Updates");
    let db = registry::load_db()?;
    if db.is_empty() {
        println!("No packages installed.");
        return Ok(());
    }
    let update_cache = update_check_cache_dir()?;
    let mut errors = Vec::new();
    for (repo, entry) in &db {
        let target = update_cache.join(repo.replace('/', "_"));
        let head = match refresh_repo(repo, &target) {
            Ok(head) => head,
            Err(error) => {
                println!("{} Could not check {repo}: {error:#}", "ERROR:".red());
                errors.push(format!("{repo}: {error:#}"));
                continue;
            }
        };
        let Some(saved) = entry.commit.as_deref() else {
            println!(
                "{} {repo}: update available (no saved commit hash)",
                "UPDATE:".yellow()
            );
            continue;
        };
        if saved == head {
            println!("{} {repo}: up to date ({head})", "OK:".green());
            continue;
        }
        let script_name = match load_package_info(&target) {
            Ok((script, _)) => script.name,
            Err(error) => {
                println!("{} Could not check {repo}: {error:#}", "ERROR:".red());
                errors.push(format!("{repo}: {error:#}"));
                continue;
            }
        };
        match relevant_change_since(&target, saved, &head, &script_name) {
            Ok(true) => println!(
                "{} {repo}: update available ({saved} -> {head})",
                "UPDATE:".yellow()
            ),
            Ok(false) => println!("{} {repo}: up to date ({head})", "OK:".green()),
            Err(error) => {
                println!("{} Could not check {repo}: {error:#}", "ERROR:".red());
                errors.push(format!("{repo}: {error:#}"));
            }
        }
    }
    if errors.is_empty() {
        success("Update check completed.");
        Ok(())
    } else {
        bail!("Update check failed for {} package(s).", errors.len());
    }
}

fn os_version_matches(current: &str, rule: &str) -> bool {
    let current: Vec<_> = current.split('.').collect();
    let rule: Vec<_> = rule.split('.').collect();
    current
        .iter()
        .zip(rule.iter())
        .all(|(current, rule)| current == rule)
        && (rule.len() == 1 || rule.len() == 2 || current.len() == rule.len())
}

fn unavailable_path_matches(rel: &str, rule: &UnavailableInfo) -> bool {
    if rule.recursive {
        rel == rule.path || rel.starts_with(&format!("{}/", rule.path))
    } else {
        rel == rule.path
    }
}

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

fn analyze_package(
    source: &Path,
    unavailable: &[UnavailableInfo],
    macos_version: Option<&str>,
) -> Result<Vec<(PathBuf, PathBuf)>> {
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
        if let Some(rule) = unavailable.iter().find(|rule| {
            unavailable_path_matches(&rel, rule)
                && macos_version.is_some_and(|current| {
                    rule.os_versions
                        .iter()
                        .any(|v| os_version_matches(current, v))
                })
        }) {
            println!(
                "{} Skipped unavailable package path: {} (macOS {}, rule {})",
                "WARNING:".yellow(),
                rel,
                macos_version.unwrap_or("unknown"),
                rule.path
            );
            continue;
        }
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

    let target = Path::new(CACHE_DIR).join(repo.replace('/', "_"));
    if target.exists() {
        fs::remove_dir_all(&target)?;
    }
    clone_repo(&repo, &target)?;
    let commit = git_head_commit(&target)?;
    let source = target.join("mpkg");
    if !source.is_dir() {
        bail!("The 'mpkg' directory was not found inside the repository.");
    }
    let (script, unavailable) = load_package_info(&target)?;
    let script_path = target.join(&script.name);
    if script_path.is_symlink() {
        bail!("The '{}' file must not be a symlink.", script.name);
    }
    let has_script = script_path.is_file();
    if script.configured && !has_script {
        bail!("Configured script '{}' was not found.", script.name);
    }
    let macos_version = if unavailable.is_empty() {
        None
    } else {
        Some(current_macos_version()?)
    };
    let files = analyze_package(&source, &unavailable, macos_version.as_deref())?;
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
    if has_script {
        println!(
            "  {} {} (will run {})",
            "[SCRIPT]".blue(),
            script.name,
            if script.run == "pre" {
                "pre-install"
            } else {
                "post-install"
            }
        );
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
    if has_script && script.run == "pre" {
        println!("-> Running pre-install script ({})...", script.name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
                .context("Could not chmod pre-install script")?;
        }
        strip_quarantine(&script_path);
        match Command::new(&script_path).status() {
            Ok(status) if status.success() => {
                println!("-> Pre-install script finished successfully.")
            }
            Ok(status) => bail!(
                "Pre-install script exited with an error (status {}).",
                status
            ),
            Err(error) => bail!("Could not run pre-install script: {error}"),
        }
    }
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
    if has_script && script.run == "post" {
        println!("-> Running post-install script ({})...", script.name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
                .context("Could not chmod post-install script")?;
        }
        strip_quarantine(&script_path);
        match Command::new(&script_path).status() {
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
            commit: Some(commit),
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
    do script "curl -fsSL https://mexelrobi.github.io/mpkg/install.sh | bash"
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

#[cfg(test)]
mod tests {
    use super::{os_version_matches, unavailable_path_matches, UnavailableInfo};

    #[test]
    fn macos_version_rules_match_prefix_or_exact() {
        assert!(os_version_matches("15.0.1", "15"));
        assert!(os_version_matches("15.0.1", "15.0"));
        assert!(os_version_matches("15.0.1", "15.0.1"));
        assert!(!os_version_matches("15.0.2", "15.0.1"));
        assert!(!os_version_matches("15.1.0", "15.0"));
    }

    #[test]
    fn unavailable_recursive_rule_matches_descendants_only_when_enabled() {
        let exact = UnavailableInfo {
            path: "usr/local/bin/example".to_string(),
            recursive: false,
            os_versions: vec!["15.0".to_string()],
        };
        let recursive = UnavailableInfo {
            recursive: true,
            ..exact.clone()
        };
        assert!(unavailable_path_matches("usr/local/bin/example", &exact));
        assert!(!unavailable_path_matches(
            "usr/local/bin/example/child",
            &exact
        ));
        assert!(unavailable_path_matches(
            "usr/local/bin/example/child",
            &recursive
        ));
    }
}
