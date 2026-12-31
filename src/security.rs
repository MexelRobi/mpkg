use anyhow::{bail, Result};
use std::io;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const DB_PATH: &str = "/usr/local/var/mpkg/registry.json";
pub const CACHE_DIR: &str = "/usr/local/var/mpkg/cache";
pub const MPKG_DIR: &str = "/usr/local/var/mpkg";

pub const BLACKLIST: &[&str] = &[
    "/System",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/private/var/vm",
    "/etc/master.passwd",
];

pub const ASK_LIST: &[&str] = &[
    "/Applications",
    "/Library",
    "/usr/local/bin",
    "/usr/local/lib",
];

pub const MPKG_PROTECTED: &[&str] = &[DB_PATH, CACHE_DIR];

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("Destination path is not absolute.")]
    NotAbsolute,
    #[error("Unsafe package path detected: {0}")]
    UnsafePackagePath(String),
    #[error("Package path escapes filesystem root: {0}")]
    EscapesRoot(String),
}

pub fn has_traversal(path: &str) -> bool {
    if path.contains('\0') || path.contains('\\') || Path::new(path).is_absolute() {
        return true;
    }
    Path::new(path)
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

fn canonical_deepest_with_depth(path: &Path, depth: usize) -> Result<PathBuf> {
    if depth > 40 {
        bail!(
            "Too many levels of symbolic links while resolving {}",
            path.display()
        );
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut existing = absolute.as_path();
    let mut suffix = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(canonical) => {
                let mut resolved = canonical;
                for component in suffix.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match existing.symlink_metadata() {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let target = existing.read_link()?;
                        let target = if target.is_absolute() {
                            target
                        } else {
                            existing.parent().unwrap_or(Path::new("/")).join(target)
                        };
                        let mut resolved = canonical_deepest_with_depth(&target, depth + 1)?;
                        for component in suffix.iter().rev() {
                            resolved.push(component);
                        }
                        return Ok(resolved);
                    }
                    Ok(_) => {}
                    Err(symlink_error) if symlink_error.kind() == io::ErrorKind::NotFound => {}
                    Err(symlink_error) => {
                        bail!(
                            "Could not inspect path {}: {symlink_error}",
                            absolute.display()
                        );
                    }
                }
                if let Some(name) = existing.file_name() {
                    suffix.push(name.to_os_string());
                } else {
                    bail!("Could not resolve path: {}", absolute.display());
                }
                existing = match existing.parent() {
                    Some(parent) => parent,
                    None => bail!("Could not resolve path: {}", absolute.display()),
                };
            }
            Err(error) => {
                bail!("Could not canonicalize {}: {error}", absolute.display());
            }
        }
    }
}

pub fn canonical_deepest(path: &Path) -> Result<PathBuf> {
    canonical_deepest_with_depth(path, 0)
}

pub fn normalize_path(path: &Path) -> Result<PathBuf> {
    canonical_deepest(path)
}

pub fn is_same_or_inside(path: &Path, directory: &Path) -> Result<bool> {
    let path = normalize_path(path)?;
    let directory = normalize_path(directory)?;
    Ok(path == directory || path.starts_with(&directory))
}

pub fn path_in_list(path: &Path, path_list: &[&str]) -> Result<Option<String>> {
    let path = normalize_path(path)?;
    for protected in path_list {
        let protected_path = normalize_path(Path::new(protected))?;
        if path == protected_path || path.starts_with(&protected_path) {
            return Ok(Some((*protected).to_string()));
        }
    }
    Ok(None)
}

pub fn check_path_security(dest: &Path) -> Result<(String, Option<String>)> {
    if !dest.is_absolute() {
        return Ok((
            "BLOCKED".to_string(),
            Some(SecurityError::NotAbsolute.to_string()),
        ));
    }
    let dest = normalize_path(dest)?;
    if let Some(blocked) = path_in_list(&dest, BLACKLIST)? {
        return Ok((
            "BLOCKED".to_string(),
            Some(format!(
                "path is inside blacklisted system directory: {blocked}"
            )),
        ));
    }
    if let Some(protected) = path_in_list(&dest, MPKG_PROTECTED)? {
        return Ok((
            "ASK".to_string(),
            Some(format!("path modifies mpkg protected area: {protected}")),
        ));
    }
    if let Some(sensitive) = path_in_list(&dest, ASK_LIST)? {
        return Ok((
            "ASK".to_string(),
            Some(format!("path is inside sensitive directory: {sensitive}")),
        ));
    }
    Ok(("OK".to_string(), None))
}

pub fn validate_package_rel_path(rel: &str) -> Result<()> {
    if has_traversal(rel) {
        return Err(SecurityError::UnsafePackagePath(rel.to_string()).into());
    }
    let normalized = Path::new(rel)
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if normalized != rel {
        return Err(SecurityError::UnsafePackagePath(rel.to_string()).into());
    }
    Ok(())
}
