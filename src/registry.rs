use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::security::{CACHE_DIR, DB_PATH, MPKG_DIR};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageEntry {
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub noclean: bool,
    #[serde(default)]
    pub commit: Option<String>,
}

pub type Registry = HashMap<String, PackageEntry>;

pub fn init_system() -> Result<()> {
    fs::create_dir_all(MPKG_DIR).context("Could not create mpkg data directory")?;
    fs::create_dir_all(CACHE_DIR).context("Could not create mpkg cache directory")?;
    if !Path::new(DB_PATH).exists() {
        save_db(&Registry::new())?;
    }
    Ok(())
}

pub fn load_db() -> Result<Registry> {
    let path = Path::new(DB_PATH);
    if !path.exists() {
        return Ok(Registry::new());
    }
    let contents = fs::read_to_string(path).context("Could not read package registry")?;
    serde_json::from_str(&contents).context("Package registry contains invalid JSON")
}

pub fn save_db(db: &Registry) -> Result<()> {
    let temp = PathBuf::from(format!("{DB_PATH}.tmp"));
    let json = serde_json::to_vec_pretty(db).context("Could not serialize package registry")?;
    fs::write(&temp, json).context("Could not write temporary package registry")?;
    fs::rename(&temp, DB_PATH).context("Could not atomically replace package registry")?;
    Ok(())
}
