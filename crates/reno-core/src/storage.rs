use crate::config::AppConfig;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("TOML deserialization error: {0}")]
    TomlDe(#[from] toml::de::Error),
}

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub filters_dir: PathBuf,
    pub certs_dir: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Self {
        let config_base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        let data_base = dirs::data_local_dir().unwrap_or_else(|| config_base.clone());
        let config_dir = config_base.join("renoadblock");
        let data_dir = data_base.join("renoadblock");
        Self {
            filters_dir: data_dir.join("filters"),
            certs_dir: data_dir.join("certs"),
            config_dir,
            data_dir,
        }
    }

    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            filters_dir: root.join("data").join("filters"),
            certs_dir: root.join("data").join("certs"),
        }
    }

    pub fn ensure_dirs(&self) -> Result<(), StorageError> {
        fs::create_dir_all(&self.config_dir)?;
        fs::create_dir_all(&self.data_dir)?;
        fs::create_dir_all(&self.filters_dir)?;
        fs::create_dir_all(&self.certs_dir)?;
        Ok(())
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn filter_cache_file(&self, id: &str) -> PathBuf {
        let safe: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.filters_dir.join(format!("{safe}.txt"))
    }

    pub fn load_config(&self) -> Result<AppConfig, StorageError> {
        let path = self.config_file();
        if !path.exists() {
            return Ok(AppConfig::default());
        }
        let raw = fs::read_to_string(&path)?;
        let cfg = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save_config(&self, cfg: &AppConfig) -> Result<(), StorageError> {
        self.ensure_dirs()?;
        let path = self.config_file();
        let tmp_path = path.with_extension("toml.tmp");
        let content = toml::to_string_pretty(cfg)?;
        fs::write(&tmp_path, content)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    }

    pub fn export_backup(&self, cfg: &AppConfig) -> Result<PathBuf, StorageError> {
        self.ensure_dirs()?;
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let out = self.data_dir.join(format!("renoadblock-backup-{ts}.toml"));
        let content = toml::to_string_pretty(cfg)?;
        fs::write(&out, content)?;
        Ok(out)
    }

    pub fn import_backup(&self, backup_path: &Path) -> Result<AppConfig, StorageError> {
        let raw = fs::read_to_string(backup_path)?;
        let cfg = toml::from_str(&raw)?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn atomic_config_save_and_reload() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("reno_core_test_{nonce}"));
        let paths = AppPaths::from_root(&dir);

        let mut cfg = AppConfig::default();
        cfg.proxy.port = 9999;
        cfg.allowlist.push("example.org".to_string());
        paths.save_config(&cfg).expect("save config");

        let reloaded = paths.load_config().expect("load config");
        assert_eq!(reloaded.proxy.port, 9999);
        assert_eq!(reloaded.allowlist, vec!["example.org".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }
}
