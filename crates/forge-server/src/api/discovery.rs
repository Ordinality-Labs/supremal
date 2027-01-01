//! Local service discovery file beside the SQLite database.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryInfo {
    pub address: SocketAddr,
    pub pid: u32,
    pub db: PathBuf,
    pub session_token: String,
}

/// Canonicalize a database path consistently even if the file does not yet exist.
pub fn canonical_db_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = path.canonicalize() {
        return canonical;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| p.canonicalize().ok())
        .or_else(|| std::env::current_dir().ok());
    match (parent, path.file_name()) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => path.to_owned(),
    }
}

/// Sidecar discovery file path beside the database (`<db>.serve.json`).
pub fn discovery_path(db: &Path) -> PathBuf {
    let canonical = canonical_db_path(db);
    let mut name = canonical.into_os_string();
    name.push(".serve.json");
    PathBuf::from(name)
}

/// Guard that removes the discovery file on clean server shutdown if it still
/// belongs to this server instance.
pub struct DiscoveryGuard {
    path: PathBuf,
    pid: u32,
    token: String,
}

impl DiscoveryGuard {
    pub fn write(db: &Path, addr: SocketAddr, token: &str) -> io::Result<Self> {
        let canonical = canonical_db_path(db);
        let path = discovery_path(&canonical);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let pid = std::process::id();
        let payload = json!({
            "address": addr.to_string(),
            "pid": pid,
            "db": canonical.to_string_lossy(),
            "session_token": token,
        })
        .to_string();

        let mut entropy = [0u8; 8];
        getrandom::fill(&mut entropy).map_err(|err| io::Error::other(err.to_string()))?;
        let suffix: String = entropy.iter().map(|b| format!("{b:02x}")).collect();
        let mut tmp_name = path.as_os_str().to_owned();
        tmp_name.push(format!(".tmp-{pid}-{suffix}"));
        let tmp_path = PathBuf::from(tmp_name);

        let write_result = (|| -> io::Result<()> {
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
            drop(file);
            #[cfg(windows)]
            {
                let _ = fs::remove_file(&path);
            }
            fs::rename(&tmp_path, &path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(Self {
            path,
            pid,
            token: token.to_owned(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DiscoveryGuard {
    fn drop(&mut self) {
        if let Some(current) = read_discovery_file(&self.path)
            && current.pid == self.pid
            && current.session_token == self.token
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Read and validate the discovery file beside `db`.
pub fn read_discovery(db: &Path) -> Option<DiscoveryInfo> {
    let path = discovery_path(db);
    let info = read_discovery_file(&path)?;
    if !info.address.ip().is_loopback() || info.session_token.is_empty() {
        return None;
    }
    if canonical_db_path(&info.db) != canonical_db_path(db) {
        return None;
    }
    Some(info)
}

/// Remove a stale discovery file if it still contains `expected_token`.
pub fn remove_stale_discovery(db: &Path, expected_token: &str) {
    let path = discovery_path(db);
    if let Some(current) = read_discovery_file(&path)
        && current.session_token == expected_token
    {
        let _ = fs::remove_file(&path);
    }
}

fn read_discovery_file(path: &Path) -> Option<DiscoveryInfo> {
    let raw = fs::read(path).ok()?;
    let value: Value = serde_json::from_slice(&raw).ok()?;
    let address = value.get("address")?.as_str()?.parse::<SocketAddr>().ok()?;
    let pid = u32::try_from(value.get("pid")?.as_u64()?).ok()?;
    let db = PathBuf::from(value.get("db")?.as_str()?);
    let session_token = value.get("session_token")?.as_str()?.to_owned();
    Some(DiscoveryInfo {
        address,
        pid,
        db,
        session_token,
    })
}
