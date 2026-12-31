//! Runtime discovery descriptor and per-run session token management.
//!
//! The descriptor lives beside the SQLite database file (`<db>.server.json`)
//! with owner-only filesystem permissions so local CLI commands can discover
//! and authenticate to the active `forge-server` instance.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::sha256_hex;

/// Runtime discovery descriptor written by a running `forge-server`.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerDescriptor {
    pub version: u32,
    pub pid: u32,
    pub addr: String,
    pub token: String,
    pub db_path: String,
}

impl fmt::Debug for ServerDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerDescriptor")
            .field("version", &self.version)
            .field("pid", &self.pid)
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .field("db_path", &self.db_path)
            .finish()
    }
}

/// Return the runtime discovery descriptor path beside `db_path`.
pub fn descriptor_path_for(db_path: &Path) -> PathBuf {
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db_path.with_file_name(format!("{file_name}.server.json"))
}

/// Generate a 256-bit (64 lowercase hex characters) per-run session token.
pub fn generate_session_token() -> String {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut bytes = [0_u8; 32];
        if let Ok(mut file) = fs::File::open("/dev/urandom")
            && file.read_exact(&mut bytes).is_ok()
        {
            return hex_encode(&bytes);
        }
    }

    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut seed_material = Vec::with_capacity(64);
    seed_material.extend_from_slice(&std::process::id().to_le_bytes());
    seed_material.extend_from_slice(&seq.to_le_bytes());
    for i in 0..6_u64 {
        let state = RandomState::new();
        let mut hasher = state.build_hasher();
        hasher.write_u64(i);
        hasher.write_u64(seq);
        seed_material.extend_from_slice(&hasher.finish().to_le_bytes());
    }
    sha256_hex(&seed_material)
}

#[cfg(unix)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Atomically write the runtime discovery descriptor with owner-only permissions.
pub fn write_descriptor(db_path: &Path, descriptor: &ServerDescriptor) -> io::Result<PathBuf> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let path = descriptor_path_for(db_path);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db.server.json");
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}", std::process::id()));

    let payload = serde_json::json!({
        "version": descriptor.version,
        "pid": descriptor.pid,
        "addr": descriptor.addr,
        "token": descriptor.token,
        "db_path": descriptor.db_path,
    })
    .to_string();

    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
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
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, &path)?;
    Ok(path)
}

/// Read the runtime discovery descriptor beside `db_path`, if present.
pub fn read_descriptor(db_path: &Path) -> Result<Option<ServerDescriptor>, String> {
    let path = descriptor_path_for(db_path);
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("failed to read discovery descriptor: {err}")),
    };

    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|err| format!("corrupt discovery descriptor JSON: {err}"))?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "discovery descriptor missing numeric version".to_owned())?;
    let pid = value
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| "discovery descriptor missing numeric pid".to_owned())?;
    let addr = value
        .get("addr")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "discovery descriptor missing addr".to_owned())?
        .to_owned();
    let token = value
        .get("token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "discovery descriptor missing token".to_owned())?
        .to_owned();
    let stored_db_path = value
        .get("db_path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();

    Ok(Some(ServerDescriptor {
        version,
        pid,
        addr,
        token,
        db_path: stored_db_path,
    }))
}

/// Remove the runtime discovery descriptor if it exists.
pub fn remove_descriptor(db_path: &Path) {
    let path = descriptor_path_for(db_path);
    let _ = fs::remove_file(path);
}
