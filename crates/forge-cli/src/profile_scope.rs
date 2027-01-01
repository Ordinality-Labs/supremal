use std::env;
use std::path::{Path, PathBuf};

use forge_store::profile::Profile;
use forge_store::{SqliteStore, StoreError};

use crate::DEFAULT_STORE_PATH;

#[derive(Debug, Clone)]
pub(crate) struct ResolvedStore {
    pub(crate) path: PathBuf,
    pub(crate) profile: Option<Profile>,
}

#[derive(Debug)]
pub(crate) enum ProfileScopeError {
    Conflict,
    InvalidProfile(String),
}

impl std::fmt::Display for ProfileScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict => {
                write!(f, "cannot combine --profile with an explicit database path")
            }
            Self::InvalidProfile(message) => write!(f, "{message}"),
        }
    }
}

pub(crate) fn data_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    env::var_os("SUP_DATA_DIR").map_or_else(|| PathBuf::from(".supremal"), PathBuf::from)
}

pub(crate) fn env_profile() -> Option<String> {
    env::var("SUP_PROFILE")
        .ok()
        .filter(|value| !value.trim().is_empty())
}

pub(crate) fn resolve_profile(
    explicit_profile: Option<&str>,
    data_dir: Option<&Path>,
) -> Result<Option<Profile>, ProfileScopeError> {
    let name = explicit_profile.map(str::to_owned).or_else(env_profile);
    let Some(name) = name else {
        return Ok(None);
    };
    let root = data_root(data_dir);
    Profile::new(&root, &name)
        .map(Some)
        .map_err(store_err_to_scope_err)
}

/// Resolve a CLI store path from `--profile` / `SUP_PROFILE` or `--db` / `--store`.
///
/// Rejects passing both `--profile` and an explicit `--db`/`--store` flag.
/// When neither is specified, falls back to `SUP_PROFILE`, then optionally
/// `SUP_STORE_PATH` (`use_configured_env_store`), and finally `DEFAULT_STORE_PATH`.
pub(crate) fn resolve_store(
    explicit_profile: Option<&str>,
    explicit_store: Option<&Path>,
    data_dir: Option<&Path>,
    use_configured_env_store: bool,
) -> Result<ResolvedStore, ProfileScopeError> {
    if explicit_profile.is_some() && explicit_store.is_some() {
        return Err(ProfileScopeError::Conflict);
    }
    if let Some(store_path) = explicit_store {
        let profile = Profile::from_database(store_path);
        return Ok(ResolvedStore {
            path: store_path.to_path_buf(),
            profile,
        });
    }
    if let Some(profile) = resolve_profile(explicit_profile, data_dir)? {
        return Ok(ResolvedStore {
            path: profile.database(),
            profile: Some(profile),
        });
    }
    let path = if use_configured_env_store {
        SqliteStore::configured_path().unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
    } else {
        PathBuf::from(DEFAULT_STORE_PATH)
    };
    let profile = Profile::from_database(&path);
    Ok(ResolvedStore { path, profile })
}

fn store_err_to_scope_err(err: StoreError) -> ProfileScopeError {
    ProfileScopeError::InvalidProfile(err.to_string())
}
