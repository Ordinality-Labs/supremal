//! Policy and reconciliation for hosted Git pushes.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefUpdate {
    pub name: String,
    pub expected: Option<String>,
    pub new: Option<String>,
}

pub type Refs = BTreeMap<String, String>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    Unpublished,
    Published,
    Diverged,
}

pub fn publication(updates: &[RefUpdate], git: &Refs) -> Publication {
    if updates
        .iter()
        .all(|update| update.new.as_ref() == git.get(&update.name))
    {
        Publication::Published
    } else if updates.iter().all(|update| update.matches(git)) {
        Publication::Unpublished
    } else {
        Publication::Diverged
    }
}

impl RefUpdate {
    pub fn matches(&self, refs: &Refs) -> bool {
        refs.get(&self.name) == self.expected.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushAccess {
    pub actor: String,
    pub can_write: bool,
    pub can_update_protected_refs: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushPolicy {
    pub protected_refs: Vec<String>,
    pub max_pack_bytes: u64,
    pub max_object_bytes: u64,
    /// Nonempty literal patterns matched against incoming object data.
    pub secret_patterns: Vec<Vec<u8>>,
    pub require_signed_commits: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDenial {
    ProtectedRef,
    PackTooLarge,
    ObjectTooLarge,
    Secret,
    SignatureRequired,
}

impl PushPolicy {
    pub fn check_refs(
        &self,
        access: &PushAccess,
        updates: &[RefUpdate],
    ) -> Result<(), PolicyDenial> {
        if !access.can_update_protected_refs
            && updates
                .iter()
                .any(|update| self.protected_refs.contains(&update.name))
        {
            return Err(PolicyDenial::ProtectedRef);
        }
        Ok(())
    }

    pub fn check_pack_size(&self, bytes: u64) -> Result<(), PolicyDenial> {
        if bytes > self.max_pack_bytes {
            return Err(PolicyDenial::PackTooLarge);
        }
        Ok(())
    }

    pub fn check_object_size(&self, bytes: u64) -> Result<(), PolicyDenial> {
        if bytes > self.max_object_bytes {
            return Err(PolicyDenial::ObjectTooLarge);
        }
        Ok(())
    }

    pub fn check_content(&self, bytes: &[u8]) -> Result<(), PolicyDenial> {
        if !matches!(
            crate::write_policy::scan_blob_for_secrets(bytes),
            crate::write_policy::SecretScanResult::Clean
        ) {
            return Err(PolicyDenial::Secret);
        }
        if self.secret_patterns.iter().any(|pattern| {
            !pattern.is_empty() && bytes.windows(pattern.len()).any(|window| window == pattern)
        }) {
            return Err(PolicyDenial::Secret);
        }
        Ok(())
    }
}

/// Differences to apply to a replica of Git's refs, never to Git itself.
pub fn reconcile_refs(stored: &Refs, git: &Refs) -> Vec<RefUpdate> {
    let mut updates = Vec::new();
    for (name, oid) in stored {
        if !git.contains_key(name) {
            updates.push(RefUpdate {
                name: name.clone(),
                expected: Some(oid.clone()),
                new: None,
            });
        }
    }
    for (name, oid) in git {
        if stored.get(name) != Some(oid) {
            updates.push(RefUpdate {
                name: name.clone(),
                expected: stored.get(name).cloned(),
                new: Some(oid.clone()),
            });
        }
    }
    updates
}
