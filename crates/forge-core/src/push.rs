//! Ref publication and reconciliation for hosted Git pushes.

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
