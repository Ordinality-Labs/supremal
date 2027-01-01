//! Policy and reconciliation for hosted Git pushes.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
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

    pub fn secret_matcher(&self) -> Option<SecretMatcher> {
        SecretMatcher::new(&self.secret_patterns)
    }

    pub fn check_content(&self, bytes: &[u8]) -> Result<(), PolicyDenial> {
        if let Some(matcher) = self.secret_matcher()
            && matcher.matches(bytes)
        {
            return Err(PolicyDenial::Secret);
        }
        Ok(())
    }
}

/// Compiled single-pass multi-pattern matcher for literal secret byte patterns.
///
/// Uses an Aho-Corasick automaton with a direct 256-entry root transition table
/// so non-matching bytes stay in the root state in O(1) time without external
/// dependencies.
#[derive(Clone, Debug)]
pub struct SecretMatcher {
    root_next: [u32; 256],
    nodes: Vec<AutomatonNode>,
}

#[derive(Clone, Debug, Default)]
struct AutomatonNode {
    edges: Vec<(u8, u32)>,
    fail: u32,
    matched: bool,
}

impl AutomatonNode {
    fn find_edge(&self, byte: u8) -> Option<u32> {
        self.edges
            .iter()
            .find_map(|&(b, next)| (b == byte).then_some(next))
    }
}

impl SecretMatcher {
    /// Build a compiled matcher from `patterns`, returning `None` if there are
    /// no nonempty patterns.
    pub fn new(patterns: &[Vec<u8>]) -> Option<Self> {
        let mut nodes = vec![AutomatonNode::default()];
        let mut has_pattern = false;

        for pattern in patterns {
            if pattern.is_empty() {
                continue;
            }
            has_pattern = true;
            let mut cur = 0usize;
            for &byte in pattern {
                if let Some(next) = nodes[cur].find_edge(byte) {
                    cur = next as usize;
                } else {
                    let next = nodes.len() as u32;
                    nodes.push(AutomatonNode::default());
                    nodes[cur].edges.push((byte, next));
                    cur = next as usize;
                }
            }
            nodes[cur].matched = true;
        }

        if !has_pattern {
            return None;
        }

        let mut root_next = [0u32; 256];
        let mut queue = VecDeque::new();
        for &(byte, child) in &nodes[0].edges {
            root_next[byte as usize] = child;
            queue.push_back(child);
        }

        while let Some(u) = queue.pop_front() {
            let edge_count = nodes[u as usize].edges.len();
            for edge_idx in 0..edge_count {
                let (byte, v) = nodes[u as usize].edges[edge_idx];
                let mut f = nodes[u as usize].fail;
                while f != 0 && nodes[f as usize].find_edge(byte).is_none() {
                    f = nodes[f as usize].fail;
                }
                let target = if f == 0 {
                    root_next[byte as usize]
                } else {
                    nodes[f as usize].find_edge(byte).unwrap_or(0)
                };
                nodes[v as usize].fail = target;
                if nodes[target as usize].matched {
                    nodes[v as usize].matched = true;
                }
                queue.push_back(v);
            }
        }

        Some(Self { root_next, nodes })
    }

    /// Scan `bytes` in a single pass, returning `true` if any pattern matches.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        let mut state = 0usize;
        for &byte in bytes {
            if state == 0 {
                state = self.root_next[byte as usize] as usize;
                if state != 0 && self.nodes[state].matched {
                    return true;
                }
                continue;
            }
            loop {
                if let Some(next) = self.nodes[state].find_edge(byte) {
                    state = next as usize;
                    if self.nodes[state].matched {
                        return true;
                    }
                    break;
                }
                state = self.nodes[state].fail as usize;
                if state == 0 {
                    state = self.root_next[byte as usize] as usize;
                    if state != 0 && self.nodes[state].matched {
                        return true;
                    }
                    break;
                }
            }
        }
        false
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

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_with_patterns(patterns: &[&[u8]]) -> PushPolicy {
        PushPolicy {
            protected_refs: Vec::new(),
            max_pack_bytes: u64::MAX,
            max_object_bytes: u64::MAX,
            secret_patterns: patterns.iter().map(|p| p.to_vec()).collect(),
            require_signed_commits: false,
        }
    }

    #[test]
    fn secret_matcher_ignores_empty_patterns() {
        let policy = policy_with_patterns(&[b""]);
        assert!(policy.secret_matcher().is_none());
        assert_eq!(policy.check_content(b"anything"), Ok(()));
    }

    #[test]
    fn secret_matcher_handles_overlapping_and_prefix_patterns() {
        let policy = policy_with_patterns(&[b"ababc", b"bab", b"xyz", b"c"]);
        assert_eq!(policy.check_content(b"plain text without needles"), Ok(()));
        assert_eq!(policy.check_content(b"ababd"), Err(PolicyDenial::Secret));
        assert_eq!(policy.check_content(b"zzxyz"), Err(PolicyDenial::Secret));
        assert_eq!(policy.check_content(b"c"), Err(PolicyDenial::Secret));

        let nested = policy_with_patterns(&[b"abcdef", b"bcd"]);
        assert_eq!(nested.check_content(b"xxbcdeyy"), Err(PolicyDenial::Secret));
        assert_eq!(nested.check_content(b"xxabceyy"), Ok(()));
    }

    #[test]
    fn secret_matcher_handles_failure_link_backtracking() {
        let policy = policy_with_patterns(&[b"aaaab", b"aab"]);
        assert_eq!(policy.check_content(b"aaaaaa"), Ok(()));
        assert_eq!(policy.check_content(b"aaaaaab"), Err(PolicyDenial::Secret));
    }
}
