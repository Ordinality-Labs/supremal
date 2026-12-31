//! Rules and budgets for derived numeric files.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivedRuleKind {
    Regenerate,
    AddDifferences,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedFileRule {
    pub path: String,
    pub kind: DerivedRuleKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedRefusal {
    InvalidPath { path: String },
    UnlistedPath { path: String },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConflictRulePlan {
    pub matched: Vec<DerivedFileRule>,
    pub refused: Vec<DerivedRefusal>,
}

impl ConflictRulePlan {
    pub fn is_resolvable(&self) -> bool {
        !self.matched.is_empty() && self.refused.is_empty()
    }
}

/// Validate that a path is a normalized, repo-relative path without traversal
/// segments, drive/UNC prefixes, control characters, or `.git` components.
pub fn is_safe_repo_path(path: &str) -> bool {
    !path.contains(['\\', ':', '\0', '\r', '\n'])
        && path.split('/').all(|part| {
            !part.is_empty() && !part.ends_with(['.', ' ']) && !part.eq_ignore_ascii_case(".git")
        })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DerivedFileConfig {
    pub files: Vec<DerivedFileRule>,
}

impl DerivedFileConfig {
    pub fn rule_for(&self, path: &str) -> Option<&DerivedFileRule> {
        if !is_safe_repo_path(path) {
            return None;
        }
        self.files.iter().find(|rule| rule.path == path)
    }

    /// Classify conflicting paths against the trusted trunk allowlist.
    /// Invalid or traversal paths and unlisted paths are returned as refusals.
    pub fn evaluate_conflicts<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> ConflictRulePlan {
        let unique: BTreeSet<&str> = paths.into_iter().collect();
        let mut plan = ConflictRulePlan::default();
        for path in unique {
            if !is_safe_repo_path(path) {
                plan.refused.push(DerivedRefusal::InvalidPath {
                    path: String::from(path),
                });
            } else if let Some(rule) = self.rule_for(path) {
                plan.matched.push(rule.clone());
            } else {
                plan.refused.push(DerivedRefusal::UnlistedPath {
                    path: String::from(path),
                });
            }
        }
        plan
    }
}

pub type NumericTable<K> = BTreeMap<K, u64>;

#[derive(Debug, PartialEq, Eq)]
pub enum InvalidBudget<K> {
    Negative(K),
    Overflow(K),
}

/// Add each change's signed delta to trunk. An absent key has value zero.
pub fn add_differences<K: Ord + Clone>(
    trunk: &NumericTable<K>,
    changes: &[(&NumericTable<K>, &NumericTable<K>)],
) -> Result<NumericTable<K>, InvalidBudget<K>> {
    let mut totals: BTreeMap<K, i128> = trunk
        .iter()
        .map(|(key, &value)| (key.clone(), i128::from(value)))
        .collect();
    for (base, head) in changes {
        for (key, &value) in *base {
            let entry = totals.entry(key.clone()).or_default();
            *entry -= i128::from(value);
        }
        for (key, &value) in *head {
            let entry = totals.entry(key.clone()).or_default();
            *entry += i128::from(value);
        }
    }
    totals
        .into_iter()
        .map(|(key, total)| {
            if total < 0 {
                return Err(InvalidBudget::Negative(key));
            }
            let Ok(value) = u64::try_from(total) else {
                return Err(InvalidBudget::Overflow(key));
            };
            let keep = value != 0
                || ((trunk.contains_key(&key)
                    || changes.iter().any(|(_, head)| head.contains_key(&key)))
                    && !changes
                        .iter()
                        .any(|(base, head)| base.contains_key(&key) && !head.contains_key(&key)));
            Ok(keep.then_some((key, value)))
        })
        .filter_map(Result::transpose)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct LooserCap<K> {
    pub key: K,
    pub allowed: u64,
    pub proposed: u64,
}

/// Reject every cap above the budget, including positive caps on new keys.
pub fn check_looseness<K: Ord + Clone>(
    allowed: &NumericTable<K>,
    proposed: &NumericTable<K>,
) -> Result<(), Vec<LooserCap<K>>> {
    let violations: Vec<_> = proposed
        .iter()
        .filter_map(|(key, &proposed)| {
            let allowed = allowed.get(key).copied().unwrap_or(0);
            (proposed > allowed).then(|| LooserCap {
                key: key.clone(),
                allowed,
                proposed,
            })
        })
        .collect();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn adds_each_change_from_its_own_base_in_either_order() {
        let trunk = NumericTable::from([("a", 8), ("b", 1), ("zero", 0)]);
        let first_base = NumericTable::from([("a", 6), ("b", 1)]);
        let first_head = NumericTable::from([("a", 9)]);
        let second_base = NumericTable::from([("a", 10)]);
        let second_head = NumericTable::from([("a", 9), ("c", 2)]);
        let first = (&first_base, &first_head);
        let second = (&second_base, &second_head);
        let expected = Ok(NumericTable::from([("a", 10), ("c", 2), ("zero", 0)]));
        assert_eq!(add_differences(&trunk, &[first, second]), expected);
        assert_eq!(add_differences(&trunk, &[second, first]), expected);
    }

    #[test]
    fn empty_changes_leave_trunk_unchanged() {
        let trunk = NumericTable::from([("zero", 0)]);
        assert_eq!(add_differences(&trunk, &[]), Ok(trunk));
        assert_eq!(
            add_differences::<&str>(&NumericTable::new(), &[]),
            Ok(NumericTable::new())
        );
    }

    #[test]
    fn rejects_out_of_range_final_budgets_but_not_intermediate_totals() {
        let empty = NumericTable::new();
        let max = NumericTable::from([("a", u64::MAX)]);
        let one = NumericTable::from([("a", 1)]);
        assert_eq!(
            add_differences(&empty, &[(&one, &empty)]),
            Err(InvalidBudget::Negative("a"))
        );
        assert_eq!(
            add_differences(&max, &[(&empty, &one)]),
            Err(InvalidBudget::Overflow("a"))
        );
        assert_eq!(
            add_differences(&max, &[(&empty, &one), (&one, &empty)]),
            Ok(max.clone())
        );
        assert_eq!(
            add_differences(&empty, &[(&one, &empty), (&empty, &one)]),
            Ok(empty.clone())
        );
    }

    #[test]
    fn refuses_both_raised_and_unjustified_new_caps() {
        let allowed = NumericTable::from([("a", 10)]);
        let proposed = NumericTable::from([("a", 11), ("b", 1)]);
        assert_eq!(
            check_looseness(&allowed, &proposed),
            Err(vec![
                LooserCap {
                    key: "a",
                    allowed: 10,
                    proposed: 11
                },
                LooserCap {
                    key: "b",
                    allowed: 0,
                    proposed: 1
                },
            ])
        );
        assert_eq!(check_looseness(&allowed, &allowed), Ok(()));
        assert_eq!(check_looseness(&allowed, &NumericTable::new()), Ok(()));
    }

    #[test]
    fn configuration_matches_exact_paths_only() {
        let config = DerivedFileConfig {
            files: vec![DerivedFileRule {
                path: "data/caps.json".into(),
                kind: DerivedRuleKind::AddDifferences,
            }],
        };
        assert_eq!(config.rule_for("data/caps.json"), config.files.first());
        assert_eq!(config.rule_for("caps.json"), None);
        assert_eq!(
            DerivedFileConfig::default().rule_for("data/caps.json"),
            None
        );
    }

    #[test]
    fn order_independent_across_all_ratchet_sections() {
        let trunk = NumericTable::from([
            (("max_lines", ""), 800),
            (("allowlist", "src/a.rs"), 950),
            (("test_allowlist", "tests/t.rs"), 1100),
            (("inline_test_allowlist", "src/b.rs"), 900),
        ]);
        let base_a = trunk.clone();
        let head_a = NumericTable::from([
            (("max_lines", ""), 800),
            (("allowlist", "src/a.rs"), 960),
            (("test_allowlist", "tests/t.rs"), 1090),
            (("inline_test_allowlist", "src/b.rs"), 905),
        ]);
        let base_b = trunk.clone();
        let head_b = NumericTable::from([
            (("max_lines", ""), 790),
            (("allowlist", "src/a.rs"), 955),
            (("test_allowlist", "tests/t.rs"), 1120),
            (("inline_test_allowlist", "src/b.rs"), 895),
        ]);

        let ab = add_differences(&trunk, &[(&base_a, &head_a), (&base_b, &head_b)]).unwrap();
        let ba = add_differences(&trunk, &[(&base_b, &head_b), (&base_a, &head_a)]).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(
            ab,
            NumericTable::from([
                (("max_lines", ""), 790),
                (("allowlist", "src/a.rs"), 965),
                (("test_allowlist", "tests/t.rs"), 1110),
                (("inline_test_allowlist", "src/b.rs"), 900),
            ])
        );
        assert_eq!(check_looseness(&ab, &ba), Ok(()));
    }

    #[test]
    fn evaluate_conflicts_refuses_traversal_and_unlisted_paths() {
        let baseline = "scripts/file-size-ratchet-baseline.json";
        let config = DerivedFileConfig {
            files: vec![DerivedFileRule {
                path: baseline.into(),
                kind: DerivedRuleKind::AddDifferences,
            }],
        };

        let ok_plan = config.evaluate_conflicts([baseline, baseline]);
        assert!(ok_plan.is_resolvable());
        assert_eq!(ok_plan.matched.len(), 1);
        assert_eq!(ok_plan.matched[0].kind, DerivedRuleKind::AddDifferences);
        assert!(ok_plan.refused.is_empty());

        let mixed_plan = config.evaluate_conflicts([
            baseline,
            "crates/forge-core/src/lib.rs",
            "../scripts/file-size-ratchet-baseline.json",
            "/etc/passwd",
            ".git/config",
            "scripts\\file-size-ratchet-baseline.json",
        ]);
        assert!(!mixed_plan.is_resolvable());
        assert_eq!(mixed_plan.matched.len(), 1);
        assert_eq!(
            mixed_plan.refused,
            vec![
                DerivedRefusal::InvalidPath {
                    path: "../scripts/file-size-ratchet-baseline.json".into(),
                },
                DerivedRefusal::InvalidPath {
                    path: ".git/config".into(),
                },
                DerivedRefusal::InvalidPath {
                    path: "/etc/passwd".into(),
                },
                DerivedRefusal::UnlistedPath {
                    path: "crates/forge-core/src/lib.rs".into(),
                },
                DerivedRefusal::InvalidPath {
                    path: "scripts\\file-size-ratchet-baseline.json".into(),
                },
            ]
        );
    }
}
