//! Unified write-policy evaluation shared by every repository write path (ORD-71).
//!
//! All write paths ([`WritePath::ALL`]) — Git pushes, the API, the web app, and
//! the landing queue — call [`evaluate_write`] against rules stored outside the
//! repository content. Un-evaluable rules fail closed.

use core::fmt;

use crate::secrets::{
    AWS_ACCESS_KEY_RULE_ID, PEM_PRIVATE_KEY_RULE_ID, PREFIX_RULES, SK_KEY_RULE_ID,
    aws_access_key_len, is_word_boundary_before, matches_sk_key,
    pem_private_key_header_marker_range, starts_with_prefix, token_tail_len,
};

/// Every supported route that can mutate repository refs or objects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WritePath {
    GitPush,
    Api,
    Web,
    LandingQueue,
}

impl WritePath {
    /// Complete inventory of write paths subject to unified policy checks.
    pub const ALL: [Self; 4] = [Self::GitPush, Self::Api, Self::Web, Self::LandingQueue];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitPush => "git_push",
            Self::Api => "api",
            Self::Web => "web",
            Self::LandingQueue => "landing_queue",
        }
    }
}

/// Effective permission role of the actor attempting a write.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ActorRole {
    Reader,
    Contributor,
    Maintainer,
    Owner,
}

/// Result of scanning pushed objects/blobs for secrets before publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretScanResult<'a> {
    Clean,
    Found { rule: &'a str },
    Unavailable,
}

/// Proposed ref mutation presented to [`evaluate_write`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefUpdate<'a> {
    pub ref_name: &'a str,
    pub old_oid: Option<&'a str>,
    pub new_oid: Option<&'a str>,
    pub is_force_push: bool,
    pub push_bytes: Option<u64>,
    pub max_blob_bytes: Option<u64>,
    pub signatures_valid: Option<bool>,
    pub secret_scan: SecretScanResult<'a>,
    pub evaluation_error: Option<&'a str>,
}

impl<'a> RefUpdate<'a> {
    pub const fn is_delete(&self) -> bool {
        self.old_oid.is_some() && self.new_oid.is_none()
    }
}

/// Protection rule matched against ref names (exact match or trailing `*` prefix).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefProtectionRule<'a> {
    pub name: &'a str,
    pub pattern: &'a str,
    pub allow_direct_push: bool,
    pub allow_force_push: bool,
    pub allow_delete: bool,
    pub require_signature: bool,
    pub max_push_bytes: Option<u64>,
    pub max_blob_bytes: Option<u64>,
    pub scan_secrets: bool,
}

impl<'a> RefProtectionRule<'a> {
    pub fn matches(&self, ref_name: &str) -> bool {
        match self.pattern.strip_suffix('*') {
            Some(prefix) => ref_name.starts_with(prefix),
            None => ref_name == self.pattern,
        }
    }
}

/// External policy configuration (never read from repository content).
#[derive(Clone, Copy, Debug)]
pub struct WritePolicy<'a> {
    pub rules: &'a [RefProtectionRule<'a>],
    pub default_max_push_bytes: Option<u64>,
    pub default_max_blob_bytes: Option<u64>,
    pub scan_secrets_globally: bool,
    pub allow_owner_override: bool,
}

/// Explicit override request from a repository owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OverrideRequest<'a> {
    pub reason: &'a str,
}

/// Structured refusal naming the rule, why it blocked the write, and the next step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyRefusal<'a> {
    pub rule: &'a str,
    pub reason: &'a str,
    pub next_step: &'a str,
    pub overridable: bool,
}

impl fmt::Display for PolicyRefusal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "refused by rule '{}': {} (next step: {})",
            self.rule, self.reason, self.next_step
        )
    }
}

/// Outcome category for audit logging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditOutcome {
    Allowed,
    Overridden,
    Refused,
}

/// Audit event produced for every policy evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyAuditEvent<'a> {
    pub write_path: WritePath,
    pub actor: &'a str,
    pub ref_name: &'a str,
    pub outcome: AuditOutcome,
    pub rule: &'a str,
    pub detail: &'a str,
}

/// Decision returned by [`evaluate_write`] alongside its audit event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDecision<'a> {
    Allow,
    AllowWithOverride { rule: &'a str, reason: &'a str },
    Refuse(PolicyRefusal<'a>),
}

/// Evaluate a single write against `policy` and emit a matching audit event.
pub fn evaluate_write<'a>(
    write_path: WritePath,
    actor: &'a str,
    role: ActorRole,
    policy: &'a WritePolicy<'a>,
    update: &RefUpdate<'a>,
    override_request: Option<OverrideRequest<'a>>,
) -> (PolicyDecision<'a>, PolicyAuditEvent<'a>) {
    let refusal = match check_write(role, policy, update) {
        Ok(()) => {
            return (
                PolicyDecision::Allow,
                PolicyAuditEvent {
                    write_path,
                    actor,
                    ref_name: update.ref_name,
                    outcome: AuditOutcome::Allowed,
                    rule: "policy",
                    detail: "all applicable write-policy checks passed",
                },
            );
        }
        Err(refusal) => refusal,
    };

    if refusal.overridable
        && policy.allow_owner_override
        && role == ActorRole::Owner
        && let Some(req) = override_request
    {
        let reason = req.reason.trim();
        if !reason.is_empty() {
            return (
                PolicyDecision::AllowWithOverride {
                    rule: refusal.rule,
                    reason,
                },
                PolicyAuditEvent {
                    write_path,
                    actor,
                    ref_name: update.ref_name,
                    outcome: AuditOutcome::Overridden,
                    rule: refusal.rule,
                    detail: reason,
                },
            );
        }
        let missing_reason = PolicyRefusal {
            rule: "override-reason-required",
            reason: "owner override requires a non-empty reason",
            next_step: "provide a written reason explaining why the rule is overridden",
            overridable: false,
        };
        return (
            PolicyDecision::Refuse(missing_reason),
            PolicyAuditEvent {
                write_path,
                actor,
                ref_name: update.ref_name,
                outcome: AuditOutcome::Refused,
                rule: missing_reason.rule,
                detail: missing_reason.reason,
            },
        );
    }

    (
        PolicyDecision::Refuse(refusal),
        PolicyAuditEvent {
            write_path,
            actor,
            ref_name: update.ref_name,
            outcome: AuditOutcome::Refused,
            rule: refusal.rule,
            detail: refusal.reason,
        },
    )
}

/// Scan raw blob bytes for known secret patterns without allocating or echoing secrets.
///
/// Uses the canonical rule definitions from [`crate::secrets`] — all token prefixes,
/// `sk-` API keys, AWS `AKIA`/`ASIA` access keys with boundary checks, and generic PEM
/// private key headers. Returns [`SecretScanResult::Found`] with only the static rule
/// identifier so callers never leak the matched secret.
pub fn scan_blob_for_secrets(bytes: &[u8]) -> SecretScanResult<'static> {
    const BLOB_MIN_TOKEN_TAIL_LEN: usize = 12;

    for pos in 0..bytes.len() {
        let tail = &bytes[pos..];
        let first = bytes[pos];

        if first == b'-' && pem_private_key_header_marker_range(tail).is_some() {
            return SecretScanResult::Found {
                rule: PEM_PRIVATE_KEY_RULE_ID,
            };
        }

        if first == b'A'
            && is_word_boundary_before(bytes, pos)
            && aws_access_key_len(tail).is_some()
        {
            return SecretScanResult::Found {
                rule: AWS_ACCESS_KEY_RULE_ID,
            };
        }

        if (first == b's' || first == b'S')
            && is_word_boundary_before(bytes, pos)
            && matches_sk_key(tail)
        {
            return SecretScanResult::Found {
                rule: SK_KEY_RULE_ID,
            };
        }

        for rule in PREFIX_RULES {
            if starts_with_prefix(tail, rule) {
                let after_prefix = &tail[rule.prefix.len()..];
                if token_tail_len(after_prefix) >= BLOB_MIN_TOKEN_TAIL_LEN {
                    return SecretScanResult::Found { rule: rule.rule_id };
                }
            }
        }
    }

    SecretScanResult::Clean
}

fn check_write<'a>(
    role: ActorRole,
    policy: &'a WritePolicy<'a>,
    update: &RefUpdate<'a>,
) -> Result<(), PolicyRefusal<'a>> {
    if role == ActorRole::Reader {
        return Err(PolicyRefusal {
            rule: "write-permission",
            reason: "actor has read-only access to this repository",
            next_step: "request contributor, maintainer, or owner access",
            overridable: false,
        });
    }

    if let Some(error) = update.evaluation_error {
        return Err(PolicyRefusal {
            rule: "policy-evaluation",
            reason: error,
            next_step: "fix policy evaluation and retry the write",
            overridable: false,
        });
    }

    let matched_rule = policy
        .rules
        .iter()
        .find(|rule| rule.matches(update.ref_name));
    let effective_rule_name = matched_rule.map_or("default", |rule| rule.name);

    let scan_secrets =
        policy.scan_secrets_globally || matched_rule.is_some_and(|rule| rule.scan_secrets);
    if scan_secrets {
        match update.secret_scan {
            SecretScanResult::Clean => {}
            SecretScanResult::Found { rule } => {
                return Err(PolicyRefusal {
                    rule,
                    reason: "secret detected in proposed change before publication",
                    next_step: "remove and rotate the secret, then push again",
                    overridable: true,
                });
            }
            SecretScanResult::Unavailable => {
                return Err(PolicyRefusal {
                    rule: "secret-scan",
                    reason: "secret scanner could not evaluate the proposed change",
                    next_step: "restore the secret scanner and retry the write",
                    overridable: false,
                });
            }
        }
    }

    if let Some(limit) = matched_rule
        .and_then(|rule| rule.max_push_bytes)
        .or(policy.default_max_push_bytes)
    {
        let Some(actual) = update.push_bytes else {
            return Err(PolicyRefusal {
                rule: "max-push-bytes",
                reason: "push size could not be evaluated",
                next_step: "measure push size before retrying",
                overridable: false,
            });
        };
        if actual > limit {
            return Err(PolicyRefusal {
                rule: "max-push-bytes",
                reason: "push exceeds configured size limit",
                next_step: "reduce the push size or use LFS for large files",
                overridable: true,
            });
        }
    }

    if let Some(limit) = matched_rule
        .and_then(|rule| rule.max_blob_bytes)
        .or(policy.default_max_blob_bytes)
    {
        let Some(actual) = update.max_blob_bytes else {
            return Err(PolicyRefusal {
                rule: "max-blob-bytes",
                reason: "largest blob size could not be evaluated",
                next_step: "measure blob sizes before retrying",
                overridable: false,
            });
        };
        if actual > limit {
            return Err(PolicyRefusal {
                rule: "max-blob-bytes",
                reason: "blob exceeds configured file size limit",
                next_step: "shrink the file or store it in LFS",
                overridable: true,
            });
        }
    }

    if let Some(rule) = matched_rule {
        if update.is_delete() && !rule.allow_delete {
            return Err(PolicyRefusal {
                rule: effective_rule_name,
                reason: "deleting this protected ref is not allowed",
                next_step: "keep the ref or ask an owner for a reasoned override",
                overridable: true,
            });
        }

        if update.is_force_push && !rule.allow_force_push {
            return Err(PolicyRefusal {
                rule: effective_rule_name,
                reason: "force-pushing this protected ref is not allowed",
                next_step: "push a fast-forward commit or open a change in the landing queue",
                overridable: true,
            });
        }

        if !rule.allow_direct_push {
            return Err(PolicyRefusal {
                rule: effective_rule_name,
                reason: "direct updates to this protected ref are not allowed",
                next_step: "submit the change through the landing queue",
                overridable: true,
            });
        }

        if rule.require_signature {
            match update.signatures_valid {
                Some(true) => {}
                Some(false) => {
                    return Err(PolicyRefusal {
                        rule: "required-signature",
                        reason: "commits on this protected ref must be validly signed",
                        next_step: "sign the commits and push again",
                        overridable: true,
                    });
                }
                None => {
                    return Err(PolicyRefusal {
                        rule: "required-signature",
                        reason: "commit signature verification could not be evaluated",
                        next_step: "ensure signature verification is available and retry",
                        overridable: false,
                    });
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    const MAIN_RULE: RefProtectionRule<'_> = RefProtectionRule {
        name: "protect-main",
        pattern: "refs/heads/main",
        allow_direct_push: false,
        allow_force_push: false,
        allow_delete: false,
        require_signature: true,
        max_push_bytes: Some(1_000),
        max_blob_bytes: Some(500),
        scan_secrets: true,
    };

    const POLICY: WritePolicy<'_> = WritePolicy {
        rules: &[MAIN_RULE],
        default_max_push_bytes: Some(5_000),
        default_max_blob_bytes: Some(1_000),
        scan_secrets_globally: true,
        allow_owner_override: true,
    };

    fn clean_update(ref_name: &'static str) -> RefUpdate<'static> {
        RefUpdate {
            ref_name,
            old_oid: Some("1111"),
            new_oid: Some("2222"),
            is_force_push: false,
            push_bytes: Some(100),
            max_blob_bytes: Some(50),
            signatures_valid: Some(true),
            secret_scan: SecretScanResult::Clean,
            evaluation_error: None,
        }
    }

    #[test]
    fn every_write_path_enforces_the_same_rules() {
        let mut protected = clean_update("refs/heads/main");
        protected.is_force_push = true;
        let mut delete = clean_update("refs/heads/main");
        delete.new_oid = None;
        let mut secret = clean_update("refs/heads/feature");
        secret.secret_scan = SecretScanResult::Found {
            rule: "secret-github-token",
        };
        let mut big_blob = clean_update("refs/heads/feature");
        big_blob.max_blob_bytes = Some(2_000);

        for path in WritePath::ALL {
            for (update, expected_rule) in [
                (clean_update("refs/heads/main"), "protect-main"),
                (protected, "protect-main"),
                (delete, "protect-main"),
                (secret, "secret-github-token"),
                (big_blob, "max-blob-bytes"),
            ] {
                let (decision, audit) =
                    evaluate_write(path, "dev", ActorRole::Maintainer, &POLICY, &update, None);
                let PolicyDecision::Refuse(refusal) = decision else {
                    panic!("expected refusal on {}", path.as_str());
                };
                assert_eq!(refusal.rule, expected_rule);
                assert!(refusal.to_string().contains(expected_rule));
                assert!(refusal.to_string().contains("next step:"));
                assert_eq!(audit.write_path, path);
                assert_eq!(audit.outcome, AuditOutcome::Refused);
                assert_eq!(audit.rule, expected_rule);
            }
        }
    }

    #[test]
    fn owner_override_requires_non_empty_reason_and_logs_it() {
        let update = clean_update("refs/heads/main");
        let (decision, audit) = evaluate_write(
            WritePath::Api,
            "owner",
            ActorRole::Owner,
            &POLICY,
            &update,
            Some(OverrideRequest { reason: "   " }),
        );
        assert!(matches!(decision, PolicyDecision::Refuse(_)));
        assert_eq!(audit.outcome, AuditOutcome::Refused);

        let (decision, audit) = evaluate_write(
            WritePath::Web,
            "owner",
            ActorRole::Owner,
            &POLICY,
            &update,
            Some(OverrideRequest {
                reason: "emergency trunk revert",
            }),
        );
        assert_eq!(
            decision,
            PolicyDecision::AllowWithOverride {
                rule: "protect-main",
                reason: "emergency trunk revert",
            }
        );
        assert_eq!(audit.outcome, AuditOutcome::Overridden);
        assert_eq!(audit.detail, "emergency trunk revert");
    }

    #[test]
    fn unevaluated_rules_fail_closed_even_for_owner_override() {
        let mut unavailable_scan = clean_update("refs/heads/feature");
        unavailable_scan.secret_scan = SecretScanResult::Unavailable;
        let mut unknown_size = clean_update("refs/heads/feature");
        unknown_size.push_bytes = None;
        let mut eval_error = clean_update("refs/heads/feature");
        eval_error.evaluation_error = Some("rule store unreadable");

        for update in [unavailable_scan, unknown_size, eval_error] {
            let (decision, audit) = evaluate_write(
                WritePath::GitPush,
                "owner",
                ActorRole::Owner,
                &POLICY,
                &update,
                Some(OverrideRequest {
                    reason: "try to bypass",
                }),
            );
            assert!(matches!(decision, PolicyDecision::Refuse(_)));
            assert_eq!(audit.outcome, AuditOutcome::Refused);
        }
    }

    #[test]
    fn required_signature_allows_direct_push_only_when_verified() {
        let rule = RefProtectionRule {
            allow_direct_push: true,
            ..MAIN_RULE
        };
        let policy = WritePolicy {
            rules: &[rule],
            ..POLICY
        };

        let mut unsigned = clean_update("refs/heads/main");
        unsigned.signatures_valid = Some(false);
        let (decision, _) = evaluate_write(
            WritePath::LandingQueue,
            "bot",
            ActorRole::Maintainer,
            &policy,
            &unsigned,
            None,
        );
        assert!(matches!(
            decision,
            PolicyDecision::Refuse(PolicyRefusal {
                rule: "required-signature",
                ..
            })
        ));

        let mut unknown_sig = clean_update("refs/heads/main");
        unknown_sig.signatures_valid = None;
        let (decision, _) = evaluate_write(
            WritePath::LandingQueue,
            "owner",
            ActorRole::Owner,
            &policy,
            &unknown_sig,
            Some(OverrideRequest { reason: "bypass" }),
        );
        assert!(matches!(decision, PolicyDecision::Refuse(_)));

        let (decision, audit) = evaluate_write(
            WritePath::LandingQueue,
            "bot",
            ActorRole::Maintainer,
            &policy,
            &clean_update("refs/heads/main"),
            None,
        );
        assert_eq!(decision, PolicyDecision::Allow);
        assert_eq!(audit.outcome, AuditOutcome::Allowed);
    }

    #[test]
    fn wildcard_tag_rule_blocks_force_and_delete() {
        let tag_rule = RefProtectionRule {
            name: "protect-release-tags",
            pattern: "refs/tags/v*",
            allow_direct_push: true,
            allow_force_push: false,
            allow_delete: false,
            require_signature: false,
            max_push_bytes: None,
            max_blob_bytes: None,
            scan_secrets: false,
        };
        let policy = WritePolicy {
            rules: &[tag_rule],
            default_max_push_bytes: None,
            default_max_blob_bytes: None,
            scan_secrets_globally: false,
            allow_owner_override: false,
        };

        let mut moved = clean_update("refs/tags/v1.0.0");
        moved.is_force_push = true;
        let (decision, _) = evaluate_write(
            WritePath::GitPush,
            "dev",
            ActorRole::Owner,
            &policy,
            &moved,
            Some(OverrideRequest { reason: "move tag" }),
        );
        assert!(matches!(
            decision,
            PolicyDecision::Refuse(PolicyRefusal {
                rule: "protect-release-tags",
                ..
            })
        ));
    }

    #[test]
    fn secret_scanner_detects_secrets_without_masking_by_short_examples() {
        assert_eq!(
            scan_blob_for_secrets(b"hello world\nno secrets here"),
            SecretScanResult::Clean
        );
        let mut gh = alloc::string::String::from("prefix ghp_short then ");
        gh.push_str("ghp_");
        gh.push_str("0123456789abcdef");
        assert_eq!(
            scan_blob_for_secrets(gh.as_bytes()),
            SecretScanResult::Found {
                rule: "secret-github-token"
            }
        );
        let mut pem = alloc::string::String::from("-----BEGIN ");
        pem.push_str("OPENSSH PRIVATE KEY-----\nbody");
        assert_eq!(
            scan_blob_for_secrets(pem.as_bytes()),
            SecretScanResult::Found {
                rule: "secret-private-key"
            }
        );
        let mut aws = alloc::string::String::from("aws = ");
        aws.push_str("AKIA");
        aws.push_str("0123456789ABCDEF");
        assert_eq!(
            scan_blob_for_secrets(aws.as_bytes()),
            SecretScanResult::Found {
                rule: "secret-aws-access-key"
            }
        );
        assert_eq!(
            scan_blob_for_secrets(b"example AKIA_NOT_A_KEY"),
            SecretScanResult::Clean
        );
    }

    #[test]
    fn blob_scanner_matches_redact_secrets_across_all_canonical_rules() {
        use crate::secrets::{PREFIX_RULES, redact_secrets};

        let synthetic_tail = ["MockCanary", "0123456789AbCd"].concat();

        // Every canonical prefix rule (all 23 case-insensitive + 2 case-sensitive)
        for rule in PREFIX_RULES {
            let sample = alloc::format!("value={}{synthetic_tail};", rule.prefix);
            assert_eq!(
                scan_blob_for_secrets(sample.as_bytes()),
                SecretScanResult::Found { rule: rule.rule_id },
                "blob scanner missed canonical prefix {}",
                rule.prefix
            );
            assert_eq!(
                redact_secrets(&sample),
                "value=[REDACTED];",
                "redact_secrets missed canonical prefix {}",
                rule.prefix
            );

            if !rule.case_sensitive {
                let upper_prefix = rule.prefix.to_ascii_uppercase();
                let upper_sample = alloc::format!("value={upper_prefix}{synthetic_tail};");
                assert_eq!(
                    scan_blob_for_secrets(upper_sample.as_bytes()),
                    SecretScanResult::Found { rule: rule.rule_id },
                    "blob scanner missed uppercase prefix {upper_prefix}"
                );
                assert_eq!(redact_secrets(&upper_sample), "value=[REDACTED];");
            }
        }

        // Case-sensitive prefixes reject wrong case in both scanner and redactor
        for safe_case in [
            alloc::format!("value=aiza{synthetic_tail};"),
            alloc::format!("value=gr1348941{synthetic_tail};"),
        ] {
            assert_eq!(
                scan_blob_for_secrets(safe_case.as_bytes()),
                SecretScanResult::Clean
            );
            assert_eq!(redact_secrets(&safe_case), safe_case);
        }

        // sk- API keys (and Slovak locale false-positive guard)
        let sk_sample = alloc::format!("token={}{synthetic_tail}", "sk-");
        assert_eq!(
            scan_blob_for_secrets(sk_sample.as_bytes()),
            SecretScanResult::Found {
                rule: SK_KEY_RULE_ID
            }
        );
        assert_eq!(redact_secrets(&sk_sample), "token=[REDACTED]");
        assert_eq!(
            scan_blob_for_secrets(b"locales/sk-SK.json"),
            SecretScanResult::Clean
        );
        assert_eq!(redact_secrets("locales/sk-SK.json"), "locales/sk-SK.json");

        // AWS AKIA and ASIA access keys with leading and trailing boundary checks
        let akia = alloc::format!("{}{}", "AKIA", "0123456789ABCDEF");
        let asia = alloc::format!("{}{}", "ASIA", "FEDCBA9876543210");
        for aws_sample in [akia, asia] {
            let line = alloc::format!("aws={aws_sample};");
            assert_eq!(
                scan_blob_for_secrets(line.as_bytes()),
                SecretScanResult::Found {
                    rule: AWS_ACCESS_KEY_RULE_ID
                }
            );
            assert_eq!(redact_secrets(&line), "aws=[REDACTED];");
        }
        for safe_aws in [
            alloc::string::String::from("AKIA_NOT_A_KEY"),
            alloc::string::String::from("ASIAN cuisine"),
            alloc::string::String::from("EURASIA region"),
            alloc::format!("{}{}", "AKIA", "0123456789ABCDEFG"),
            alloc::format!("{}{}", "ASIA", "0123456789ABCDEFG"),
            alloc::format!("PRE{}{}", "AKIA", "0123456789ABCDEF"),
            alloc::format!("PRE{}{}", "ASIA", "0123456789ABCDEF"),
            alloc::format!("{}{}", "AKIA", "0123456789abcdef"),
        ] {
            assert_eq!(
                scan_blob_for_secrets(safe_aws.as_bytes()),
                SecretScanResult::Clean,
                "false positive in blob scanner on {safe_aws}"
            );
            assert_eq!(
                redact_secrets(&safe_aws),
                safe_aws,
                "false positive in redact_secrets on {safe_aws}"
            );
        }

        // Generic PEM private key headers (and non-private PEM rejection)
        for marker in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "DSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let pem = alloc::format!(
                "-----{} {marker}-----\nbody\n-----END {marker}-----",
                "BEGIN"
            );
            assert_eq!(
                scan_blob_for_secrets(pem.as_bytes()),
                SecretScanResult::Found {
                    rule: PEM_PRIVATE_KEY_RULE_ID
                },
                "blob scanner missed PEM header {marker}"
            );
            assert_eq!(redact_secrets(&pem), "[REDACTED]");
        }
        for safe_marker in ["PUBLIC KEY", "CERTIFICATE", "PGP PUBLIC KEY BLOCK"] {
            let pem = alloc::format!(
                "-----{} {safe_marker}-----\nbody\n-----END {safe_marker}-----",
                "BEGIN"
            );
            assert_eq!(
                scan_blob_for_secrets(pem.as_bytes()),
                SecretScanResult::Clean
            );
            assert_eq!(redact_secrets(&pem), pem);
        }
    }
}
