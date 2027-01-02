//! Pure `#![no_std]` CODEOWNERS parser, path matcher, and missing-owner evaluator.

use alloc::{format, string::String, vec, vec::Vec};

/// Standard repository locations for `CODEOWNERS` in GitHub lookup priority order.
pub const CODEOWNERS_PATHS: [&str; 3] = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];

/// A parsed code owner entry from a `CODEOWNERS` rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CodeOwner {
    /// Individual user handle without the leading `@` (e.g. `"alice"` for `@alice`).
    User(String),
    /// Team handle without the leading `@` (e.g. `org: "acme"`, `slug: "core"` for `@acme/core`).
    Team { org: String, slug: String },
    /// Email address (e.g. `"alice@example.com"`).
    Email(String),
}

impl CodeOwner {
    /// Parse a single owner token (`@user`, `@org/team`, or `user@domain`).
    pub fn parse(token: &str) -> Option<Self> {
        let token = token.trim();
        if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
            return None;
        }
        if let Some(rest) = token.strip_prefix('@') {
            if rest.is_empty() {
                return None;
            }
            if let Some((org, slug)) = rest.split_once('/') {
                if org.is_empty() || slug.is_empty() || slug.contains('/') {
                    return None;
                }
                return Some(Self::Team {
                    org: String::from(org),
                    slug: String::from(slug),
                });
            }
            return Some(Self::User(String::from(rest)));
        }
        if let Some((local, domain)) = token.split_once('@')
            && !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
        {
            return Some(Self::Email(String::from(token)));
        }
        None
    }

    /// Format the owner in canonical CODEOWNERS handle notation (`@user`, `@org/team`, or email).
    pub fn to_handle(&self) -> String {
        match self {
            Self::User(user) => format!("@{user}"),
            Self::Team { org, slug } => format!("@{org}/{slug}"),
            Self::Email(email) => email.clone(),
        }
    }

    /// Compare two owners using ASCII case-insensitive identity semantics.
    pub fn same_owner(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::User(a), Self::User(b)) => a.eq_ignore_ascii_case(b),
            (
                Self::Team {
                    org: org_a,
                    slug: slug_a,
                },
                Self::Team {
                    org: org_b,
                    slug: slug_b,
                },
            ) => org_a.eq_ignore_ascii_case(org_b) && slug_a.eq_ignore_ascii_case(slug_b),
            (Self::Email(a), Self::Email(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }

    /// Return `true` if `reviewer` (a GitHub login, `@handle`, `org/team`, `@org/team`,
    /// or email) refers to this code owner.
    pub fn matches_reviewer(&self, reviewer: &str) -> bool {
        let reviewer = reviewer.trim();
        if reviewer.is_empty() {
            return false;
        }
        let stripped = reviewer.strip_prefix('@').unwrap_or(reviewer);
        match self {
            Self::User(user) => stripped.eq_ignore_ascii_case(user),
            Self::Team { org, slug } => {
                if let Some((rev_org, rev_slug)) = stripped.split_once('/') {
                    rev_org.eq_ignore_ascii_case(org) && rev_slug.eq_ignore_ascii_case(slug)
                } else {
                    false
                }
            }
            Self::Email(email) => reviewer.eq_ignore_ascii_case(email),
        }
    }
}

/// A single parsed rule from a `CODEOWNERS` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeownersRule {
    /// Raw pattern token with escape sequences preserved for matching.
    pub pattern: String,
    /// Owners assigned by this rule. An empty list explicitly clears ownership
    /// for paths whose last matching rule is this one.
    pub owners: Vec<CodeOwner>,
    /// 1-based line number in the source `CODEOWNERS` file.
    pub line: usize,
}

/// Parsed `CODEOWNERS` ruleset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeownersFile {
    pub rules: Vec<CodeownersRule>,
}

/// Ownership match for a single repository-relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathOwnership {
    pub path: String,
    pub owners: Vec<CodeOwner>,
}

/// Aggregate `CODEOWNERS` evaluation for a set of changed paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeownersEvaluation {
    /// Changed paths that matched a rule with at least one owner.
    pub matched_paths: Vec<PathOwnership>,
    /// Deduplicated union of required owners across all changed paths.
    pub required_owners: Vec<CodeOwner>,
    /// Changed paths with no matching owner rule (or cleared by an empty-owner rule).
    pub unowned_paths: Vec<String>,
}

/// Comparison of required code owners against synced host approvals and pending requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnershipStatus {
    pub required: Vec<CodeOwner>,
    pub approved_by: Vec<CodeOwner>,
    pub pending_requests: Vec<CodeOwner>,
    /// Required owners who have not yet submitted an approval.
    pub missing_approvals: Vec<CodeOwner>,
    /// Required owners who have neither approved nor have a pending review request.
    pub missing_requests: Vec<CodeOwner>,
}

impl CodeownersFile {
    /// Parse a `CODEOWNERS` file into ordered rules.
    pub fn parse(content: &str) -> Self {
        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut rules = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed_start = line.trim_start_matches([' ', '\t']);
            if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
                continue;
            }
            let Some((pattern, owners_part)) = split_pattern_and_owners(trimmed_start) else {
                continue;
            };
            let mut owners = Vec::new();
            for token in split_owner_tokens(owners_part) {
                if let Some(owner) = CodeOwner::parse(token)
                    && !owners
                        .iter()
                        .any(|existing: &CodeOwner| existing.same_owner(&owner))
                {
                    owners.push(owner);
                }
            }
            rules.push(CodeownersRule {
                pattern,
                owners,
                line: idx + 1,
            });
        }
        Self { rules }
    }

    /// Return the owners for `path` using last-match-wins precedence.
    pub fn owners_for_path(&self, path: &str) -> &[CodeOwner] {
        let normalized = normalize_path(path);
        if normalized.is_empty() {
            return &[];
        }
        for rule in self.rules.iter().rev() {
            if matches_pattern(&rule.pattern, &normalized) {
                return &rule.owners;
            }
        }
        &[]
    }

    /// Evaluate a collection of changed paths against this `CODEOWNERS` file.
    pub fn evaluate_paths<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> CodeownersEvaluation {
        let mut eval = CodeownersEvaluation::default();
        for raw_path in paths {
            let normalized = normalize_path(raw_path);
            if normalized.is_empty() {
                continue;
            }
            let owners = self.owners_for_path(&normalized);
            if owners.is_empty() {
                eval.unowned_paths.push(normalized);
            } else {
                for owner in owners {
                    if !eval
                        .required_owners
                        .iter()
                        .any(|existing| existing.same_owner(owner))
                    {
                        eval.required_owners.push(owner.clone());
                    }
                }
                eval.matched_paths.push(PathOwnership {
                    path: normalized,
                    owners: owners.to_vec(),
                });
            }
        }
        eval
    }
}

/// Compare required code owners against synced host approvals and pending review requests.
pub fn compute_missing_owners<'a>(
    required: &[CodeOwner],
    approved_reviewers: impl IntoIterator<Item = &'a str>,
    pending_reviewers: impl IntoIterator<Item = &'a str>,
) -> OwnershipStatus {
    let approved: Vec<&str> = approved_reviewers.into_iter().collect();
    let pending: Vec<&str> = pending_reviewers.into_iter().collect();
    let mut status = OwnershipStatus {
        required: Vec::new(),
        approved_by: Vec::new(),
        pending_requests: Vec::new(),
        missing_approvals: Vec::new(),
        missing_requests: Vec::new(),
    };
    for owner in required {
        if status
            .required
            .iter()
            .any(|existing| existing.same_owner(owner))
        {
            continue;
        }
        status.required.push(owner.clone());
        let is_approved = approved.iter().any(|rev| owner.matches_reviewer(rev));
        let is_pending = pending.iter().any(|rev| owner.matches_reviewer(rev));
        if is_approved {
            status.approved_by.push(owner.clone());
        } else {
            status.missing_approvals.push(owner.clone());
            if is_pending {
                status.pending_requests.push(owner.clone());
            } else {
                status.missing_requests.push(owner.clone());
            }
        }
    }
    status
}

/// Format unresolved owners into a deterministic `decision_owner` display string,
/// or `None` when no owners are missing.
pub fn format_decision_owner(owners: &[CodeOwner]) -> Option<String> {
    if owners.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, owner) in owners.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&owner.to_handle());
    }
    Some(out)
}

/// Select the highest-priority `CODEOWNERS` location from a list of candidate paths.
pub fn select_codeowners_path<'a>(
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<&'static str> {
    let available: Vec<String> = candidates.into_iter().map(normalize_path).collect();
    CODEOWNERS_PATHS
        .into_iter()
        .find(|expected| available.iter().any(|path| path == expected))
}

fn normalize_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let mut slice = replaced.as_str();
    while let Some(rest) = slice.strip_prefix("./") {
        slice = rest;
    }
    while let Some(rest) = slice.strip_prefix('/') {
        slice = rest;
    }
    String::from(slice)
}

fn split_pattern_and_owners(line: &str) -> Option<(String, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b' ' || b == b'\t' {
            break;
        }
        if b == b'#' {
            return None;
        }
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let pattern = String::from(&line[..i]);
    let rest = line[i..].trim_start_matches([' ', '\t']);
    Some((pattern, rest))
}

fn split_owner_tokens(owners_part: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    for raw in owners_part.split([' ', '\t']) {
        if raw.is_empty() {
            continue;
        }
        if raw.starts_with('#') {
            break;
        }
        if let Some((before_comment, _)) = raw.split_once('#') {
            if !before_comment.is_empty() {
                tokens.push(before_comment);
            }
            break;
        }
        tokens.push(raw);
    }
    tokens
}

/// Match a single `CODEOWNERS` pattern against a normalized repository-relative path.
pub fn matches_pattern(pattern: &str, path: &str) -> bool {
    let path = normalize_path(path);
    if path.is_empty() || pattern.is_empty() {
        return false;
    }

    let unescaped_trailing_slash = ends_with_unescaped_slash(pattern);
    let body = if unescaped_trailing_slash {
        &pattern[..pattern.len() - 1]
    } else {
        pattern
    };
    if body.is_empty() {
        return false;
    }

    let has_leading_slash = body.starts_with('/');
    let body = body.strip_prefix('/').unwrap_or(body);
    if body.is_empty() {
        return false;
    }

    let pattern_segments = split_pattern_segments(body);
    let anchored = has_leading_slash || pattern_segments.len() > 1;
    let path_segments: Vec<&str> = path.split('/').collect();

    if unescaped_trailing_slash {
        // Directory pattern: matches any file strictly inside a matching directory.
        // Therefore the matched directory prefix must leave at least one trailing
        // segment for the file itself.
        if path_segments.len() < 2 {
            return false;
        }
        let dir_segments = &path_segments[..path_segments.len() - 1];
        if anchored {
            // Anchored directory: pattern must match a prefix of `dir_segments`
            // (i.e. `pattern/**` against `path_segments`).
            let mut extended = pattern_segments;
            extended.push(PatternSegment::DoubleStar);
            match_segments(&extended, &path_segments)
        } else {
            // Unanchored directory (e.g. `docs/`): matches if any directory segment
            // matches the single pattern segment.
            let seg = &pattern_segments[0];
            dir_segments
                .iter()
                .any(|dir_seg| match_single_segment(seg, dir_seg))
        }
    } else if anchored {
        match_segments(&pattern_segments, &path_segments)
    } else {
        // Unanchored single-segment pattern (e.g. `*`, `*.rs`, `Cargo.toml`):
        // matches if the pattern matches the filename OR any directory prefix?
        // In GitHub CODEOWNERS:
        // - `*` matches all files.
        // - `*.js` matches `a.js` and `dir/a.js` (basename match).
        // - `docs` (without trailing slash) matches file `docs` or `a/docs` or any file under `docs/`?
        //   Wait: in GitHub CODEOWNERS (gitignore rules), `docs` matches both file `docs` and
        //   anything inside a directory named `docs`, while `*.js` matches `a.js` or `dir/a.js`.
        let seg = &pattern_segments[0];
        if matches!(seg, PatternSegment::DoubleStar) {
            return true;
        }
        path_segments
            .iter()
            .any(|path_seg| match_single_segment(seg, path_seg))
    }
}

fn ends_with_unescaped_slash(pattern: &str) -> bool {
    if !pattern.ends_with('/') {
        return false;
    }
    let mut backslashes = 0_usize;
    for b in pattern[..pattern.len() - 1].bytes().rev() {
        if b == b'\\' {
            backslashes += 1;
        } else {
            break;
        }
    }
    backslashes.is_multiple_of(2)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatternSegment {
    DoubleStar,
    Glob(String),
}

fn split_pattern_segments(pattern: &str) -> Vec<PatternSegment> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in pattern.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '/' {
            push_segment(&mut segments, &mut current);
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    push_segment(&mut segments, &mut current);
    segments
}

fn push_segment(segments: &mut Vec<PatternSegment>, current: &mut String) {
    if current.is_empty() {
        return;
    }
    let seg = if current == "**" {
        PatternSegment::DoubleStar
    } else {
        PatternSegment::Glob(core::mem::take(current))
    };
    current.clear();
    if seg == PatternSegment::DoubleStar && segments.last() == Some(&PatternSegment::DoubleStar) {
        return;
    }
    segments.push(seg);
}

fn match_segments(pattern: &[PatternSegment], path: &[&str]) -> bool {
    // Iterative DP over (pattern_idx, path_idx) to avoid exponential backtracking.
    let m = pattern.len();
    let n = path.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;

    for seg in pattern {
        let mut next = vec![false; n + 1];
        match seg {
            PatternSegment::DoubleStar => {
                let mut seen_true = false;
                for j in 0..=n {
                    if dp[j] {
                        seen_true = true;
                    }
                    next[j] = seen_true;
                }
            }
            PatternSegment::Glob(_) => {
                for j in 0..n {
                    if dp[j] && match_single_segment(seg, path[j]) {
                        next[j + 1] = true;
                    }
                }
            }
        }
        dp = next;
    }
    let _ = m;
    dp[n]
}

fn match_single_segment(seg: &PatternSegment, text: &str) -> bool {
    match seg {
        PatternSegment::DoubleStar => true,
        PatternSegment::Glob(glob) => glob_match(glob, text),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    Star,
    AnyChar,
    Literal(char),
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn compile_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' if i + 1 < chars.len() => {
                tokens.push(GlobToken::Literal(chars[i + 1]));
                i += 2;
            }
            '*' => {
                if tokens.last() != Some(&GlobToken::Star) {
                    tokens.push(GlobToken::Star);
                }
                i += 1;
            }
            '?' => {
                tokens.push(GlobToken::AnyChar);
                i += 1;
            }
            '[' => {
                if let Some((token, next_i)) = parse_char_class(&chars, i) {
                    tokens.push(token);
                    i = next_i;
                } else {
                    tokens.push(GlobToken::Literal('['));
                    i += 1;
                }
            }
            ch => {
                tokens.push(GlobToken::Literal(ch));
                i += 1;
            }
        }
    }
    tokens
}

fn parse_char_class(chars: &[char], start: usize) -> Option<(GlobToken, usize)> {
    let mut i = start + 1;
    if i >= chars.len() {
        return None;
    }
    let negated = if chars[i] == '!' || chars[i] == '^' {
        i += 1;
        true
    } else {
        false
    };
    let mut ranges = Vec::new();
    let mut first = true;
    while i < chars.len() {
        if chars[i] == ']' && !first {
            return Some((GlobToken::CharClass { negated, ranges }, i + 1));
        }
        first = false;
        let lo = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            chars[i]
        } else {
            chars[i]
        };
        if i + 2 < chars.len() && chars[i + 1] == '-' && chars[i + 2] != ']' {
            let hi = if chars[i + 2] == '\\' && i + 3 < chars.len() {
                i += 3;
                chars[i]
            } else {
                i += 2;
                chars[i]
            };
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
        i += 1;
    }
    None
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = compile_glob(pattern);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut dp = vec![false; n + 1];
    dp[0] = true;

    for token in &tokens {
        let mut next = vec![false; n + 1];
        match token {
            GlobToken::Star => {
                let mut seen_true = false;
                for j in 0..=n {
                    if dp[j] {
                        seen_true = true;
                    }
                    next[j] = seen_true;
                }
            }
            GlobToken::AnyChar => {
                for j in 0..n {
                    if dp[j] {
                        next[j + 1] = true;
                    }
                }
            }
            GlobToken::Literal(expected) => {
                for j in 0..n {
                    if dp[j] && chars[j] == *expected {
                        next[j + 1] = true;
                    }
                }
            }
            GlobToken::CharClass { negated, ranges } => {
                for j in 0..n {
                    if dp[j] {
                        let ch = chars[j];
                        let in_set = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                        if in_set != *negated {
                            next[j + 1] = true;
                        }
                    }
                }
            }
        }
        dp = next;
    }
    dp[n]
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn codeowners_lookup_priority_matches_standard_locations() {
        assert_eq!(
            CODEOWNERS_PATHS,
            [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"]
        );
        assert_eq!(
            select_codeowners_path(["docs/CODEOWNERS", "CODEOWNERS", ".github/CODEOWNERS"]),
            Some(".github/CODEOWNERS")
        );
        assert_eq!(
            select_codeowners_path(["docs/CODEOWNERS", "CODEOWNERS"]),
            Some("CODEOWNERS")
        );
        assert_eq!(
            select_codeowners_path(["docs/CODEOWNERS"]),
            Some("docs/CODEOWNERS")
        );
        assert_eq!(select_codeowners_path(["README.md"]), None);
    }

    #[test]
    fn parses_comments_blank_lines_escaped_spaces_and_owner_formats() {
        let content = "\
# Global owners
*       @global-owner1 @global-owner2

*.rs    @rust-team @org/core-reviewers # inline comment
docs/my\\ guide.md   docs@example.com
";
        let file = CodeownersFile::parse(content);
        assert_eq!(file.rules.len(), 3);
        assert_eq!(
            file.owners_for_path("src/lib.rs"),
            &[
                CodeOwner::User("rust-team".into()),
                CodeOwner::Team {
                    org: "org".into(),
                    slug: "core-reviewers".into(),
                },
            ]
        );
        assert_eq!(
            file.owners_for_path("docs/my guide.md"),
            &[CodeOwner::Email("docs@example.com".into())]
        );
        assert_eq!(
            file.owners_for_path("README.md"),
            &[
                CodeOwner::User("global-owner1".into()),
                CodeOwner::User("global-owner2".into()),
            ]
        );
    }

    #[test]
    fn last_match_wins_and_empty_owners_clears_ownership() {
        let content = "\
* @fallback
/crates/forge-core/ @core-owner
/crates/forge-core/src/codeowners.rs @alice @org/routing
/crates/forge-core/generated/
";
        let file = CodeownersFile::parse(content);
        assert_eq!(
            file.owners_for_path("crates/forge-core/src/lib.rs"),
            &[CodeOwner::User("core-owner".into())]
        );
        assert_eq!(
            file.owners_for_path("crates/forge-core/src/codeowners.rs"),
            &[
                CodeOwner::User("alice".into()),
                CodeOwner::Team {
                    org: "org".into(),
                    slug: "routing".into(),
                },
            ]
        );
        assert!(
            file.owners_for_path("crates/forge-core/generated/schema.rs")
                .is_empty()
        );
    }

    #[test]
    fn wildcards_anchored_and_directory_patterns_work_correctly() {
        let content = "\
*.js @js-owner
/docs/* @root-docs-direct
/apps/ @root-apps
logs/ @any-logs
**/sec/*.rs @security
crates/forge-?/src/*.rs @single-char
";
        let file = CodeownersFile::parse(content);

        // Unanchored wildcard matches at any depth.
        assert_eq!(
            file.owners_for_path("web/app.js"),
            &[CodeOwner::User("js-owner".into())]
        );
        // Anchored single-level wildcard does not cross subdirectories.
        assert_eq!(
            file.owners_for_path("docs/readme.md"),
            &[CodeOwner::User("root-docs-direct".into())]
        );
        assert!(file.owners_for_path("docs/sub/nested.md").is_empty());
        assert!(file.owners_for_path("other/docs/readme.md").is_empty());

        // Anchored directory matches any depth under root /apps/, not nested other/apps/.
        assert_eq!(
            file.owners_for_path("apps/a/b/c.txt"),
            &[CodeOwner::User("root-apps".into())]
        );
        assert!(file.owners_for_path("other/apps/a.txt").is_empty());

        // Unanchored directory matches at any depth.
        assert_eq!(
            file.owners_for_path("logs/app.log"),
            &[CodeOwner::User("any-logs".into())]
        );
        assert_eq!(
            file.owners_for_path("service/logs/nested/app.log"),
            &[CodeOwner::User("any-logs".into())]
        );

        // Double-star pattern.
        assert_eq!(
            file.owners_for_path("sec/auth.rs"),
            &[CodeOwner::User("security".into())]
        );
        assert_eq!(
            file.owners_for_path("a/b/sec/auth.rs"),
            &[CodeOwner::User("security".into())]
        );

        // Single-char wildcard.
        assert_eq!(
            file.owners_for_path("crates/forge-a/src/lib.rs"),
            &[CodeOwner::User("single-char".into())]
        );
        assert!(
            file.owners_for_path("crates/forge-ab/src/lib.rs")
                .is_empty()
        );
    }

    #[test]
    fn evaluates_paths_and_computes_missing_approvals_and_requests() {
        let file = CodeownersFile::parse(
            "\
/crates/forge-core/ @alice @org/core
/docs/ @bob
",
        );
        let eval = file.evaluate_paths([
            "crates/forge-core/src/lib.rs",
            "docs/design.md",
            "README.md",
        ]);
        assert_eq!(eval.unowned_paths, vec!["README.md"]);
        assert_eq!(eval.matched_paths.len(), 2);
        assert_eq!(
            format_decision_owner(&eval.required_owners).as_deref(),
            Some("@alice, @org/core, @bob")
        );

        // alice approved (case-insensitive), org/core is already requested, bob is neither.
        let status = compute_missing_owners(&eval.required_owners, ["Alice"], ["org/CORE"]);
        assert_eq!(status.approved_by, vec![CodeOwner::User("alice".into())]);
        assert_eq!(
            status.pending_requests,
            vec![CodeOwner::Team {
                org: "org".into(),
                slug: "core".into(),
            }]
        );
        assert_eq!(
            format_decision_owner(&status.missing_approvals).as_deref(),
            Some("@org/core, @bob")
        );
        assert_eq!(
            format_decision_owner(&status.missing_requests).as_deref(),
            Some("@bob")
        );
    }
}
