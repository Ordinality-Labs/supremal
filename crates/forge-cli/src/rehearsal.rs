use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use forge_core::vcs::RehearsalOutcome;
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{JujutsuGitBackend, OrdRehearsal};
use forge_git::{Comparison, Rehearsal, RehearsalLimits};
use forge_server::rehearsal::{
    LocalRehearsalError, LocalRehearsalRequest, default_db_path, evaluate_next_steps,
    rehearsal_json, rehearsal_summary, run_local_rehearsal,
};
use forge_server::views;
use serde_json::json;

use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, redact_secrets,
    warn_on_startup_pause,
};

struct Options<'a> {
    json: bool,
    repo: &'a Path,
    trunk: Option<&'a str>,
    heads: Vec<&'a str>,
    limits: RehearsalLimits,
    db: Option<PathBuf>,
    landing_order: bool,
    output_limit: Option<usize>,
}

impl<'a> Options<'a> {
    fn parse(command: &str, args: &'a [String]) -> Result<Self, String> {
        let mut options = Self {
            json: false,
            repo: Path::new("."),
            trunk: None,
            heads: Vec::new(),
            limits: RehearsalLimits::default(),
            db: None,
            landing_order: false,
            output_limit: None,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--landing-order" if command == "rehearse" => options.landing_order = true,
                "--repo" | "--trunk" | "--head" | "--db" | "--max-heads" | "--timeout-secs"
                | "--limit" => {
                    let value = args
                        .next()
                        .filter(|value| !value.starts_with('-') && !value.is_empty())
                        .ok_or_else(|| format!("Missing value for {arg}"))?;
                    let invalid = || format!("Invalid value for {arg}");
                    match arg {
                        "--repo" => options.repo = Path::new(value),
                        "--trunk" => options.trunk = Some(value),
                        "--head" => options.heads.push(value),
                        "--db" => options.db = Some(PathBuf::from(value)),
                        "--max-heads" => {
                            options.limits.max_heads = value.parse().map_err(|_| invalid())?
                        }
                        "--timeout-secs" => {
                            options.limits.max_duration =
                                Duration::from_secs(value.parse().map_err(|_| invalid())?);
                        }
                        "--limit" if command == "next" => {
                            options.output_limit = Some(
                                value
                                    .parse::<usize>()
                                    .ok()
                                    .filter(|n| *n > 0)
                                    .ok_or_else(invalid)?,
                            );
                        }
                        _ => return Err(format!("Unsupported option {arg}")),
                    }
                }
                _ => return Err(format!("Unsupported option {}", redact_secrets(arg))),
            }
        }
        Ok(options)
    }
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let options = match Options::parse(command, args) {
        Ok(options) => options,
        Err(error) => {
            return failure(
                command,
                args.iter().any(|a| a == "--json"),
                EXIT_USAGE,
                &error,
            );
        }
    };
    warn_on_startup_pause();
    let ord = std::env::var_os("SUP_ORD_BIN").map_or_else(OrdinalityAdapter::new, |bin| {
        OrdinalityAdapter::with_command(bin, [] as [&str; 0])
    });
    run_local(command, options, JujutsuAdapter::new(), ord)
}

fn run_local(
    command: &str,
    options: Options<'_>,
    jj: JujutsuAdapter,
    ord: OrdinalityAdapter,
) -> ExitCode {
    let request = LocalRehearsalRequest {
        repo: options.repo,
        trunk: options.trunk,
        heads: &options.heads,
        limits: options.limits,
        db: default_db_path(options.db.as_ref()),
        landing_order: options.landing_order,
        run_ordinality: command != "next",
    };
    let outcome = match run_local_rehearsal(&request, jj, ord) {
        Ok(outcome) => outcome,
        Err(error) => {
            let code = match error {
                LocalRehearsalError::TimedOut(_) => EXIT_INCOMPLETE,
                LocalRehearsalError::Unreadable(_) => EXIT_UNREADABLE,
                LocalRehearsalError::Failed(_) => EXIT_FAILED,
            };
            return failure(command, options.json, code, error.message());
        }
    };
    if command == "next" {
        return output_next(
            &options,
            &outcome.heads,
            &outcome.labels,
            &outcome.report,
            outcome.backend.as_ref(),
        );
    }
    output_rehearsal(
        options.json,
        &outcome.trunk,
        &outcome.labels,
        &outcome.report,
        outcome.ord.as_ref(),
        outcome.backend.as_ref(),
    )
}

fn print_jujutsu_backend(jj: &JujutsuGitBackend) {
    println!("Using the Jujutsu Git backend.");
    for loss in &jj.losses {
        println!("  {}", loss.message);
    }
    for item in &jj.unsupported {
        println!("  Unsupported ({}): {}", item.operation, item.reason);
    }
}

fn failure(command: &str, json: bool, code: u8, error: &str) -> ExitCode {
    let error = redact_secrets(error);
    if json {
        let data = if command == "next" {
            json!({ "error": error, "items": [], "total": 0, "shown": 0, "partial": true })
        } else {
            json!({ "error": error })
        };
        println!("{}", views::envelope(command, false, data));
    } else {
        eprintln!("{error}");
    }
    ExitCode::from(code)
}

fn output_rehearsal(
    json: bool,
    trunk: &str,
    labels: &HashMap<String, String>,
    report: &Rehearsal,
    ord: Option<&OrdRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    let coverage = &report.coverage;
    let (complete, _, description) = rehearsal_summary(report, ord);
    if json {
        println!(
            "{}",
            views::envelope(
                "rehearse",
                complete,
                rehearsal_json(trunk, labels, report, ord, jj)
            )
        );
    } else {
        if let Some(jj) = jj {
            print_jujutsu_backend(jj);
        }
        println!(
            "Rehearsal: {description}. Checked {}/{} heads and {}/{} eligible pairs.",
            coverage.heads_checked,
            coverage.heads_total,
            coverage.pairs_checked,
            coverage.pairs_total
        );
        if coverage.hit_head_limit {
            println!("Head limit reached.");
        }
        if coverage.hit_time_limit {
            println!("Time limit reached.");
        }
        for row in report.trunk.iter().filter(|row| !row.result.clean) {
            println!("Trunk vs {}: {}", labels[&row.right_commit], paths(row));
        }
        for row in report.pairs.iter().filter(|row| !row.result.clean) {
            println!(
                "{} vs {}: {}",
                labels[&row.left_commit],
                labels[&row.right_commit],
                paths(row)
            );
        }
        if let Some(landing) = &report.landing_order {
            println!(
                "Landing order: {} direct, {} sequential, {} only sequential, {} only direct.",
                landing.direct_conflicts,
                landing.landing_order_conflicts,
                landing.only_in_landing_order,
                landing.only_in_direct
            );
        }
        if let Some(ord) = ord {
            if let Some(reason) = ord.incomplete_reason {
                println!("{reason}.");
            }
            println!("Ordinality rehearsal: {} pair(s).", ord.pairs.len());
            for pair in &ord.pairs {
                println!(
                    "  {} vs {}: {}",
                    labels[&pair.left],
                    labels[&pair.right],
                    outcome_text(&pair.outcome),
                );
            }
            for row in &ord.disagreements {
                println!(
                    "Disagreement, {} vs {}: Git {}; ord {}.",
                    labels[&row.left],
                    labels[&row.right],
                    outcome_text(&row.git),
                    outcome_text(&row.vcs),
                );
            }
        }
    }
    ExitCode::from(if complete { EXIT_OK } else { EXIT_INCOMPLETE })
}

fn outcome_text(outcome: &RehearsalOutcome) -> String {
    match outcome {
        RehearsalOutcome::Clean => "clean".into(),
        RehearsalOutcome::Conflict { paths } if paths.is_empty() => "conflict".into(),
        RehearsalOutcome::Conflict { paths } => {
            format!("conflict ({})", redact_secrets(&paths.join(", ")))
        }
        RehearsalOutcome::Error { message } => format!("error ({})", redact_secrets(message)),
    }
}

fn paths(row: &Comparison) -> String {
    let paths = row.result.conflict_paths.join(", ");
    if paths.is_empty() {
        "conflict".into()
    } else {
        redact_secrets(&paths)
    }
}

fn output_next(
    options: &Options<'_>,
    heads: &[String],
    labels: &HashMap<String, String>,
    report: &Rehearsal,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    if !options.json
        && let Some(jj) = jj
    {
        print_jujutsu_backend(jj);
    }
    let next = evaluate_next_steps(heads, labels, report, options.output_limit);
    if options.json {
        println!(
            "{}",
            views::envelope("next", !next.partial, next.to_json(jj))
        );
    } else {
        for item in &next.items {
            println!("{}: {}", item.change, item.message);
        }
        println!(
            "Next steps: {} of {} open changes (partial: {}).",
            next.shown, next.total, next.partial
        );
    }
    ExitCode::from(if next.partial {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_git::safe_git_command;
    use forge_git::vcs::jujutsu_default_trunk;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "sup-rehearse-jj-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let repo = Self(path);
            Self::init(&repo.0);
            repo
        }

        fn init(path: &Path) {
            Self::git(path, &["init", "-b", "main"]);
            Self::git(path, &["config", "user.name", "Test"]);
            Self::git(path, &["config", "user.email", "test@example.invalid"]);
            Self::git(path, &["commit", "--allow-empty", "-m", "base"]);
        }

        fn git(path: &Path, args: &[&str]) -> String {
            let out = safe_git_command(Some(path), args, None, false)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        }

        fn pair(&self) -> [String; 3] {
            let base = Self::git(&self.0, &["rev-parse", "HEAD"]);
            let branch = |name: &str| {
                Self::git(&self.0, &["checkout", "-b", name, "main"]);
                fs::write(self.0.join(name), name).unwrap();
                Self::git(&self.0, &["add", name]);
                Self::git(&self.0, &["commit", "-m", name]);
                Self::git(&self.0, &["rev-parse", "HEAD"])
            };
            let ids = [base, branch("first"), branch("second")];
            fs::write(
                self.0.join("jj-fixture.json"),
                serde_json::to_vec(&ids).unwrap(),
            )
            .unwrap();
            ids
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn python() -> &'static str {
        ["python3", "python"]
            .into_iter()
            .find(|program| {
                Command::new(program)
                    .arg("--version")
                    .output()
                    .is_ok_and(|out| out.status.success())
            })
            .expect("Python is required for adapter tests")
    }

    fn mock(script: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../forge-git/tests")
            .join(script)
    }

    fn jj(scenario: &str) -> JujutsuAdapter {
        JujutsuAdapter::with_command(
            python(),
            [mock("mock_jj.py").as_os_str(), scenario.as_ref()],
        )
    }

    fn ord(scenario: &str) -> OrdinalityAdapter {
        OrdinalityAdapter::with_command(
            python(),
            [mock("mock_ord.py").as_os_str(), scenario.as_ref()],
        )
    }

    fn options(repo: &Path, max_duration: Duration) -> Options<'_> {
        Options {
            json: true,
            repo,
            trunk: None,
            heads: Vec::new(),
            limits: RehearsalLimits {
                max_duration,
                ..RehearsalLimits::default()
            },
            db: None,
            landing_order: false,
            output_limit: None,
        }
    }

    #[test]
    fn nested_git_worktree_is_not_replaced_by_enclosing_jujutsu_workspace() {
        let repo = Repo::new();
        repo.pair();
        let child = repo.0.join("child");
        let nested = repo.0.join("nested");
        fs::create_dir(&child).unwrap();
        fs::create_dir(&nested).unwrap();
        Repo::init(&nested);
        let adapter = jj("colocated");
        assert!(
            JujutsuGitBackend::discover(&child, &adapter)
                .unwrap()
                .is_some()
        );
        assert!(
            JujutsuGitBackend::discover(&nested, &adapter)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn standalone_rehearsal_uses_jujutsu_trunk_when_git_head_is_unborn() {
        let repo = Repo::new();
        let [base, ..] = repo.pair();
        let git = ".jj/repo/store/git";
        Repo::git(&repo.0, &["init", "--bare", git]);
        Repo::git(&repo.0, &["push", git, "main:refs/remotes/origin/main"]);
        fs::remove_dir_all(repo.0.join(".git")).unwrap();
        let backend = repo.0.join(git);
        assert!(forge_git::resolve_commits(&backend, &["HEAD", "refs/heads/main"]).is_err());
        let adapter = jj("standalone");
        assert_eq!(
            jujutsu_default_trunk(&backend, &repo.0, &adapter).unwrap(),
            Some(base)
        );
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(20)),
                adapter,
                ord("plain")
            ),
            ExitCode::from(EXIT_OK)
        );
    }

    #[test]
    fn missing_jujutsu_trunk_falls_back_to_git_head() {
        let repo = Repo::new();
        repo.pair();
        Repo::git(&repo.0, &["branch", "-m", "main", "base"]);
        for command in ["rehearse", "next"] {
            assert_eq!(
                run_local(
                    command,
                    options(&repo.0, Duration::from_secs(20)),
                    jj("missing-trunk"),
                    ord("plain"),
                ),
                ExitCode::from(EXIT_OK)
            );
        }
    }

    #[test]
    fn colocated_jujutsu_still_reports_ordinality_verdicts() {
        let repo = Repo::new();
        repo.pair();
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(20)),
                jj("colocated"),
                ord("pair-incomplete")
            ),
            ExitCode::from(EXIT_INCOMPLETE)
        );
    }

    #[test]
    fn jujutsu_discovery_cannot_exceed_the_requested_rehearsal_budget() {
        let repo = Repo::new();
        let start = Instant::now();
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(1)),
                jj("slow"),
                ord("plain")
            ),
            ExitCode::from(EXIT_INCOMPLETE)
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
