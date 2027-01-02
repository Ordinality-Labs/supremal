use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::reproduce::{MismatchCause, ReproductionOutcome, parse_wrapper_report};
use forge_core::trunk::NotEvaluatedReason;
use forge_git::sandbox::{
    ArgMode, SandboxConfig, SandboxLimits, SandboxRuntime, ScratchMode,
    resolve_local_sandbox_image_detailed, run_check_in_sandbox_captured,
};
use forge_git::{ManagedMirror, TrunkCheckCommand, safe_git_command};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

#[cfg(test)]
#[path = "reproduce_tests.rs"]
mod tests;

const USAGE: &str = "Usage: sup reproduce JOB --input FILE --repo PATH --image IMAGE [--run] [--json]\n       sup reproduce record JOB --repo PATH [--rev REV] --image IMAGE --exit-code CODE --signature TEXT --output FILE [--timeout-secs SECS] [--tool SPEC]... [--service NAME]... [--secret NAME]... [--json] -- COMMAND [ARG...]";

const RECORD_USAGE: &str = "Usage: sup reproduce record JOB --repo PATH [--rev REV] --image IMAGE --exit-code CODE --signature TEXT --output FILE [--timeout-secs SECS] [--tool SPEC]... [--service NAME]... [--secret NAME]... [--json] -- COMMAND [ARG...]";

const MAX_CAPTURE_BYTES: usize = 512;
const MAX_PROBE_VALUE_BYTES: usize = 256;

// No candidate text is interpolated into shell source. Statuses are this
// wrapper's protocol, independent of the candidate's own exit code.
// Candidate stdout/stderr are redirected to $log and never printed.
const WRAPPER: &str = r#"
expected=$1; signature=$(printf '%b' "$2"); shift 2
while [ "$1" != '--' ]; do
    name=$1; shift
    export "$name=__SUPREMAL_SECRET_${name}__" || exit 3
done
shift
command -v "$1" >/dev/null 2>&1 || exit 3
if [ "$(uname -s)" = Linux ]; then ulimit -f 1048576 || exit 3; fi
log="${TMPDIR:-/tmp}/supremal-reproduction.log"
"$@" >"$log" 2>&1
actual=$?
if [ "$actual" -eq 126 ] || [ "$actual" -eq 127 ]; then
    printf 'supremal-status actual_exit=%d cause=command_unavailable\n' "$actual"
    exit 3
fi
if [ "$actual" -eq 153 ]; then
    printf 'supremal-status actual_exit=%d cause=resource_limit\n' "$actual"
    exit 5
fi
if [ "$actual" -eq 0 ]; then
    printf 'supremal-status actual_exit=0 cause=passed\n'
    exit 1
fi
if [ "$actual" -ne "$expected" ]; then
    printf 'supremal-status actual_exit=%d cause=exit_code_mismatch\n' "$actual"
    exit 2
fi
grep -F -q -- "$signature" "$log"
case $? in
    0) printf 'supremal-status actual_exit=%d cause=matched\n' "$actual"; exit 0;;
    1) printf 'supremal-status actual_exit=%d cause=signature_mismatch\n' "$actual"; exit 4;;
    *) exit 3;;
esac
"#;

const VERSION_PROBE: &str = r#"
expected=$(printf '%b' "$1"); shift
command -v "$1" >/dev/null 2>&1 || exit 3
actual=$("$@" 2>&1) || exit 3
line=$(printf '%s' "$actual" | head -n 1 | tr '\r' ' ')
printf 'supremal-probe %s\n' "$line"
[ "$actual" = "$expected" ] && exit 0
exit 1
"#;

const VALUE_PROBE: &str = r#"
command -v "$1" >/dev/null 2>&1 || exit 3
actual=$("$@" 2>&1) || exit 3
line=$(printf '%s' "$actual" | head -n 1 | tr '\r' ' ')
printf 'supremal-probe %s\n' "$line"
exit 0
"#;

struct Options<'a> {
    job: &'a str,
    input: &'a str,
    repo: &'a str,
    image: &'a str,
    execute: bool,
    json: bool,
}

fn options(args: &[String]) -> Option<Options<'_>> {
    let mut values = args.iter().map(String::as_str);
    let job = values
        .next()
        .filter(|s| !s.is_empty() && !s.starts_with('-'))?;
    let (mut input, mut repo, mut image) = (None, None, None);
    let (mut execute, mut json) = (false, false);
    while let Some(arg) = values.next() {
        match arg {
            "--run" if !execute => execute = true,
            "--json" if !json => json = true,
            flag @ ("--input" | "--repo" | "--image") => {
                let value = values
                    .next()
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))?;
                let slot = match flag {
                    "--input" => &mut input,
                    "--repo" => &mut repo,
                    _ => &mut image,
                };
                if slot.replace(value).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(Options {
        job,
        input: input?,
        repo: repo?,
        image: image?,
        execute,
        json,
    })
}

struct RecordOptions {
    job: String,
    repo: String,
    rev: String,
    image: String,
    exit_code: u8,
    signature: String,
    output: String,
    timeout_secs: u64,
    tools: Vec<(String, Vec<String>)>,
    services: Vec<String>,
    secrets: Vec<String>,
    command: Vec<String>,
    json: bool,
}

fn parse_tool_spec(spec: &str) -> Result<(String, Vec<String>), &'static str> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("tool specification must be non-empty");
    }
    let mut parts = trimmed.split_whitespace();
    let program = parts
        .next()
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .ok_or("invalid tool program")?
        .to_owned();
    let mut version_args: Vec<String> = parts.map(String::from).collect();
    if version_args.is_empty() {
        version_args.push(String::from("--version"));
    }
    Ok((program, version_args))
}

fn validate_secret_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty()
        || !name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_uppercase() || (i > 0 && b.is_ascii_digit()))
        || [
            "PATH",
            "HOME",
            "TMPDIR",
            "ENV",
            "BASH_ENV",
            "SHELLOPTS",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
        ]
        .contains(&name)
    {
        return Err(
            "secret names must be uppercase environment identifiers, excluding runtime settings",
        );
    }
    Ok(())
}

fn validate_command(command: &[String]) -> Result<(), &'static str> {
    if command.is_empty()
        || command[0].trim().is_empty()
        || command[0].starts_with('-')
        || command
            .iter()
            .any(|s| s.trim().is_empty() || s.contains('\0'))
    {
        return Err("recording requires a command argument array");
    }
    Ok(())
}

fn validate_signature(signature: &str) -> Result<(), &'static str> {
    if signature.trim().is_empty() || signature.contains(['\0', '\r', '\n']) {
        return Err("signature must be one non-empty literal line");
    }
    Ok(())
}

fn record_options(args: &[String]) -> Result<RecordOptions, &'static str> {
    let mut iter = args.iter().map(String::as_str);
    let job = iter
        .next()
        .filter(|s| !s.trim().is_empty() && !s.starts_with('-') && !s.contains('\0'))
        .ok_or("record requires a job identifier")?
        .to_owned();
    let (mut repo, mut rev, mut image, mut output) = (None, None, None, None);
    let (mut exit_code, mut signature, mut timeout_secs) = (None, None, None);
    let (mut tools, mut services, mut secrets) = (Vec::new(), Vec::new(), Vec::new());
    let mut json = false;
    let mut command = Vec::new();
    while let Some(arg) = iter.next() {
        match arg {
            "--" => {
                command.extend(iter.map(String::from));
                break;
            }
            "--json" if !json => json = true,
            flag @ ("--repo" | "--rev" | "--image" | "--output") => {
                let value = iter
                    .next()
                    .filter(|s| !s.trim().is_empty() && !s.starts_with('-') && !s.contains('\0'))
                    .ok_or("missing or invalid flag value")?;
                let slot = match flag {
                    "--repo" => &mut repo,
                    "--rev" => &mut rev,
                    "--image" => &mut image,
                    _ => &mut output,
                };
                if slot.replace(value.to_owned()).is_some() {
                    return Err("duplicate flag");
                }
            }
            "--signature" => {
                let value = iter.next().ok_or("missing value for --signature")?;
                validate_signature(value)?;
                if signature.replace(value.to_owned()).is_some() {
                    return Err("duplicate --signature flag");
                }
            }
            "--exit-code" => {
                let raw = iter.next().ok_or("missing value for --exit-code")?;
                let code = raw
                    .parse::<u8>()
                    .ok()
                    .filter(|n| (1..=125).contains(n))
                    .ok_or("recorded failure exit code must be between 1 and 125")?;
                if exit_code.replace(code).is_some() {
                    return Err("duplicate --exit-code flag");
                }
            }
            "--timeout-secs" => {
                let raw = iter.next().ok_or("missing value for --timeout-secs")?;
                let secs = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=3600).contains(n))
                    .ok_or("timeout_secs must be between 1 and 3600")?;
                if timeout_secs.replace(secs).is_some() {
                    return Err("duplicate --timeout-secs flag");
                }
            }
            "--tool" => {
                let raw = iter.next().ok_or("missing value for --tool")?;
                tools.push(parse_tool_spec(raw)?);
            }
            "--service" => {
                let raw = iter
                    .next()
                    .filter(|s| !s.trim().is_empty() && !s.starts_with('-') && !s.contains('\0'))
                    .ok_or("missing or invalid value for --service")?;
                services.push(raw.to_owned());
            }
            "--secret" => {
                let raw = iter.next().ok_or("missing value for --secret")?;
                validate_secret_name(raw)?;
                secrets.push(raw.to_owned());
            }
            _ => return Err("unknown or unexpected argument"),
        }
    }
    validate_command(&command)?;
    Ok(RecordOptions {
        job,
        repo: repo.ok_or("missing required --repo")?,
        rev: rev.unwrap_or_else(|| String::from("HEAD")),
        image: image.ok_or("missing required --image")?,
        exit_code: exit_code.ok_or("missing required --exit-code")?,
        signature: signature.ok_or("missing required --signature")?,
        output: output.ok_or("missing required --output")?,
        timeout_secs: timeout_secs.unwrap_or(60),
        tools,
        services,
        secrets,
        command,
        json,
    })
}

struct Recording {
    commit: String,
    tree: String,
    command: Vec<String>,
    signature: String,
    expected_exit: u8,
    timeout: u64,
    platform: String,
    arch: String,
    image: String,
    tools: Vec<(String, Vec<String>, String)>,
    services: Vec<String>,
    secrets: Vec<String>,
}

fn string(value: &Value) -> Result<String, &'static str> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
        .map(String::from)
        .ok_or("recording needs nonempty string fields")
}

fn strings(value: &Value) -> Result<Vec<String>, &'static str> {
    value
        .as_array()
        .ok_or("recording needs an array")?
        .iter()
        .map(string)
        .collect()
}

impl Recording {
    fn load(path: &str, job: &str) -> Result<Self, &'static str> {
        let mut raw = Vec::new();
        fs::File::open(path)
            .map_err(|_| "cannot read job recording")?
            .take(1_048_577)
            .read_to_end(&mut raw)
            .map_err(|_| "cannot read job recording")?;
        if raw.len() > 1_048_576 {
            return Err("job recording exceeds 1 MiB");
        }
        let value: Value =
            serde_json::from_slice(&raw).map_err(|_| "invalid job recording JSON")?;
        if value["schema"] != "supremal.reproduction.v1" || value["job"] != job {
            return Err("job or recording schema does not match");
        }
        let commit = string(&value["commit"])?;
        let tree = string(&value["tree"])?;
        let oid = |s: &str| [40, 64].contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit());
        if !oid(&commit) || !oid(&tree) {
            return Err("recording requires full commit and tree OIDs");
        }
        let command = strings(&value["command"])?;
        validate_command(&command)?;
        let signature = string(&value["signature"])?;
        validate_signature(&signature)?;
        let expected_exit = value["exit_code"]
            .as_u64()
            .filter(|n| (1..=125).contains(n))
            .ok_or("recorded failure exit code must be between 1 and 125")?
            as u8;
        let timeout = value["timeout_secs"]
            .as_u64()
            .filter(|n| (1..=3600).contains(n))
            .ok_or("timeout_secs must be between 1 and 3600")?;
        let env = &value["environment"];
        let tools = env["tools"]
            .as_array()
            .ok_or("environment.tools must be an array")?
            .iter()
            .map(|tool| {
                let program = string(&tool["program"])?;
                if program.starts_with('-') {
                    return Err("invalid tool program");
                }
                Ok((
                    program,
                    strings(&tool["version_args"])?,
                    string(&tool["version"])?,
                ))
            })
            .collect::<Result<Vec<_>, &'static str>>()?;
        let secrets = strings(&value["secrets"])?;
        for name in &secrets {
            validate_secret_name(name)?;
        }
        Ok(Self {
            commit,
            tree,
            command,
            signature,
            expected_exit,
            timeout,
            platform: string(&env["platform"])?,
            arch: string(&env["arch"])?,
            image: string(&env["image"])?,
            tools,
            services: strings(&env["services"])?,
            secrets,
        })
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, &'static str> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "sup-reproduce-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).map_err(|_| "cannot create reproduction directory")?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_identity(repo: &Path, revision: &str, kind: &str) -> Result<String, &'static str> {
    let out = safe_git_command(
        Some(repo),
        &["rev-parse", "--verify", &format!("{revision}^{{{kind}}}")],
        None,
        false,
    )
    .output()
    .map_err(|_| "cannot run Git")?;
    if !out.status.success() {
        return Err("recorded revision is not available locally");
    }
    String::from_utf8(out.stdout)
        .map(|s| s.trim().to_owned())
        .map_err(|_| "invalid Git response")
}

fn check(script: &str, args: Vec<String>, timeout: u64) -> TrunkCheckCommand {
    let mut argv = vec!["-c".into(), script.into(), "supremal-reproduce".into()];
    argv.extend(args);
    TrunkCheckCommand {
        spec: CandidateCheckSpec {
            name: "reproduce".into(),
            class: CheckClass::WholeTree,
            fast: false,
            requires_sandbox: true,
        },
        program: "/bin/sh".into(),
        args: argv,
        checker_paths: vec![],
        timeout: Duration::from_secs(timeout),
        sandbox: None,
    }
}

// Escape bytes so POSIX printf '%b' decodes arbitrary literal signatures or
// expected version strings without shell interpretation.
fn literal(text: &str) -> String {
    text.bytes().map(|b| format!("\\0{b:03o}")).collect()
}

fn parse_probe_value(stdout: Option<&str>) -> Option<String> {
    let stdout = stdout?;
    let raw = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("supremal-probe "))
        .next_back()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len().min(MAX_PROBE_VALUE_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let redacted = redact_secrets(&trimmed[..end]);
    (!redacted.trim().is_empty()).then_some(redacted)
}

fn sanitize(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_secrets(text),
        Value::Array(items) => items.iter_mut().for_each(sanitize),
        Value::Object(fields) => fields.values_mut().for_each(sanitize),
        _ => {}
    }
}

fn preflight(plan: &Value) -> Result<(), &'static str> {
    let mut stderr = std::io::stderr().lock();
    writeln!(
        stderr,
        "Reproduction preflight (before job execution):\n{plan:#}"
    )
    .and_then(|_| stderr.flush())
    .map_err(|_| "cannot write reproduction preflight")
}

fn default_sandbox_config(image: &str) -> SandboxConfig {
    SandboxConfig {
        runtime: SandboxRuntime::Auto,
        image: image.into(),
        limits: SandboxLimits {
            memory_bytes: 1_073_741_824,
            disk_bytes: 536_870_912,
            processes: 128,
        },
    }
}

fn execute(options: &Options<'_>) -> Result<(u8, Value), &'static str> {
    let recording = Recording::load(options.input, options.job)?;
    let scratch = Scratch::new()?;
    let mirror = ManagedMirror::ensure_from_local(scratch.0.join("git"), "job", options.repo)
        .map_err(|_| "cannot prepare isolated local Git mirror")?;
    let commit = git_identity(mirror.mirror_dir(), &recording.commit, "commit")?;
    let tree = git_identity(mirror.mirror_dir(), &commit, "tree")?;
    if tree != recording.tree {
        return Err("recorded tree does not match the commit");
    }
    let checkout = mirror
        .create_worktree(&commit)
        .map_err(|_| "cannot prepare exact checkout")?;
    let mut config = default_sandbox_config(options.image);
    let mut plan = json!({
        "job": options.job, "commit": commit, "tree": tree, "command": recording.command,
        "status": "prepared", "differences": [
            {"field":"platform", "recorded":recording.platform, "local":"linux", "matches":recording.platform == "linux"},
            {"field":"arch", "recorded":recording.arch, "local":null, "matches":null},
            {"field":"image", "recorded":recording.image, "local":options.image, "matches":null, "note":"image reference equality does not establish image identity"}
        ],
        "tools": [], "missing_services":recording.services,
        "secret_placeholders":recording.secrets.iter().map(|name| json!({"name":name,"placeholder":format!("__SUPREMAL_SECRET_{name}__")})).collect::<Vec<_>>(),
        "limitations":["network disabled; fresh read-only tree; writes available under /tmp", "no host credentials or services inherited", "submodules and LFS objects are not fetched"],
        "fix_verified":false
    });
    for (program, _, version) in &recording.tools {
        plan["tools"].as_array_mut().unwrap().push(json!({
            "program": program,
            "recorded_version": version,
            "local_version": null,
            "status": "not_probed"
        }));
    }
    sanitize(&mut plan);
    if !options.execute {
        return Ok((EXIT_OK, plan));
    }
    if !recording.services.is_empty() {
        plan["status"] = json!("cannot_reproduce");
        plan["reason"] =
            json!("required external services are unavailable in the isolated runtime");
        preflight(&plan)?;
        return Ok((EXIT_INCOMPLETE, plan));
    }
    let (runtime, image) = match resolve_local_sandbox_image_detailed(config.runtime, &config.image)
    {
        Ok(resolved) => resolved,
        Err(err) => {
            plan["status"] = json!("cannot_reproduce");
            plan["reason"] = json!(redact_secrets(&err.message()));
            plan["sandbox_error"] = json!(err.code());
            preflight(&plan)?;
            return Ok((EXIT_INCOMPLETE, plan));
        }
    };
    config.runtime = runtime;
    config.image = image;
    plan["differences"][2]["local_image_id"] = json!(config.image);
    if recording.image.starts_with("sha256:") {
        plan["differences"][2]["matches"] = json!(recording.image == config.image);
    }
    // Probe inside the selected image, never by executing recording data on host.
    let arch_check = check(
        VERSION_PROBE,
        vec![literal(&recording.arch), "uname".into(), "-m".into()],
        10,
    );
    let arch_capture = run_check_in_sandbox_captured(
        &config,
        &arch_check,
        checkout.path(),
        checkout.path(),
        ScratchMode::DataOnly,
        ArgMode::Verbatim,
        MAX_CAPTURE_BYTES,
    );
    let local_arch = parse_probe_value(arch_capture.stdout.as_deref());
    plan["differences"][1]["local"] = json!(local_arch);
    plan["differences"][1]["diagnostic"] =
        json!(arch_capture.outcome.diagnostic.map(|s| redact_secrets(&s)));
    plan["differences"][1]["matches"] = match arch_capture.exit_code {
        Some(0) => json!(true),
        Some(1) => json!(false),
        _ => Value::Null,
    };
    for (i, (program, version_args, version)) in recording.tools.iter().enumerate() {
        let mut args = vec![literal(version), program.clone()];
        args.extend(version_args.iter().cloned());
        let tool_capture = run_check_in_sandbox_captured(
            &config,
            &check(VERSION_PROBE, args, 10),
            checkout.path(),
            checkout.path(),
            ScratchMode::DataOnly,
            ArgMode::Verbatim,
            MAX_CAPTURE_BYTES,
        );
        let local_version = parse_probe_value(tool_capture.stdout.as_deref());
        plan["tools"][i]["local_version"] = json!(local_version);
        plan["tools"][i]["status"] = json!(match tool_capture.exit_code {
            Some(0) => "matches",
            Some(1) => "different_version",
            _ => "unavailable",
        });
    }
    preflight(&plan)?;
    if !matches!(arch_capture.exit_code, Some(0 | 1))
        || plan["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["status"] == "unavailable")
    {
        plan["status"] = json!("cannot_reproduce");
        plan["reason"] =
            json!("sandbox, selected image, architecture probe, or required tool unavailable");
        return Ok((EXIT_INCOMPLETE, plan));
    }
    let mut args = vec![
        recording.expected_exit.to_string(),
        literal(&recording.signature),
    ];
    args.extend(recording.secrets);
    args.push("--".into());
    args.extend(recording.command);
    let run_capture = run_check_in_sandbox_captured(
        &config,
        &check(WRAPPER, args, recording.timeout),
        checkout.path(),
        checkout.path(),
        ScratchMode::ExecutableBuilds,
        ArgMode::Verbatim,
        MAX_CAPTURE_BYTES,
    );
    let resource_limit_hit = matches!(
        run_capture.outcome.reason,
        Some(NotEvaluatedReason::MemoryLimit | NotEvaluatedReason::TimedOut)
    );
    let report = parse_wrapper_report(
        run_capture.exit_code,
        run_capture.stdout.as_deref(),
        resource_limit_hit,
    );
    let (exit, outcome, reason): (u8, &str, String) = match (report.outcome, report.mismatch_cause)
    {
        (ReproductionOutcome::Reproduced, _) => (
            EXIT_OK,
            "reproduced",
            String::from("recorded exit code and literal failure signature matched"),
        ),
        (ReproductionOutcome::DidNotReproduce, _) => (
            EXIT_FAILED,
            "did_not_reproduce",
            String::from("check passed locally; this does not establish a fix"),
        ),
        (ReproductionOutcome::DifferentFailure, Some(MismatchCause::ExitCodeMismatch)) => (
            EXIT_FAILED,
            "different_failure",
            match report.actual_exit_code {
                Some(actual) => format!(
                    "local exit code {actual} differs from recorded exit code {}",
                    recording.expected_exit
                ),
                None => String::from("local exit code differs from the recording"),
            },
        ),
        (ReproductionOutcome::DifferentFailure, Some(MismatchCause::SignatureMismatch)) => (
            EXIT_FAILED,
            "different_failure",
            String::from("local exit code matched, but failure signature was not found in output"),
        ),
        (ReproductionOutcome::DifferentFailure, _) => (
            EXIT_FAILED,
            "different_failure",
            String::from("local exit code or failure signature differs from the recording"),
        ),
        (ReproductionOutcome::CannotReproduce, Some(MismatchCause::ResourceLimit)) => (
            EXIT_INCOMPLETE,
            "cannot_reproduce",
            String::from("execution hit a container resource limit (memory, time, or file size)"),
        ),
        (ReproductionOutcome::CannotReproduce, _) => (
            EXIT_INCOMPLETE,
            "cannot_reproduce",
            String::from("command unavailable, runtime failure, or resource limit"),
        ),
    };
    plan["status"] = json!(outcome);
    plan["reason"] = json!(reason);
    plan["actual_exit_code"] = json!(report.actual_exit_code);
    plan["mismatch_cause"] = json!(report.mismatch_cause.map(MismatchCause::as_str));
    plan["sandbox_reason"] = json!(run_capture.outcome.reason.map(|r| format!("{r:?}")));
    Ok((exit, plan))
}

fn execute_record(options: &RecordOptions) -> Result<(u8, Value), &'static str> {
    let scratch = Scratch::new()?;
    let mirror = ManagedMirror::ensure_from_local(scratch.0.join("git"), "record", &options.repo)
        .map_err(|_| "cannot prepare isolated local Git mirror")?;
    let commit = git_identity(mirror.mirror_dir(), &options.rev, "commit")?;
    let tree = git_identity(mirror.mirror_dir(), &commit, "tree")?;
    let checkout = mirror
        .create_worktree(&commit)
        .map_err(|_| "cannot prepare exact checkout")?;
    let mut config = default_sandbox_config(&options.image);
    let (runtime, image_id) =
        match resolve_local_sandbox_image_detailed(config.runtime, &config.image) {
            Ok(resolved) => resolved,
            Err(err) => {
                return Ok((
                    EXIT_INCOMPLETE,
                    json!({
                        "status": "cannot_record",
                        "reason": redact_secrets(&err.message()),
                        "sandbox_error": err.code(),
                    }),
                ));
            }
        };
    config.runtime = runtime;
    config.image = image_id.clone();

    let arch_capture = run_check_in_sandbox_captured(
        &config,
        &check(VALUE_PROBE, vec!["uname".into(), "-m".into()], 10),
        checkout.path(),
        checkout.path(),
        ScratchMode::DataOnly,
        ArgMode::Verbatim,
        MAX_CAPTURE_BYTES,
    );
    let Some(arch) = (arch_capture.exit_code == Some(0))
        .then(|| parse_probe_value(arch_capture.stdout.as_deref()))
        .flatten()
    else {
        return Ok((
            EXIT_INCOMPLETE,
            json!({
                "status": "cannot_record",
                "reason": "cannot probe container architecture via uname -m",
            }),
        ));
    };

    let mut probed_tools = Vec::with_capacity(options.tools.len());
    for (program, version_args) in &options.tools {
        let mut args = vec![program.clone()];
        args.extend(version_args.iter().cloned());
        let capture = run_check_in_sandbox_captured(
            &config,
            &check(VALUE_PROBE, args, 10),
            checkout.path(),
            checkout.path(),
            ScratchMode::DataOnly,
            ArgMode::Verbatim,
            MAX_CAPTURE_BYTES,
        );
        let Some(version) = (capture.exit_code == Some(0))
            .then(|| parse_probe_value(capture.stdout.as_deref()))
            .flatten()
        else {
            return Ok((
                EXIT_INCOMPLETE,
                json!({
                    "status": "cannot_record",
                    "reason": format!("cannot probe tool version for {program} inside container"),
                }),
            ));
        };
        probed_tools.push(json!({
            "program": program,
            "version_args": version_args,
            "version": version,
        }));
    }

    let mut recording = json!({
        "schema": "supremal.reproduction.v1",
        "job": options.job,
        "commit": commit,
        "tree": tree,
        "command": options.command,
        "exit_code": options.exit_code,
        "signature": options.signature,
        "timeout_secs": options.timeout_secs,
        "environment": {
            "platform": "linux",
            "arch": arch,
            "image": image_id,
            "tools": probed_tools,
            "services": options.services,
        },
        "secrets": options.secrets,
    });
    sanitize(&mut recording);
    let rendered =
        serde_json::to_string_pretty(&recording).map_err(|_| "cannot serialize job recording")?;
    fs::write(&options.output, format!("{rendered}\n"))
        .map_err(|_| "cannot write job recording file")?;
    // Verify the written file passes Recording::load verbatim.
    Recording::load(&options.output, &options.job)?;
    Ok((
        EXIT_OK,
        json!({
            "status": "recorded",
            "output": options.output,
            "schema": "supremal.reproduction.v1",
            "job": options.job,
            "commit": commit,
            "tree": tree,
            "environment": recording["environment"],
        }),
    ))
}

fn run_record(args: &[String]) -> ExitCode {
    let json_requested = args.iter().any(|arg| arg == "--json");
    let options = match record_options(args) {
        Ok(opts) => opts,
        Err(error) => {
            if json_requested {
                emit_json(
                    "reproduce record",
                    false,
                    &json!({"status": "cannot_record", "reason": error}).to_string(),
                );
            } else {
                eprintln!("{error}\n{RECORD_USAGE}");
            }
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let (exit, data) = match execute_record(&options) {
        Ok(result) => result,
        Err(error) => (
            EXIT_USAGE,
            json!({"status": "cannot_record", "reason": error}),
        ),
    };
    if options.json {
        emit_json("reproduce record", exit == EXIT_OK, &data.to_string());
    } else {
        println!("{data:#}");
    }
    ExitCode::from(exit)
}

pub(super) fn run(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) == Some("record") {
        return run_record(&args[1..]);
    }
    let Some(options) = options(args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let (exit, data) = match execute(&options) {
        Ok(result) => result,
        Err(error) => (
            EXIT_USAGE,
            json!({"status":"cannot_reproduce", "reason":error, "fix_verified":false}),
        ),
    };
    if options.json {
        emit_json("reproduce", exit == EXIT_OK, &data.to_string());
    } else {
        println!("{data:#}");
    }
    ExitCode::from(exit)
}
