use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use forge_core::batch_rehearsal::CandidateCheckSpec;
use forge_core::check_class::CheckClass;
use forge_core::reproduce::{ReproductionOutcome, classify_wrapper_status};
use forge_git::sandbox::{
    SandboxConfig, SandboxLimits, SandboxRuntime, ScratchMode, resolve_local_sandbox_image,
    run_check_in_sandbox_with_status,
};
use forge_git::{ManagedMirror, TrunkCheckCommand, safe_git_command};
use serde_json::{Value, json};

use crate::output::{OutputMode, emit_usage_error};
use crate::{EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

#[cfg(test)]
#[path = "reproduce_tests.rs"]
mod tests;

const USAGE: &str =
    "Usage: sup reproduce JOB --input FILE --repo PATH --image IMAGE [--run] [--json]";

// No candidate text is interpolated into shell source. Statuses are this
// wrapper's protocol, independent of the candidate's own exit code.
const WRAPPER: &str = r#"
expected=$1; signature=$(printf '%b' "$2"); shift 2
while [ "$1" != '--' ]; do
    name=$1; shift
    export "$name=__SUPREMAL_SECRET_${name}__" || exit 3
done
shift
command -v "$1" >/dev/null 2>&1 || exit 3
if [ "$(uname -s)" = Linux ]; then ulimit -f 65536 || exit 3; fi
log="${TMPDIR:-/tmp}/supremal-reproduction.log"
"$@" >"$log" 2>&1
actual=$?
[ "$actual" -eq 126 ] || [ "$actual" -eq 127 ] && exit 3
[ "$actual" -eq 0 ] && exit 1
[ "$actual" -eq "$expected" ] || exit 2
grep -F -q -- "$signature" "$log"
case $? in 0) exit 0;; 1) exit 2;; *) exit 3;; esac
"#;

const VERSION_PROBE: &str = r#"
expected=$(printf '%b' "$1"); shift
command -v "$1" >/dev/null 2>&1 || exit 3
actual=$("$@" 2>&1) || exit 3
[ "$actual" = "$expected" ] && exit 0
exit 1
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
        if command.is_empty() || command[0].starts_with('-') {
            return Err("recording requires a command argument array");
        }
        let signature = string(&value["signature"])?;
        if signature.contains(['\r', '\n']) {
            return Err("signature must be one literal line");
        }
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
            if !name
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
                .contains(&name.as_str())
            {
                return Err(
                    "secret names must be uppercase environment identifiers, excluding runtime settings",
                );
            }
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

// Escape bytes so the sandbox's {tree}/{tool} argument substitution cannot
// alter recorded signatures or expected version output. POSIX printf decodes it.
fn literal(text: &str) -> String {
    text.bytes().map(|b| format!("\\0{b:03o}")).collect()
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
    let mut config = SandboxConfig {
        runtime: SandboxRuntime::Auto,
        image: options.image.into(),
        limits: SandboxLimits {
            memory_bytes: 1_073_741_824,
            disk_bytes: 536_870_912,
            processes: 128,
        },
    };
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
        plan["tools"]
            .as_array_mut()
            .unwrap()
            .push(json!({"program":program,"recorded_version":version,"status":"not_probed"}));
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
    let Some((runtime, image)) = resolve_local_sandbox_image(config.runtime, &config.image) else {
        plan["status"] = json!("cannot_reproduce");
        plan["reason"] = json!("sandbox or selected local image unavailable");
        preflight(&plan)?;
        return Ok((EXIT_INCOMPLETE, plan));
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
    let (arch_result, arch_status) = run_check_in_sandbox_with_status(
        &config,
        &arch_check,
        checkout.path(),
        checkout.path(),
        ScratchMode::DataOnly,
    );
    plan["differences"][1]["diagnostic"] =
        json!(arch_result.diagnostic.map(|s| redact_secrets(&s)));
    plan["differences"][1]["matches"] = match arch_status {
        Some(0) => json!(true),
        Some(1) => json!(false),
        _ => Value::Null,
    };
    for (i, (program, version_args, version)) in recording.tools.iter().enumerate() {
        let mut args = vec![literal(version), program.clone()];
        args.extend(version_args.iter().cloned());
        let (_, status) = run_check_in_sandbox_with_status(
            &config,
            &check(VERSION_PROBE, args, 10),
            checkout.path(),
            checkout.path(),
            ScratchMode::DataOnly,
        );
        plan["tools"][i]["status"] = json!(match status {
            Some(0) => "matches",
            Some(1) => "different_version",
            _ => "unavailable",
        });
    }
    preflight(&plan)?;
    if !matches!(arch_status, Some(0 | 1))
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
    let (result, status) = run_check_in_sandbox_with_status(
        &config,
        &check(WRAPPER, args, recording.timeout),
        checkout.path(),
        checkout.path(),
        ScratchMode::ExecutableBuilds,
    );
    let (exit, outcome, reason) = match classify_wrapper_status(status) {
        ReproductionOutcome::Reproduced => (
            EXIT_OK,
            "reproduced",
            "recorded exit code and literal failure signature matched",
        ),
        ReproductionOutcome::DidNotReproduce => (
            EXIT_FAILED,
            "did_not_reproduce",
            "check passed locally; this does not establish a fix",
        ),
        ReproductionOutcome::DifferentFailure => (
            EXIT_FAILED,
            "different_failure",
            "local exit code or failure signature differs from the recording",
        ),
        ReproductionOutcome::CannotReproduce => (
            EXIT_INCOMPLETE,
            "cannot_reproduce",
            "command unavailable, runtime failure, or resource limit",
        ),
    };
    plan["status"] = json!(outcome);
    plan["reason"] = json!(reason);
    plan["sandbox_reason"] = json!(result.reason.map(|r| format!("{r:?}")));
    Ok((exit, plan))
}

pub(super) fn run(args: &[String]) -> ExitCode {
    let mode = OutputMode::from_args(args);
    let Some(options) = options(args) else {
        return emit_usage_error("reproduce", mode, USAGE);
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
        format_human(&data);
    }
    ExitCode::from(exit)
}

fn format_human(data: &Value) {
    let status = data["status"].as_str().unwrap_or("unknown");
    if let Some(job) = data["job"].as_str() {
        println!("Reproduce {job}: {status}");
    } else {
        println!("Reproduce: {status}");
    }
    if let Some(reason) = data["reason"].as_str() {
        println!("  Reason: {reason}");
    }
    if let Some(commit) = data["commit"].as_str() {
        println!("  Commit: {commit}");
    }
    if let Some(tree) = data["tree"].as_str() {
        println!("  Tree: {tree}");
    }
    if let Some(cmd) = data["command"].as_array().filter(|a| !a.is_empty()) {
        let joined = cmd
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        println!("  Command: {joined}");
    }
    if let Some(diffs) = data["differences"].as_array().filter(|a| !a.is_empty()) {
        println!("  Environment:");
        for diff in diffs {
            let field = diff["field"].as_str().unwrap_or("unknown");
            let recorded = diff["recorded"].as_str().unwrap_or("-");
            let local = diff["local"].as_str().unwrap_or("unprobed");
            let matches = match diff["matches"].as_bool() {
                Some(true) => "matches",
                Some(false) => "differs",
                None => "unknown",
            };
            println!("    {field}: recorded={recorded} local={local} ({matches})");
        }
    }
    if let Some(tools) = data["tools"].as_array().filter(|a| !a.is_empty()) {
        println!("  Tools:");
        for tool in tools {
            let program = tool["program"].as_str().unwrap_or("-");
            let ver = tool["recorded_version"].as_str().unwrap_or("-");
            let st = tool["status"].as_str().unwrap_or("unknown");
            println!("    {program} ({ver}): {st}");
        }
    }
    if let Some(missing) = data["missing_services"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        let joined = missing
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        println!("  Missing services: {joined}");
    }
    let verified = data["fix_verified"].as_bool().unwrap_or(false);
    println!("  Fix verified: {}", if verified { "yes" } else { "no" });
}
