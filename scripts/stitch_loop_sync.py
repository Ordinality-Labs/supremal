"""Validate or send a Supremal repository snapshot with the Stitch CLI."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from .automation import stitch_snapshot as snapshot
else:
    from automation import stitch_snapshot as snapshot

AUTH_KEYS = ("STITCH_API_KEY", "STITCH_ACCESS_TOKEN")
GRAPH_KEYS = ("SPANNERCG_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN")
SECRET_KEYS = AUTH_KEYS + GRAPH_KEYS
BEARER = re.compile(r"\bBearer[ \t]+[^\s\"',;]+", re.IGNORECASE)


def redact(text, env):
    values = {env.get(key, "").strip() for key in SECRET_KEYS} - {""}
    text = BEARER.sub("Bearer [REDACTED]", text)
    if not values:
        return text
    pattern = "|".join(re.escape(value) for value in sorted(values, key=len, reverse=True))
    return re.sub(pattern, "[REDACTED]", text)


def stitch_command(binary):
    if os.name == "nt" and binary == "stitch":
        shim = shutil.which("stitch.cmd")
        if shim:
            prefix = Path(shim).parent
            entry = prefix / "node_modules" / "@google" / "stitch" / "dist" / "stitch.js"
            node = prefix / "node.exe"
            node = str(node) if node.is_file() else shutil.which("node")
            if entry.is_file() and node:
                return [node, str(entry)]
    executable = shutil.which(binary)
    if executable and (os.name != "nt" or Path(executable).suffix.lower() == ".exe"):
        return [executable]
    return None


def context_body(payload, source):
    if not source.strip():
        raise ValueError("--data-source must not be empty")
    if len(snapshot.render(payload, compact=True).encode("utf-8")) > 10_000_000:
        raise ValueError("snapshot exceeds the Stitch context data limit (10 MB)")
    return {
        "dataSource": source,
        "description": f"Supremal repository snapshot at Git commit {payload['git']['head']}.",
        "data": payload,
        "schema": snapshot.SCHEMA,
        "annotations": {"repository": snapshot.REPO, "commit": payload["git"]["head"]},
    }


def has_stitch_session(command, root, env):
    result = subprocess.run(
        [*command, "status", "--json"], cwd=root,
        env={key: value for key, value in env.items() if key not in SECRET_KEYS},
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode:
        return False
    try:
        status = json.loads(result.stdout)
    except ValueError:
        return False
    return isinstance(status, dict) and status.get("authenticated") is True


def invoke_stitch(command, args, body, env):
    child_env = {key: value for key, value in env.items() if key not in GRAPH_KEYS}
    if not args.update:
        for key in AUTH_KEYS:
            child_env.pop(key, None)
    if args.update and args.context_id:
        command = [*command, "edit", "context", args.context_id]
    else:
        command = [*command, "create", "context"]
    command += [
        "--workspace", snapshot.WORKSPACE, "--format", "json",
        "--json", snapshot.render(body, args.compact).strip(),
    ]
    if not args.update:
        command.append("--dry-run")
    result = subprocess.run(
        command, cwd=args.repo_root, env=child_env, capture_output=True,
        text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode:
        raise ValueError(f"Stitch CLI exited {result.returncode}: {result.stderr.strip() or result.stdout.strip()}")
    response = json.loads(result.stdout)
    if not isinstance(response, dict) or response.get("success") is not True:
        raise ValueError("Stitch CLI did not report success")
    if not args.update and not (
        isinstance(response.get("data"), dict) and response["data"].get("dryRun") is True
    ):
        raise ValueError("Stitch CLI did not confirm a dry run")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--update", action="store_true")
    parser.add_argument("--compact", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--repo-root", type=Path, default=snapshot.ROOT)
    parser.add_argument("--commit-sha")
    parser.add_argument("--allow-dirty", action="store_true")
    parser.add_argument("--allow-missing-spannercg", action="store_true")
    parser.add_argument("--skip-doc-drift-check", action="store_true")
    parser.add_argument("--stitch-bin", default=None, help="Stitch executable (default: stitch if installed)")
    parser.add_argument("--context-id")
    parser.add_argument("--data-source", default="supremal-repo-snapshot")
    for output in ("spannercg-json", "snapshot-out", "telemetry-out", "step-summary"):
        parser.add_argument(f"--{output}", type=Path)
    return parser.parse_args(argv)


def sync(args, env, telemetry):
    command = stitch_command(args.stitch_bin or "stitch")
    if args.update:
        if command is None:
            raise ValueError("Stitch CLI executable not found (install @google/stitch)")
        if not any(env.get(key, "").strip() for key in AUTH_KEYS) and not has_stitch_session(
            command, args.repo_root, env
        ):
            raise ValueError("--update requires a signed-in Stitch CLI or STITCH_API_KEY or STITCH_ACCESS_TOKEN")
    if args.context_id is not None and (not args.context_id.strip() or args.context_id.startswith("-")):
        raise ValueError("--context-id must be a nonempty ID, not a flag")
    snapshot.check_binding(args.repo_root)
    payload = snapshot.build_snapshot(
        args.repo_root, spannercg_json=args.spannercg_json, allow_dirty=args.allow_dirty,
        allow_missing_spannercg=args.allow_missing_spannercg, compact=args.compact,
        skip_doc_drift_check=args.skip_doc_drift_check,
    )
    head = payload["git"]["head"]
    if args.commit_sha is not None and args.commit_sha.lower() != head:
        raise ValueError("--commit-sha must match the checked-out Git HEAD")
    telemetry["commit"] = head
    body = context_body(payload, args.data_source)
    # Do not include credentials if any input file or caller accidentally supplied them.
    encoded = snapshot.render(body, True)
    if redact(encoded, env) != encoded:
        raise ValueError("context data contains credentials and will not be sent")
    if args.snapshot_out is not None:
        args.snapshot_out.write_text(snapshot.render(payload, args.compact), encoding="utf-8")
    if command is None:
        if args.stitch_bin is not None:
            raise ValueError("Stitch CLI executable not found (install @google/stitch)")
        telemetry["validation"] = "offline"
        return "OK: Stitch context validated offline (CLI not installed; no data sent)"
    invoke_stitch(command, args, body, env)
    telemetry["validation"] = "stitch-cli"
    telemetry["published"] = args.update
    return "OK: Stitch context published" if args.update else "OK: Stitch CLI confirmed dry-run (no data sent)"


def main(argv=None, env=None):
    args = parse_args(argv)
    env = os.environ if env is None else env
    telemetry = {"mode": "update" if args.update else "dry-run", "published": False}
    try:
        message = sync(args, env, telemetry)
        telemetry["status"] = "ok"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        message = redact(str(error), env)
        telemetry.update(status="error", error=message)
    try:
        if args.telemetry_out is not None:
            args.telemetry_out.write_text(snapshot.render(telemetry), encoding="utf-8")
        if args.step_summary is not None:
            with args.step_summary.open("a", encoding="utf-8") as output:
                output.write(f"## Supremal Stitch Loop\n\n- Mode: {telemetry['mode']}\n"
                             f"- Status: {telemetry['status']}\n- Published: {telemetry['published']}\n")
    except OSError as error:
        print(f"error: {redact(str(error), env)}", file=sys.stderr)
        return 1
    if telemetry["status"] == "error":
        print(f"error: {message}", file=sys.stderr)
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
