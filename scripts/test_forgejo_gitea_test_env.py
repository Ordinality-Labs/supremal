import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "forgejo_gitea_test_env.sh"


STUB_DOCKER = """#!/usr/bin/env bash
set -euo pipefail

log_file="${STUB_DOCKER_LOG:?}"
printf '%s\\n' "$*" >>"$log_file"

cmd=${1:-}
shift || true

case "$cmd" in
  image)
    if [[ ${1:-} == inspect ]]; then
      if [[ ${STUB_IMAGE_CACHED:-0} == 1 ]]; then
        exit 0
      fi
      exit 1
    fi
    ;;
  pull)
    state_file="${STUB_PULL_COUNT_FILE:?}"
    count=0
    if [[ -f "$state_file" ]]; then
      count=$(<"$state_file")
    fi
    count=$((count + 1))
    printf '%s' "$count" >"$state_file"

    fail_times=${STUB_PULL_FAIL_TIMES:-0}
    fail_code=${STUB_PULL_FAIL_CODE:-125}
    if (( count <= fail_times )); then
      echo "Error response from daemon: Get https://codeberg.org/v2/: net/http: TLS handshake timeout" >&2
      exit "$fail_code"
    fi
    echo "Status: Downloaded newer image for ${1:-}"
    exit 0
    ;;
  run)
    echo "stub-container-123"
    exit 0
    ;;
  port)
    echo "127.0.0.1:30000"
    exit 0
    ;;
  exec)
    for arg in "$@"; do
      if [[ $arg == generate-access-token ]]; then
        echo "deadbeef0123456789abcdef"
        exit 0
      fi
    done
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac

echo "unexpected stub docker invocation: $cmd $*" >&2
exit 99
"""

STUB_CURL = """#!/usr/bin/env bash
set -euo pipefail
exit 0
"""

STUB_SLEEP = """#!/usr/bin/env bash
set -euo pipefail
if [[ -n ${STUB_SLEEP_LOG:-} ]]; then
  printf '%s\\n' "$*" >>"$STUB_SLEEP_LOG"
fi
exit 0
"""


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class ForgejoGiteaTestEnvTests(unittest.TestCase):
    def _run_script(
        self,
        selection: str = "forgejo",
        *,
        image_cached: bool = False,
        pull_fail_times: int = 0,
        pull_fail_code: int = 125,
        extra_env: dict[str, str] | None = None,
        stub_sleep: bool = False,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            docker_log = tmp_path / "docker.log"
            pull_count_file = tmp_path / "pull_count"
            sleep_log = tmp_path / "sleep.log"

            _write_executable(bin_dir / "docker", STUB_DOCKER)
            _write_executable(bin_dir / "curl", STUB_CURL)
            if stub_sleep:
                _write_executable(bin_dir / "sleep", STUB_SLEEP)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["STUB_DOCKER_LOG"] = str(docker_log)
            env["STUB_PULL_COUNT_FILE"] = str(pull_count_file)
            env["STUB_IMAGE_CACHED"] = "1" if image_cached else "0"
            env["STUB_PULL_FAIL_TIMES"] = str(pull_fail_times)
            env["STUB_PULL_FAIL_CODE"] = str(pull_fail_code)
            if stub_sleep:
                env["STUB_SLEEP_LOG"] = str(sleep_log)
            else:
                env.setdefault("DOCKER_PULL_RETRY_DELAY", "0")
            if extra_env:
                env.update(extra_env)

            proc = subprocess.run(
                [
                    "bash",
                    str(SCRIPT),
                    selection,
                    "--",
                    "bash",
                    "-c",
                    'printf "URL=%s TOKEN=%s\\n" "${FORGEJO_TEST_URL:-}" "${FORGEJO_TEST_TOKEN:-}"',
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            docker_calls = (
                docker_log.read_text(encoding="utf-8").splitlines()
                if docker_log.exists()
                else []
            )
            sleep_calls = (
                sleep_log.read_text(encoding="utf-8").splitlines()
                if sleep_log.exists()
                else []
            )
            return proc, docker_calls, sleep_calls

    def test_shell_syntax_is_valid(self) -> None:
        proc = subprocess.run(
            ["bash", "-n", str(SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_cached_image_skips_docker_pull(self) -> None:
        proc, docker_calls, _ = self._run_script(
            "forgejo",
            image_cached=True,
            extra_env={"DOCKER_PULL_RETRY_DELAY": "0"},
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            "URL=http://127.0.0.1:30000 TOKEN=deadbeef0123456789abcdef",
        )
        self.assertIn("image inspect codeberg.org/forgejo/forgejo:10", docker_calls)
        self.assertFalse(
            any(call.startswith("pull ") for call in docker_calls),
            msg=f"expected no docker pull calls, got: {docker_calls}",
        )
        self.assertTrue(any(call.startswith("run ") for call in docker_calls))
        self.assertIn("rm -fv stub-container-123", docker_calls)

    def test_transient_pull_failure_recovers_within_retries(self) -> None:
        proc, docker_calls, _ = self._run_script(
            "forgejo",
            image_cached=False,
            pull_fail_times=2,
            pull_fail_code=125,
            extra_env={"DOCKER_PULL_RETRY_DELAY": "0"},
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            "URL=http://127.0.0.1:30000 TOKEN=deadbeef0123456789abcdef",
        )
        pull_calls = [c for c in docker_calls if c.startswith("pull ")]
        self.assertEqual(len(pull_calls), 3)
        self.assertIn("Warning: docker pull codeberg.org/forgejo/forgejo:10 failed (attempt 1/4, exit 125)", proc.stderr)
        self.assertIn("Warning: docker pull codeberg.org/forgejo/forgejo:10 failed (attempt 2/4, exit 125)", proc.stderr)
        self.assertTrue(any(call.startswith("run ") for call in docker_calls))

    def test_retry_exhaustion_propagates_failure_and_skips_run(self) -> None:
        proc, docker_calls, _ = self._run_script(
            "forgejo",
            image_cached=False,
            pull_fail_times=10,
            pull_fail_code=125,
            extra_env={"DOCKER_PULL_RETRY_DELAY": "0"},
        )
        self.assertEqual(proc.returncode, 125, msg=proc.stderr)
        pull_calls = [c for c in docker_calls if c.startswith("pull ")]
        self.assertEqual(len(pull_calls), 4)  # 1 initial + 3 retries
        self.assertFalse(
            any(call.startswith("run ") for call in docker_calls),
            msg=f"docker run should not be called after pull exhaustion: {docker_calls}",
        )
        self.assertIn("Failed to pull codeberg.org/forgejo/forgejo:10 after 4 attempt(s) (exit 125)", proc.stderr)

    def test_retry_count_and_exponential_backoff_overrides(self) -> None:
        proc, docker_calls, sleep_calls = self._run_script(
            "gitea",
            image_cached=False,
            pull_fail_times=10,
            pull_fail_code=125,
            stub_sleep=True,
        )
        self.assertEqual(proc.returncode, 125, msg=proc.stderr)
        pull_calls = [c for c in docker_calls if c.startswith("pull ")]
        self.assertEqual(len(pull_calls), 4)
        self.assertEqual(sleep_calls, ["5", "10", "20"])

        proc_zero, docker_calls_zero, _ = self._run_script(
            "gitea",
            image_cached=False,
            pull_fail_times=10,
            pull_fail_code=125,
            extra_env={"DOCKER_PULL_RETRIES": "0", "DOCKER_PULL_RETRY_DELAY": "0"},
        )
        self.assertEqual(proc_zero.returncode, 125, msg=proc_zero.stderr)
        pull_calls_zero = [c for c in docker_calls_zero if c.startswith("pull ")]
        self.assertEqual(len(pull_calls_zero), 1)

    def test_invalid_retry_env_fails_fast(self) -> None:
        proc, docker_calls, _ = self._run_script(
            "forgejo",
            image_cached=False,
            extra_env={"DOCKER_PULL_RETRIES": "not-a-number", "DOCKER_PULL_RETRY_DELAY": "0"},
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("DOCKER_PULL_RETRIES must be a non-negative integer", proc.stderr)
        self.assertEqual(docker_calls, [])


if __name__ == "__main__":
    unittest.main()
