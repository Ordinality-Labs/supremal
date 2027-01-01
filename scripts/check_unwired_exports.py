#!/usr/bin/env python3
"""Verify default-feature builds expose zero unwired public connectors or services.

Checks:
1. Every ungated public connector/service symbol exported from
   `crates/forge-connect/src/lib.rs` (matching `*Connector`, `ConnectorRegistry`,
   `*Dispatcher`, `QueueController`, `sync_review_inbox`) has at least one
   non-test caller in `crates/forge-cli/src/` or `crates/forge-server/src/`.
2. Every ungated public service type/function exported from
   `crates/forge-server/src/service.rs` (`NotificationGate`,
   `ProfileNotifications`, `ServiceCheckpoint`, `CatchUpPlan`,
   `check_perf_regression`) has at least one non-test caller in
   `crates/forge-cli/src/` or `crates/forge-server/src/` (outside `service.rs`).
3. `crates/forge-core/src/lib.rs` gates `pub mod sim;` behind `#[cfg(any(test, feature = "sim"))]`.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def strip_test_modules(source: str) -> str:
    """Drop `#[cfg(test)]` sections at the end of a Rust source file."""
    marker = re.search(r"(?m)^\s*#\[cfg\(test\)\]", source)
    return source[: marker.start()] if marker else source


def read_production_sources(directories: list[pathlib.Path], exclude: set[pathlib.Path]) -> str:
    chunks: list[str] = []
    for directory in directories:
        for path in sorted(directory.rglob("*.rs")):
            if path.resolve() in exclude:
                continue
            if path.name == "tests.rs" or "tests" in path.parts:
                continue
            chunks.append(strip_test_modules(path.read_text(encoding="utf-8")))
    return "\n".join(chunks)


def ungated_pub_exports(lib_rs: pathlib.Path) -> list[str]:
    """Return exported symbol names from `pub use ...` statements not guarded by #[cfg(feature = ...)]."""
    lines = lib_rs.read_text(encoding="utf-8").splitlines()
    exports: list[str] = []
    i = 0
    pending_cfg_feature = False
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped.startswith("#[cfg(") and ("feature" in stripped or "test" in stripped):
            pending_cfg_feature = True
            i += 1
            continue
        if not stripped or stripped.startswith("//"):
            i += 1
            continue
        if stripped.startswith("pub mod "):
            mod_name = stripped.removeprefix("pub mod ").rstrip(";").strip()
            if not pending_cfg_feature:
                exports.append(mod_name)
            pending_cfg_feature = False
            i += 1
            continue
        if stripped.startswith("pub use "):
            stmt_lines = [stripped]
            while ";" not in stmt_lines[-1] and i + 1 < len(lines):
                i += 1
                stmt_lines.append(lines[i].strip())
            stmt = " ".join(stmt_lines)
            if not pending_cfg_feature:
                # Extract identifiers inside `{ ... }` or final segment after `::`.
                brace_match = re.search(r"\{([^}]+)\}", stmt)
                if brace_match:
                    for item in brace_match.group(1).split(","):
                        token = item.strip()
                        if not token:
                            continue
                        if " as " in token:
                            token = token.split(" as ", 1)[1].strip()
                        exports.append(token)
                else:
                    target = stmt.removeprefix("pub use ").rstrip(";").strip()
                    if " as " in target:
                        target = target.split(" as ", 1)[1].strip()
                    else:
                        target = target.rsplit("::", 1)[-1]
                    exports.append(target)
            pending_cfg_feature = False
            i += 1
            continue
        pending_cfg_feature = False
        i += 1
    return exports


def main() -> int:
    errors: list[str] = []

    prod_dirs = [
        ROOT / "crates" / "forge-cli" / "src",
        ROOT / "crates" / "forge-server" / "src",
    ]
    connect_lib = ROOT / "crates" / "forge-connect" / "src" / "lib.rs"
    service_rs = (ROOT / "crates" / "forge-server" / "src" / "service.rs").resolve()
    server_lib = (ROOT / "crates" / "forge-server" / "src" / "lib.rs").resolve()

    prod_corpus_all = read_production_sources(prod_dirs, exclude={server_lib})
    prod_corpus_non_service = read_production_sources(
        prod_dirs, exclude={service_rs, server_lib}
    )

    # 1. Verify ungated forge-connect connectors/services have production callers.
    connect_exports = ungated_pub_exports(connect_lib)
    watched_connect_symbols = [
        sym
        for sym in connect_exports
        if (sym.endswith("Connector") and sym != "Connector")
        or sym.endswith("Dispatcher")
        or sym
        in {
            "ConnectorRegistry",
            "QueueController",
            "sync_review_inbox",
            "azure_devops",
            "forgejo",
            "gitlab",
            "mergify",
            "github_actions",
            "queue_control",
            "review",
        }
    ]
    for sym in sorted(set(watched_connect_symbols)):
        if not re.search(rf"\b{re.escape(sym)}\b", prod_corpus_all):
            errors.append(
                f"unwired default-feature forge-connect export `{sym}` has no caller in forge-cli/forge-server"
            )

    # 2. Verify ungated forge-server service exports have production callers.
    service_symbols = [
        "NotificationGate",
        "ProfileNotifications",
        "ServiceCheckpoint",
        "CatchUpPlan",
        "check_perf_regression",
    ]
    for sym in service_symbols:
        if not re.search(rf"\b{re.escape(sym)}\b", prod_corpus_non_service):
            errors.append(
                f"unwired forge-server service export `{sym}` has no caller outside service.rs"
            )

    # 3. Verify forge-core/src/lib.rs gates `pub mod sim;`.
    core_lib = (ROOT / "crates" / "forge-core" / "src" / "lib.rs").read_text(encoding="utf-8")
    if not re.search(
        r'#\[cfg\(any\(test,\s*feature\s*=\s*"sim"\)\)\]\s*\npub mod sim;',
        core_lib,
    ):
        errors.append(
            "crates/forge-core/src/lib.rs must gate `pub mod sim;` behind `#[cfg(any(test, feature = \"sim\"))]`"
        )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: verified {len(watched_connect_symbols)} default-feature forge-connect connector/service exports, "
        f"{len(service_symbols)} forge-server service exports, and gated forge-core::sim."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
