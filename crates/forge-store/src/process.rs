pub(crate) fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(output) = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .output()
        else {
            return true;
        };
        ps_reports_live_process(output.status.code(), &output.stdout, &output.stderr)
    }
    #[cfg(windows)]
    {
        let pid_str = pid.to_string();
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/NH", "/FO", "CSV", "/FI"])
            .arg(format!("PID eq {pid_str}"))
            .output()
        else {
            return true;
        };
        tasklist_reports_live_process(output.status.success(), &output.stdout, &output.stderr, pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

#[cfg(any(unix, test))]
fn ps_reports_live_process(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> bool {
    // ps exits 1 with no output when the selected PID does not exist. Other
    // failures are inconclusive and must fail closed so active writes or locks
    // are never removed.
    if code == Some(1) && stdout.iter().all(u8::is_ascii_whitespace) && stderr.is_empty() {
        return false;
    }
    if code != Some(0) || !stderr.is_empty() {
        return true;
    }
    let state = String::from_utf8_lossy(stdout);
    let state = state.trim();
    state.is_empty() || !state.starts_with('Z')
}

#[cfg(any(windows, test))]
fn tasklist_reports_live_process(success: bool, stdout: &[u8], stderr: &[u8], pid: u32) -> bool {
    const NO_TASKS: &str = "INFO: No tasks are running which match the specified criteria.";

    if !success {
        return true;
    }
    let stdout_text = String::from_utf8_lossy(stdout);
    let stdout_trimmed = stdout_text.trim().trim_start_matches('\u{feff}');
    if stdout_trimmed.contains(&format!(",\"{pid}\",")) {
        return true;
    }
    let stderr_text = String::from_utf8_lossy(stderr);
    let stderr_trimmed = stderr_text.trim().trim_start_matches('\u{feff}');
    // Fail closed if a localized or unexpected response cannot prove that the
    // selected owner is gone.
    let confirmed_absent = (stdout_trimmed == NO_TASKS && stderr_trimmed.is_empty())
        || (stdout_trimmed.is_empty() && stderr_trimmed == NO_TASKS);
    !confirmed_absent
}

#[cfg(test)]
mod tests {
    use super::{pid_is_alive, ps_reports_live_process, tasklist_reports_live_process};

    #[test]
    fn pid_zero_is_never_alive() {
        assert!(!pid_is_alive(0));
    }

    #[test]
    fn inconclusive_process_probes_preserve_staged_writes() {
        assert!(ps_reports_live_process(
            Some(1),
            b"",
            b"ps: permission denied\n"
        ));
        assert!(ps_reports_live_process(Some(2), b"", b""));
        assert!(ps_reports_live_process(None, b"", b""));
        assert!(ps_reports_live_process(Some(0), b"", b""));
        assert!(tasklist_reports_live_process(false, b"", b"", 42));
        assert!(tasklist_reports_live_process(true, b"", b"", 42));
        assert!(tasklist_reports_live_process(
            true,
            b"unexpected response",
            b"",
            42
        ));
        assert!(tasklist_reports_live_process(
            true,
            b"",
            b"ERROR: Access is denied.\r\n",
            42
        ));
        assert!(tasklist_reports_live_process(
            true,
            b"INFO: No tasks are running which match the specified criteria.\r\n",
            b"ERROR: Access is denied.\r\n",
            42
        ));
    }

    #[test]
    fn successful_process_probes_distinguish_live_dead_and_zombie_owners() {
        assert!(ps_reports_live_process(Some(0), b"S+\n", b""));
        assert!(!ps_reports_live_process(Some(0), b"Z\n", b""));
        assert!(!ps_reports_live_process(Some(1), b"", b""));
        assert!(tasklist_reports_live_process(
            true,
            b"\"sup.exe\",\"42\",\"Console\"\n",
            b"",
            42
        ));
        assert!(!tasklist_reports_live_process(
            true,
            b"INFO: No tasks are running which match the specified criteria.\n",
            b"",
            42
        ));
        assert!(!tasklist_reports_live_process(
            true,
            b"\xef\xbb\xbfINFO: No tasks are running which match the specified criteria.\r\n",
            b"",
            42
        ));
        assert!(!tasklist_reports_live_process(
            true,
            b"",
            b"INFO: No tasks are running which match the specified criteria.\r\n",
            42
        ));
    }
}
