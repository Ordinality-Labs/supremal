//! Latency percentiles, RSS memory sampling, and host environment reporting.

use serde_json::{Value, json};

/// Cold and warm latency measurements in microseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatencySummary {
    pub cold_us: u64,
    pub warm_p50_us: u64,
    pub warm_p95_us: u64,
    pub warm_min_us: u64,
    pub warm_max_us: u64,
    pub iterations: usize,
}

impl LatencySummary {
    pub fn from_samples(cold_us: u64, mut warm_samples_us: Vec<u64>) -> Self {
        warm_samples_us.sort_unstable();
        let iterations = warm_samples_us.len();
        let warm_p50_us = percentile_sorted(&warm_samples_us, 50);
        let warm_p95_us = percentile_sorted(&warm_samples_us, 95);
        let warm_min_us = warm_samples_us.first().copied().unwrap_or(0);
        let warm_max_us = warm_samples_us.last().copied().unwrap_or(0);
        Self {
            cold_us,
            warm_p50_us,
            warm_p95_us,
            warm_min_us,
            warm_max_us,
            iterations,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "cold_ms": us_to_ms(self.cold_us),
            "cold_us": self.cold_us,
            "warm_p50_ms": us_to_ms(self.warm_p50_us),
            "warm_p50_us": self.warm_p50_us,
            "warm_p95_ms": us_to_ms(self.warm_p95_us),
            "warm_p95_us": self.warm_p95_us,
            "warm_min_ms": us_to_ms(self.warm_min_us),
            "warm_max_ms": us_to_ms(self.warm_max_us),
            "iterations": self.iterations,
        })
    }
}

/// Nearest-rank percentile on a non-empty sorted slice of microsecond samples.
pub fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = sorted.len().saturating_mul(pct).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

pub fn us_to_ms(us: u64) -> f64 {
    (us as f64) / 1000.0
}

/// Process RSS memory snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub rss_bytes: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
    pub source: &'static str,
}

impl MemorySnapshot {
    pub fn to_json(&self) -> Value {
        json!({
            "rss_bytes": self.rss_bytes,
            "peak_rss_bytes": self.peak_rss_bytes,
            "source": self.source,
        })
    }
}

/// Read current and peak RSS memory using only `std` (zero external dependencies).
pub fn read_memory_snapshot() -> MemorySnapshot {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            let rss_bytes = parse_proc_status_kb(&status, "VmRSS:").map(|kb| kb * 1024);
            let peak_rss_bytes = parse_proc_status_kb(&status, "VmHWM:").map(|kb| kb * 1024);
            if rss_bytes.is_some() || peak_rss_bytes.is_some() {
                return MemorySnapshot {
                    rss_bytes,
                    peak_rss_bytes: peak_rss_bytes.or(rss_bytes),
                    source: "proc_self_status",
                };
            }
        }
    }

    #[cfg(unix)]
    {
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            && out.status.success()
            && let Ok(text) = std::str::from_utf8(&out.stdout)
            && let Ok(kb) = text.trim().parse::<u64>()
        {
            let bytes = kb.saturating_mul(1024);
            return MemorySnapshot {
                rss_bytes: Some(bytes),
                peak_rss_bytes: Some(bytes),
                source: "ps_rss",
            };
        }
    }

    MemorySnapshot {
        rss_bytes: None,
        peak_rss_bytes: None,
        source: "unavailable",
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_status_kb(status: &str, prefix: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let rest = line.strip_prefix(prefix)?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })
}

/// Host environment metadata for reproducible performance reports.
pub fn host_environment_json() -> Value {
    let cpu_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpu_count": cpu_count,
        "profile": profile,
        "telemetry": false,
        "network_calls": 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_sorted_computes_nearest_rank() {
        let samples = vec![10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert_eq!(percentile_sorted(&samples, 50), 50);
        assert_eq!(percentile_sorted(&samples, 95), 100);
        assert_eq!(percentile_sorted(&[42], 95), 42);
        assert_eq!(percentile_sorted(&[], 95), 0);
    }

    #[test]
    fn latency_summary_separates_cold_and_warm() {
        let summary = LatencySummary::from_samples(5_000, vec![1_200, 1_000, 1_500, 1_100, 1_300]);
        assert_eq!(summary.cold_us, 5_000);
        assert_eq!(summary.warm_min_us, 1_000);
        assert_eq!(summary.warm_p50_us, 1_200);
        assert_eq!(summary.warm_p95_us, 1_500);
        assert_eq!(summary.warm_max_us, 1_500);
        assert_eq!(summary.iterations, 5);
    }
}
