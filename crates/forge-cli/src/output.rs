use std::process::ExitCode;

use serde_json::{Value, json};

use crate::{EXIT_USAGE, emit_json, redact_secrets};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputMode {
    Human,
    Json,
}

impl OutputMode {
    pub(crate) fn from_json_flag(json: bool) -> Self {
        if json { Self::Json } else { Self::Human }
    }

    pub(crate) fn from_args(args: &[String]) -> Self {
        Self::from_json_flag(args.iter().any(|arg| arg == "--json"))
    }

    pub(crate) fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

pub(crate) fn emit_ok(command: &str, mode: OutputMode, data: &Value, human: impl FnOnce()) {
    match mode {
        OutputMode::Json => emit_json(command, true, &data.to_string()),
        OutputMode::Human => human(),
    }
}

pub(crate) fn emit_ok_raw(command: &str, mode: OutputMode, data_json: &str, human: impl FnOnce()) {
    match mode {
        OutputMode::Json => emit_json(command, true, data_json),
        OutputMode::Human => human(),
    }
}

pub(crate) fn emit_error(command: &str, mode: OutputMode, message: &str, exit: u8) -> ExitCode {
    let clean = redact_secrets(message);
    match mode {
        OutputMode::Json => {
            emit_json(command, false, &json!({ "error": clean }).to_string());
        }
        OutputMode::Human => {
            eprintln!("{clean}");
        }
    }
    ExitCode::from(exit)
}

pub(crate) fn emit_usage_error(command: &str, mode: OutputMode, usage: &str) -> ExitCode {
    emit_error(command, mode, usage, EXIT_USAGE)
}

/// Format unsigned microdollars (`1_000_000` = `$1.00`) as a readable dollar amount.
/// Always shows at least 2 decimal places (`$0.00`, `$1.50`), and up to 6 decimal
/// places when sub-cent precision is present (`$0.000005`).
pub(crate) fn format_usd_micros(micros: u64) -> String {
    let whole = micros / 1_000_000;
    let frac = micros % 1_000_000;
    let padded = format!("{frac:06}");
    let trimmed = padded.trim_end_matches('0');
    let decimals = if trimmed.len() < 2 {
        &padded[..2]
    } else {
        trimmed
    };
    format!("${whole}.{decimals}")
}

/// Format signed microdollars (e.g. actual minus estimate) as a readable dollar delta.
pub(crate) fn format_signed_usd_micros(micros: i64) -> String {
    let abs = micros.unsigned_abs();
    let formatted = format_usd_micros(abs);
    if micros < 0 {
        format!("-{formatted}")
    } else {
        formatted
    }
}

/// Format a JSON value holding `usd_micros` (either integer or stringified integer).
pub(crate) fn format_usd_micros_value(value: &Value) -> String {
    if let Some(n) = value.as_u64() {
        format_usd_micros(n)
    } else if let Some(n) = value.as_i64() {
        format_signed_usd_micros(n)
    } else if let Some(s) = value.as_str() {
        if let Ok(n) = s.parse::<u64>() {
            format_usd_micros(n)
        } else if let Ok(n) = s.parse::<i64>() {
            format_signed_usd_micros(n)
        } else {
            s.to_owned()
        }
    } else {
        "-".to_owned()
    }
}

/// Format days since Unix epoch (`1970-01-01` = 0) as ISO `YYYY-MM-DD`.
/// Uses Howard Hinnant's civil-from-days algorithm in pure integer arithmetic.
pub(crate) fn format_utc_day(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

/// Decode a hex-encoded byte path into readable UTF-8 or escaped bytes, with secret redaction.
pub(crate) fn format_path_hex(hex: &str) -> String {
    match decode_hex(hex) {
        Some(bytes) => format_path_bytes(&bytes),
        None => redact_secrets(hex),
    }
}

/// Format raw path bytes as plain UTF-8 when valid and free of control characters,
/// or as an escaped string (`\n`, `\t`, `\r`, `\xNN`) otherwise, with secret redaction.
pub(crate) fn format_path_bytes(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let redacted = redact_secrets(text);
        if !redacted.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return redacted;
        }
        return escape_str(&redacted);
    }
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match std::str::from_utf8(&bytes[i..]) {
            Ok(valid) => {
                out.push_str(&escape_str(&redact_secrets(valid)));
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    let valid = std::str::from_utf8(&bytes[i..i + valid_len]).unwrap_or_default();
                    out.push_str(&escape_str(&redact_secrets(valid)));
                    i += valid_len;
                }
                let bad_len = err.error_len().unwrap_or(1);
                for &b in &bytes[i..i + bad_len] {
                    out.push_str(&format!("\\x{b:02x}"));
                }
                i += bad_len;
            }
        }
    }
    out
}

fn escape_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || !value.len().is_multiple_of(2) || !value.is_ascii() {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)? as u8;
            let lo = (pair[1] as char).to_digit(16)? as u8;
            Some(hi * 16 + lo)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_usd_micros_accurately() {
        assert_eq!(format_usd_micros(0), "$0.00");
        assert_eq!(format_usd_micros(1_000_000), "$1.00");
        assert_eq!(format_usd_micros(1_500_000), "$1.50");
        assert_eq!(format_usd_micros(1_250_000), "$1.25");
        assert_eq!(format_usd_micros(5), "$0.000005");
        assert_eq!(format_usd_micros(12_340), "$0.01234");
        assert_eq!(format_signed_usd_micros(-1), "-$0.000001");
        assert_eq!(format_signed_usd_micros(-2_500_000), "-$2.50");
    }

    #[test]
    fn formats_utc_days_since_epoch() {
        assert_eq!(format_utc_day(0), "1970-01-01");
        assert_eq!(format_utc_day(11_016), "2000-02-29");
        assert_eq!(format_utc_day(20_819), "2027-01-01");
    }

    #[test]
    fn formats_utf8_and_non_utf8_hex_paths() {
        // "src/main.rs"
        assert_eq!(format_path_hex("7372632f6d61696e2e7273"), "src/main.rs");
        // b"odd-\xff\n\t"
        assert_eq!(format_path_bytes(b"odd-\xff\n\t"), "odd-\\xff\\n\\t");
    }
}
