//! Bounded child-process output capture and failure diagnostic formatting.

use std::io::Read;
use std::sync::mpsc;
use std::thread;

/// Maximum bytes retained per output stream (stdout and stderr) for failure diagnostics.
pub(crate) const DIAGNOSTIC_STREAM_LIMIT_BYTES: usize = 32 * 1024;

/// Prefix of a single output stream captured up to a fixed byte limit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct BoundedStream {
    bytes: Vec<u8>,
    truncated: bool,
}

impl BoundedStream {
    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: Vec<u8>, truncated: bool) -> Self {
        Self { bytes, truncated }
    }

    pub(crate) fn decode_utf8(&self) -> String {
        let slice = if self.truncated {
            strip_trailing_incomplete_utf8(&self.bytes)
        } else {
            &self.bytes
        };
        String::from_utf8_lossy(slice).into_owned()
    }
}

/// Read up to `limit` bytes from `reader`, then drain all remaining bytes to
/// `std::io::sink()` so the writer never blocks on a full OS pipe.
pub(crate) fn read_bounded<R: Read>(mut reader: R, limit: usize) -> BoundedStream {
    let mut bytes = Vec::new();
    let _ = reader.by_ref().take(limit as u64).read_to_end(&mut bytes);
    let drained = std::io::copy(&mut reader, &mut std::io::sink()).unwrap_or(0);
    BoundedStream {
        bytes,
        truncated: drained > 0,
    }
}

/// Spawn a background reader thread that captures at most `limit` bytes from
/// `pipe` and drains any remaining output to `std::io::sink()`.
pub(crate) fn spawn_bounded_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    limit: usize,
) -> mpsc::Receiver<BoundedStream> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let captured = match pipe {
            Some(pipe) => read_bounded(pipe, limit),
            None => BoundedStream::default(),
        };
        let _ = tx.send(captured);
    });
    rx
}

/// Format captured failure output with non-empty stderr lines first and
/// non-empty stdout lines second, preserving line breaks and trimming trailing
/// empty lines while remaining valid UTF-8.
pub(crate) fn format_failure_diagnostic(
    stderr: &BoundedStream,
    stdout: &BoundedStream,
) -> Option<String> {
    let stderr_text = stderr.decode_utf8();
    let stdout_text = stdout.decode_utf8();

    let lines: Vec<&str> = stderr_text
        .lines()
        .chain(stdout_text.lines())
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .collect();

    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

fn strip_trailing_incomplete_utf8(bytes: &[u8]) -> &[u8] {
    // An incomplete UTF-8 codepoint at the end of a truncated slice is 1..=3 bytes.
    let start = bytes.len().saturating_sub(3);
    for i in (start..bytes.len()).rev() {
        match std::str::from_utf8(&bytes[i..]) {
            Ok(_) => return bytes,
            Err(err) if err.error_len().is_none() => return &bytes[..i],
            Err(_) => continue,
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn formats_stderr_before_stdout_preserving_multiline_structure() {
        let stderr = read_bounded(
            Cursor::new(
                "\nerror: unused variable\n  --> src/lib.rs:10:9\n  = note: `-D clippy::let_unit_value`\n\n",
            ),
            DIAGNOSTIC_STREAM_LIMIT_BYTES,
        );
        let stdout = read_bounded(
            Cursor::new("stdout detail 1\n  stdout detail 2\n\n"),
            DIAGNOSTIC_STREAM_LIMIT_BYTES,
        );

        let formatted = format_failure_diagnostic(&stderr, &stdout).unwrap();
        assert_eq!(
            formatted,
            "error: unused variable\n  --> src/lib.rs:10:9\n  = note: `-D clippy::let_unit_value`\nstdout detail 1\n  stdout detail 2"
        );
    }

    #[test]
    fn returns_none_when_both_streams_are_empty_or_whitespace() {
        let stderr = read_bounded(Cursor::new("   \n\t\r\n"), DIAGNOSTIC_STREAM_LIMIT_BYTES);
        let stdout = read_bounded(Cursor::new(""), DIAGNOSTIC_STREAM_LIMIT_BYTES);
        assert_eq!(format_failure_diagnostic(&stderr, &stdout), None);
    }

    #[test]
    fn truncates_large_output_cleanly_on_utf8_boundaries() {
        // Test 2-byte ('é'), 3-byte ('€'), and 4-byte ('😀') characters split across the cap.
        for ch in ['é', '€', '😀'] {
            let mut ch_bytes = [0u8; 4];
            let encoded = ch.encode_utf8(&mut ch_bytes).as_bytes();
            let width = encoded.len();

            for split in 1..width {
                let prefix = "a".repeat(16);
                let mut input = prefix.as_bytes().to_vec();
                input.extend_from_slice(encoded);
                input.extend_from_slice(b"trailing");

                let limit = prefix.len() + split;
                let stream = read_bounded(Cursor::new(input), limit);
                assert!(stream.truncated);
                assert_eq!(stream.bytes.len(), limit);

                let decoded = stream.decode_utf8();
                assert_eq!(decoded, prefix);
                assert!(!decoded.contains('\u{FFFD}'));
            }

            // When the cap lands exactly after the multi-byte character, keep it intact.
            let prefix = "a".repeat(16);
            let mut input = prefix.as_bytes().to_vec();
            input.extend_from_slice(encoded);
            input.extend_from_slice(b"trailing");

            let limit = prefix.len() + width;
            let stream = read_bounded(Cursor::new(input), limit);
            assert!(stream.truncated);
            assert_eq!(stream.decode_utf8(), format!("{prefix}{ch}"));
        }
    }

    #[test]
    fn drains_excess_bytes_beyond_limit() {
        let payload = vec![b'x'; DIAGNOSTIC_STREAM_LIMIT_BYTES * 4];
        let mut cursor = Cursor::new(payload);
        let stream = read_bounded(&mut cursor, DIAGNOSTIC_STREAM_LIMIT_BYTES);
        assert!(stream.truncated);
        assert_eq!(stream.bytes.len(), DIAGNOSTIC_STREAM_LIMIT_BYTES);
        assert_eq!(
            cursor.position() as usize,
            DIAGNOSTIC_STREAM_LIMIT_BYTES * 4
        );
    }

    #[test]
    fn handles_non_truncated_invalid_utf8_lossily() {
        let stream = BoundedStream::from_bytes(vec![b'o', b'k', 0xFF], false);
        assert_eq!(stream.decode_utf8(), "ok\u{FFFD}");
    }
}
