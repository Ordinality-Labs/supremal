use std::io;
use std::thread;
use std::time::Duration;

const INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const MAX_BACKOFF: Duration = Duration::from_millis(200);

/// Returns true if an `accept()` error is transient and the listener should
/// back off briefly instead of terminating.
pub(crate) fn is_transient_accept_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    is_fd_limit_error(error)
}

#[cfg(unix)]
fn is_fd_limit_error(error: &io::Error) -> bool {
    // POSIX errno values on Linux and macOS/BSD: ENFILE = 23, EMFILE = 24.
    const ENFILE: i32 = 23;
    const EMFILE: i32 = 24;
    matches!(error.raw_os_error(), Some(ENFILE | EMFILE))
}

#[cfg(windows)]
fn is_fd_limit_error(error: &io::Error) -> bool {
    const ERROR_TOO_MANY_OPEN_FILES: i32 = 4;
    const WSAEMFILE: i32 = 10024;
    matches!(
        error.raw_os_error(),
        Some(ERROR_TOO_MANY_OPEN_FILES | WSAEMFILE)
    )
}

#[cfg(not(any(unix, windows)))]
fn is_fd_limit_error(_error: &io::Error) -> bool {
    false
}

/// Bounded exponential backoff for transient `accept()` errors and worker
/// thread spawn backpressure.
pub(crate) struct AcceptBackoff {
    next: Duration,
}

impl Default for AcceptBackoff {
    fn default() -> Self {
        Self {
            next: INITIAL_BACKOFF,
        }
    }
}

impl AcceptBackoff {
    pub(crate) fn reset(&mut self) {
        self.next = INITIAL_BACKOFF;
    }

    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = self.next.saturating_mul(2).min(MAX_BACKOFF);
        delay
    }

    pub(crate) fn wait(&mut self) {
        let delay = self.next_delay();
        thread::park_timeout(delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transient_and_fatal_accept_errors() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::TimedOut,
        ] {
            assert!(
                is_transient_accept_error(&io::Error::new(kind, "transient")),
                "{kind:?} should be transient"
            );
        }

        #[cfg(unix)]
        {
            assert!(is_transient_accept_error(&io::Error::from_raw_os_error(23)));
            assert!(is_transient_accept_error(&io::Error::from_raw_os_error(24)));
        }

        #[cfg(windows)]
        {
            assert!(is_transient_accept_error(&io::Error::from_raw_os_error(4)));
            assert!(is_transient_accept_error(&io::Error::from_raw_os_error(
                10024
            )));
        }

        for kind in [
            io::ErrorKind::InvalidInput,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::AddrInUse,
        ] {
            assert!(
                !is_transient_accept_error(&io::Error::new(kind, "fatal")),
                "{kind:?} should not be transient"
            );
        }
    }

    #[test]
    fn backoff_doubles_up_to_cap_and_resets() {
        let mut backoff = AcceptBackoff::default();
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(20));
        assert_eq!(backoff.next_delay(), Duration::from_millis(40));
        assert_eq!(backoff.next_delay(), Duration::from_millis(80));
        assert_eq!(backoff.next_delay(), Duration::from_millis(160));
        assert_eq!(backoff.next_delay(), Duration::from_millis(200));
        assert_eq!(backoff.next_delay(), Duration::from_millis(200));
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
    }
}
