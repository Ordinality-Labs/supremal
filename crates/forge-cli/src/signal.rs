use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const POLL: Duration = Duration::from_millis(25);

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

pub(crate) struct ShutdownHook {
    #[cfg(unix)]
    prev_sigint: usize,
    #[cfg(unix)]
    prev_sigterm: usize,
    #[cfg(windows)]
    installed: bool,
}

#[cfg(unix)]
mod imp {
    use std::ffi::c_int;
    use std::sync::atomic::Ordering;

    use super::SHUTDOWN_REQUESTED;

    pub(super) const SIGINT: c_int = 2;
    pub(super) const SIGTERM: c_int = 15;
    pub(super) const SIG_ERR: usize = usize::MAX;

    unsafe extern "C" {
        pub(super) fn signal(sig: c_int, handler: usize) -> usize;
    }

    pub(super) extern "C" fn handle_signal(_sig: c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }
}

#[cfg(windows)]
mod imp {
    use std::sync::atomic::Ordering;

    use super::SHUTDOWN_REQUESTED;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub(super) fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    pub(super) unsafe extern "system" fn handle_console_ctrl(ctrl_type: u32) -> i32 {
        // CTRL_C_EVENT (0), CTRL_BREAK_EVENT (1), CTRL_CLOSE_EVENT (2).
        if ctrl_type <= 2 {
            SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
            1
        } else {
            0
        }
    }
}

impl ShutdownHook {
    pub(crate) fn install() -> io::Result<Self> {
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let handler = imp::handle_signal as *const () as usize;
            // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
            let prev_sigint = unsafe { imp::signal(imp::SIGINT, handler) };
            if prev_sigint == imp::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `handle_signal` only performs an async-signal-safe atomic store.
            let prev_sigterm = unsafe { imp::signal(imp::SIGTERM, handler) };
            if prev_sigterm == imp::SIG_ERR {
                let err = io::Error::last_os_error();
                // SAFETY: restoring previously returned signal handler.
                unsafe {
                    imp::signal(imp::SIGINT, prev_sigint);
                }
                return Err(err);
            }
            Ok(Self {
                prev_sigint,
                prev_sigterm,
            })
        }
        #[cfg(windows)]
        {
            // SAFETY: `handle_console_ctrl` only performs an atomic store and returns BOOL.
            if unsafe { imp::SetConsoleCtrlHandler(Some(imp::handle_console_ctrl), 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { installed: true })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {})
        }
    }

    /// Waits until either a shutdown signal is received (returning `true`) or
    /// `done()` returns `true` (returning `false`).
    pub(crate) fn wait_until(&self, mut done: impl FnMut() -> bool) -> bool {
        loop {
            if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                return true;
            }
            if done() {
                return false;
            }
            thread::park_timeout(POLL);
        }
    }
}

impl Drop for ShutdownHook {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if self.prev_sigint != imp::SIG_ERR {
                // SAFETY: restoring previously returned signal handler.
                unsafe {
                    imp::signal(imp::SIGINT, self.prev_sigint);
                }
            }
            if self.prev_sigterm != imp::SIG_ERR {
                // SAFETY: restoring previously returned signal handler.
                unsafe {
                    imp::signal(imp::SIGTERM, self.prev_sigterm);
                }
            }
        }
        #[cfg(windows)]
        {
            if self.installed {
                // SAFETY: removing previously installed console control handler.
                unsafe {
                    imp::SetConsoleCtrlHandler(Some(imp::handle_console_ctrl), 0);
                }
            }
        }
    }
}
