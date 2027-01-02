//! Lightweight, async-signal-safe OS termination signal handling.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::Acquire)
}

pub fn install() -> io::Result<()> {
    SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    install_platform()
}

#[cfg(unix)]
fn install_platform() -> io::Result<()> {
    extern "C" fn handle_signal(_signal: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    }

    // SAFETY: `sigaction` is zero-initialized and configured with an
    // async-signal-safe handler that performs only an atomic store.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_signal as *const () as usize;
        libc::sigemptyset(&raw mut action.sa_mask);
        action.sa_flags = libc::SA_RESTART;

        for signal in [libc::SIGINT, libc::SIGTERM] {
            if libc::sigaction(signal, &raw const action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn install_platform() -> io::Result<()> {
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };

    unsafe extern "system" fn handle_console_event(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
                SHUTDOWN_REQUESTED.store(true, Ordering::Release);
                1
            }
            _ => 0,
        }
    }

    // SAFETY: `handle_console_event` is a valid console control callback that
    // performs only an atomic store and returns TRUE for handled events.
    let installed = unsafe { SetConsoleCtrlHandler(Some(handle_console_event), 1) };
    if installed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn install_platform() -> io::Result<()> {
    Ok(())
}
