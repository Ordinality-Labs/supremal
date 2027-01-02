//! Atomic, owner-private runtime discovery file for background `sup serve` instances.

use std::fs::{self, File};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_server::claims;
use forge_store::StorageConfig;
use serde_json::{Value, json};

const DEFAULT_RUNTIME_FILE_NAME: &str = "serve.runtime.json";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn default_path(db: &Path) -> PathBuf {
    let root = StorageConfig::data_root(Some(db));
    if root.as_os_str().is_empty() {
        PathBuf::from(DEFAULT_RUNTIME_FILE_NAME)
    } else {
        root.join(DEFAULT_RUNTIME_FILE_NAME)
    }
}

pub struct RuntimeFileGuard {
    path: PathBuf,
    pid: u32,
    active: bool,
}

impl RuntimeFileGuard {
    pub fn write(path: PathBuf, address: SocketAddr, session_token: &str) -> io::Result<Self> {
        let pid = std::process::id();
        let started_at_ms = claims::now_ms();
        let payload = json!({
            "address": address.to_string(),
            "url": format!("http://{address}/api/v1"),
            "session_token": session_token,
            "pid": pid,
            "started_at_ms": started_at_ms,
        });
        let content = format!("{payload}\n");
        write_atomic_private(&path, content.as_bytes(), pid)?;
        Ok(Self {
            path,
            pid,
            active: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn remove(mut self) {
        self.remove_in_place();
    }

    fn remove_in_place(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Ok(raw) = fs::read_to_string(&self.path)
            && let Some(owner_pid) = parse_pid(&raw)
            && owner_pid != self.pid
        {
            return;
        }
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for RuntimeFileGuard {
    fn drop(&mut self) {
        self.remove_in_place();
    }
}

fn write_atomic_private(path: &Path, content: &[u8], current_pid: u32) -> io::Result<()> {
    check_existing_target(path, current_pid)?;

    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            fs::create_dir_all(parent)?;
            parent
        }
        _ => Path::new("."),
    };

    let temp_path = unique_temp_path(parent, current_pid);
    let write_result = (|| -> io::Result<()> {
        let mut file = create_private_file(&temp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

fn check_existing_target(path: &Path, current_pid: u32) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime discovery path must not be a symlink",
        ));
    }
    if metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime discovery path must be a file, not a directory",
        ));
    }
    if let Ok(raw) = fs::read_to_string(path)
        && let Some(existing_pid) = parse_pid(&raw)
        && existing_pid != current_pid
        && is_process_alive(existing_pid)
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "runtime discovery file {} is already owned by active process {existing_pid}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn parse_pid(raw: &str) -> Option<u32> {
    let value: Value = serde_json::from_str(raw).ok()?;
    let pid = value.get("pid")?.as_u64()?;
    u32::try_from(pid).ok().filter(|&pid| pid > 0)
}

fn unique_temp_path(parent: &Path, pid: u32) -> PathBuf {
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".serve.runtime.{pid}.{seq}.tmp"))
}

#[cfg(unix)]
fn create_private_file(path: &Path) -> io::Result<File> {
    use std::fs::{OpenOptions, Permissions};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(windows)]
fn create_private_file(path: &Path) -> io::Result<File> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn current_user_sid_string() -> io::Result<String> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `OpenProcessToken`
        // populates `token` on success.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = (|| -> io::Result<String> {
            let mut needed: u32 = 0;
            // SAFETY: Querying required buffer length for TokenUser.
            unsafe {
                GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut needed);
            }
            if needed == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = vec![0u8; needed as usize];
            // SAFETY: `buffer` has at least `needed` bytes for `TOKEN_USER`.
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    needed,
                    &raw mut needed,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: Buffer starts with a valid `TOKEN_USER` written by `GetTokenInformation`.
            let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
            let mut sid_wide: *mut u16 = ptr::null_mut();
            // SAFETY: `token_user.User.Sid` is valid while `buffer` is alive.
            if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut sid_wide) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `sid_wide` is a NUL-terminated UTF-16 string allocated by Windows.
            let sid_str = unsafe {
                let mut len = 0usize;
                while *sid_wide.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(sid_wide, len);
                let text = String::from_utf16_lossy(slice);
                LocalFree(sid_wide.cast());
                text
            };
            Ok(sid_str)
        })();
        // SAFETY: `token` was opened by `OpenProcessToken`.
        unsafe {
            CloseHandle(token);
        }
        result
    }

    let sid = current_user_sid_string()?;
    let sddl: Vec<u16> = OsStr::new(&format!("D:P(A;;FA;;;{sid})"))
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is a valid NUL-terminated UTF-16 SDDL string.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `wide_path` is NUL-terminated and `sa` points to a valid security descriptor.
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ,
            &raw const sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe {
        LocalFree(sd);
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid owned file handle from `CreateFileW`.
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

#[cfg(not(any(unix, windows)))]
fn create_private_file(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill(pid, 0)` only checks process existence without sending a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const STILL_ACTIVE: u32 = 259;

    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` queries process state.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // SAFETY: `GetLastError` reads the thread-local Win32 error code.
        return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    }
    let mut exit_code: u32 = 0;
    // SAFETY: `handle` is a valid process handle.
    let ok = unsafe { GetExitCodeProcess(handle, &raw mut exit_code) };
    // SAFETY: `handle` was opened by `OpenProcess`.
    unsafe {
        CloseHandle(handle);
    }
    ok != 0 && exit_code == STILL_ACTIVE
}

#[cfg(not(any(unix, windows)))]
fn is_process_alive(_pid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::Value;

    use super::{RuntimeFileGuard, is_process_alive};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sup-runtime-file-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_private_discovery_file_and_removes_on_drop() {
        let dir = temp_dir("basic");
        let path = dir.join("nested").join("serve.runtime.json");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234);
        let token = format!("test-token-{}", std::process::id());

        let guard = RuntimeFileGuard::write(path.clone(), addr, &token).unwrap();
        assert_eq!(guard.path(), path.as_path());
        assert!(path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed["address"], "127.0.0.1:41234");
        assert_eq!(parsed["url"], "http://127.0.0.1:41234/api/v1");
        assert_eq!(parsed["session_token"], token);
        assert_eq!(parsed["pid"], std::process::id());
        assert!(parsed["started_at_ms"].as_i64().unwrap() > 0);

        drop(guard);
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn overwrites_stale_discovery_file_from_exited_process() {
        let dir = temp_dir("stale");
        let path = dir.join("serve.runtime.json");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let exited_pid = child.id();
        let _ = child.wait().unwrap();
        assert!(!is_process_alive(exited_pid));

        fs::write(
            &path,
            format!(r#"{{"address":"127.0.0.1:1","session_token":"old","pid":{exited_pid}}}"#),
        )
        .unwrap();

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42345);
        let token = format!("fresh-token-{}", std::process::id());
        let guard = RuntimeFileGuard::write(path.clone(), addr, &token).unwrap();
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed["pid"], std::process::id());
        assert_eq!(parsed["session_token"], token);

        guard.remove();
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_overwrite_symlink_target() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let real = dir.join("real.json");
        fs::write(&real, "keep").unwrap();
        let link = dir.join("serve.runtime.json");
        symlink(&real, &link).unwrap();

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43456);
        let err = RuntimeFileGuard::write(link, addr, "tok").err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&real).unwrap(), "keep");
        fs::remove_dir_all(dir).unwrap();
    }
}
