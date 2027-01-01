use super::{AuthError, CredentialStore, SecretString};

#[derive(Default)]
pub struct OsCredentialStore;

impl CredentialStore for OsCredentialStore {
    fn backend(&self) -> &'static str {
        native::BACKEND
    }

    fn put(&mut self, id: &str, data: &SecretString) -> Result<(), AuthError> {
        validate(id)?;
        native::put(id, data.expose_secret())
    }

    fn get(&self, id: &str) -> Result<SecretString, AuthError> {
        validate(id)?;
        native::get(id).map(SecretString::new)
    }

    fn delete(&mut self, id: &str) -> Result<(), AuthError> {
        validate(id)?;
        native::delete(id)
    }
}

fn is_profile_credential_key(id: &str) -> bool {
    (id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        || id.strip_prefix("cred_").is_some_and(|suffix| {
            suffix.len() == 43
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}

fn validate(id: &str) -> Result<(), AuthError> {
    if is_profile_credential_key(id) {
        return Ok(());
    }
    let id = id.strip_prefix("cred_").unwrap_or(id);
    if id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        Ok(())
    } else {
        Err(AuthError::StoreFailure)
    }
}

#[cfg(unix)]
pub(super) fn random(bytes: &mut [u8]) -> Result<(), AuthError> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(bytes))
        .map_err(|_| AuthError::Randomness)
}

#[cfg(windows)]
pub(super) use native::random;

#[cfg(not(any(unix, windows)))]
pub(super) fn random(_: &mut [u8]) -> Result<(), AuthError> {
    Err(AuthError::Randomness)
}

#[cfg(windows)]
mod native {
    use std::{ffi::c_void, ptr, slice};

    use super::AuthError;

    pub(super) const BACKEND: &str = "windows-credential-manager";
    const GENERIC: u32 = 1;
    const LOCAL_MACHINE: u32 = 2;

    #[repr(C)]
    struct Credential {
        flags: u32,
        kind: u32,
        target: *const u16,
        comment: *const u16,
        last_written: [u32; 2],
        size: u32,
        blob: *const u8,
        persist: u32,
        count: u32,
        attributes: *const c_void,
        alias: *const u16,
        username: *const u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredWriteW(credential: *const Credential, flags: u32) -> i32;
        fn CredReadW(
            target: *const u16,
            kind: u32,
            flags: u32,
            credential: *mut *mut Credential,
        ) -> i32;
        fn CredDeleteW(target: *const u16, kind: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut c_void);
    }

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(handle: *mut c_void, bytes: *mut u8, size: u32, flags: u32) -> i32;
    }

    pub(in crate::auth) fn random(bytes: &mut [u8]) -> Result<(), AuthError> {
        let size = u32::try_from(bytes.len()).map_err(|_| AuthError::Randomness)?;
        // SAFETY: the system-preferred RNG needs no handle; the slice is writable for size bytes.
        if unsafe { BCryptGenRandom(ptr::null_mut(), bytes.as_mut_ptr(), size, 2) } == 0 {
            Ok(())
        } else {
            Err(AuthError::Randomness)
        }
    }

    fn target(id: &str) -> Vec<u16> {
        let prefix = if super::is_profile_credential_key(id) {
            "supremal/profile/oauth"
        } else {
            "supremal/oauth"
        };
        format!("{prefix}/{id}\0").encode_utf16().collect()
    }

    fn last_error() -> AuthError {
        match std::io::Error::last_os_error().raw_os_error() {
            Some(1168) => AuthError::SecretMissing,
            Some(5 | 1312) => AuthError::StoreUnavailable,
            _ => AuthError::StoreFailure,
        }
    }

    pub(super) fn put(id: &str, secret: &str) -> Result<(), AuthError> {
        let target = target(id);
        let username = [b's' as u16, b'u' as u16, b'p' as u16, 0];
        let size = u32::try_from(secret.len()).map_err(|_| AuthError::StoreFailure)?;
        let credential = Credential {
            flags: 0,
            kind: GENERIC,
            target: target.as_ptr(),
            comment: ptr::null(),
            last_written: [0; 2],
            size,
            blob: secret.as_ptr(),
            persist: LOCAL_MACHINE,
            count: 0,
            attributes: ptr::null(),
            alias: ptr::null(),
            username: username.as_ptr(),
        };
        // SAFETY: the struct and all non-null fields point to live buffers for the call.
        if unsafe { CredWriteW(&credential, 0) } == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn get(id: &str) -> Result<String, AuthError> {
        let mut credential = ptr::null_mut();
        // SAFETY: the target is NUL-terminated and credential is a writable output pointer.
        if unsafe { CredReadW(target(id).as_ptr(), GENERIC, 0, &mut credential) } == 0 {
            return Err(last_error());
        }
        // SAFETY: CredReadW returned the allocation and its blob remains live until CredFree.
        unsafe {
            let result = if (*credential).size == 0 {
                Err(AuthError::StoreFailure)
            } else {
                std::str::from_utf8(slice::from_raw_parts(
                    (*credential).blob,
                    (*credential).size as usize,
                ))
                .map(str::to_owned)
                .map_err(|_| AuthError::StoreFailure)
            };
            CredFree(credential.cast());
            result
        }
    }

    pub(super) fn delete(id: &str) -> Result<(), AuthError> {
        // SAFETY: the target is NUL-terminated and lives through the call.
        if unsafe { CredDeleteW(target(id).as_ptr(), GENERIC, 0) } == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
mod native {
    use std::{
        io::Write,
        process::{Command, Output, Stdio},
    };

    use super::AuthError;

    pub(super) const BACKEND: &str = "secret-service";

    fn run(args: &[&str], id: &str, value: Option<&str>) -> Result<Output, AuthError> {
        let mut command = Command::new("secret-tool");
        command.args(args);
        if super::is_profile_credential_key(id) {
            command.args(["service", "supremal.profile.oauth", "account", id]);
        } else {
            command.args(["supremal-oauth", id]);
        }
        let mut child = command
            .stdin(if value.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| AuthError::StoreUnavailable)?;
        if let Some(value) = value
            && child
                .stdin
                .take()
                .ok_or(AuthError::StoreUnavailable)?
                .write_all(value.as_bytes())
                .is_err()
        {
            let _ = child.wait_with_output();
            return Err(AuthError::StoreUnavailable);
        }
        child
            .wait_with_output()
            .map_err(|_| AuthError::StoreUnavailable)
    }

    pub(super) fn put(id: &str, value: &str) -> Result<(), AuthError> {
        if run(&["store", "--label=Supremal OAuth"], id, Some(value))?
            .status
            .success()
        {
            Ok(())
        } else {
            Err(AuthError::StoreUnavailable)
        }
    }

    fn checked(output: Output) -> Result<Vec<u8>, AuthError> {
        if output.status.success() {
            Ok(output.stdout)
        } else if output.status.code() == Some(1) && output.stderr.is_empty() {
            Err(AuthError::SecretMissing)
        } else {
            Err(AuthError::StoreUnavailable)
        }
    }

    pub(super) fn get(id: &str) -> Result<String, AuthError> {
        let bytes = checked(run(&["lookup"], id, None)?)?;
        let value = String::from_utf8(bytes).map_err(|_| AuthError::StoreFailure)?;
        Ok(value.strip_suffix('\n').unwrap_or(&value).to_owned())
    }

    pub(super) fn delete(id: &str) -> Result<(), AuthError> {
        checked(run(&["clear"], id, None)?).map(|_| ())
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::{ffi::c_void, ptr, slice};

    use super::AuthError;

    pub(super) const BACKEND: &str = "macos-keychain";
    const LEGACY_SERVICE: &str = "Supremal OAuth";
    const PROFILE_SERVICE: &str = "Supremal Profile OAuth";
    type ItemRef = *mut c_void;

    fn service_for(id: &str) -> &'static str {
        if super::is_profile_credential_key(id) {
            PROFILE_SERVICE
        } else {
            LEGACY_SERVICE
        }
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainFindGenericPassword(
            keychain: ItemRef,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            length: *mut u32,
            data: *mut ItemRef,
            item: *mut ItemRef,
        ) -> i32;
        fn SecKeychainAddGenericPassword(
            keychain: ItemRef,
            service_len: u32,
            service: *const u8,
            account_len: u32,
            account: *const u8,
            length: u32,
            data: *const u8,
            item: *mut ItemRef,
        ) -> i32;
        fn SecKeychainItemModifyAttributesAndData(
            item: ItemRef,
            attrs: ItemRef,
            length: u32,
            data: *const u8,
        ) -> i32;
        fn SecKeychainItemFreeContent(attrs: ItemRef, data: ItemRef) -> i32;
        fn SecKeychainItemDelete(item: ItemRef) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(item: ItemRef);
    }

    fn checked(status: i32) -> Result<(), AuthError> {
        match status {
            0 => Ok(()),
            -25300 => Err(AuthError::SecretMissing),
            -25291 | -25307 | -25308 | -128 => Err(AuthError::StoreUnavailable),
            _ => Err(AuthError::StoreFailure),
        }
    }

    fn find(
        id: &str,
        size: *mut u32,
        data: *mut ItemRef,
        item: *mut ItemRef,
    ) -> Result<(), AuthError> {
        let service = service_for(id);
        let id_len = u32::try_from(id.len()).map_err(|_| AuthError::StoreFailure)?;
        // SAFETY: strings are alive and measured in bytes; outputs are writable or null.
        checked(unsafe {
            SecKeychainFindGenericPassword(
                ptr::null_mut(),
                service.len() as u32,
                service.as_ptr(),
                id_len,
                id.as_ptr(),
                size,
                data,
                item,
            )
        })
    }

    pub(super) fn put(id: &str, secret: &str) -> Result<(), AuthError> {
        let service = service_for(id);
        let mut item = ptr::null_mut();
        let size = u32::try_from(secret.len()).map_err(|_| AuthError::StoreFailure)?;
        match find(id, ptr::null_mut(), ptr::null_mut(), &mut item) {
            Ok(()) => {
                // SAFETY: find returned a retained item; the secret slice is live for size bytes.
                unsafe {
                    let status = SecKeychainItemModifyAttributesAndData(
                        item,
                        ptr::null_mut(),
                        size,
                        secret.as_ptr(),
                    );
                    CFRelease(item);
                    checked(status)
                }
            }
            Err(AuthError::SecretMissing) => {
                let id_len = u32::try_from(id.len()).map_err(|_| AuthError::StoreFailure)?;
                // SAFETY: all string buffers are live and measured in bytes.
                checked(unsafe {
                    SecKeychainAddGenericPassword(
                        ptr::null_mut(),
                        service.len() as u32,
                        service.as_ptr(),
                        id_len,
                        id.as_ptr(),
                        size,
                        secret.as_ptr(),
                        ptr::null_mut(),
                    )
                })
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn get(id: &str) -> Result<String, AuthError> {
        let mut data = ptr::null_mut();
        let mut size = 0;
        find(id, &mut size, &mut data, ptr::null_mut())?;
        // SAFETY: find returned a buffer with size bytes, released after copying.
        unsafe {
            let result = if data.is_null() || size == 0 {
                Err(AuthError::StoreFailure)
            } else {
                std::str::from_utf8(slice::from_raw_parts(data.cast(), size as usize))
                    .map(str::to_owned)
                    .map_err(|_| AuthError::StoreFailure)
            };
            SecKeychainItemFreeContent(ptr::null_mut(), data);
            result
        }
    }

    pub(super) fn delete(id: &str) -> Result<(), AuthError> {
        let mut item = ptr::null_mut();
        find(id, ptr::null_mut(), ptr::null_mut(), &mut item)?;
        // SAFETY: find returned a retained item; deletion does not consume the reference.
        unsafe {
            let status = SecKeychainItemDelete(item);
            CFRelease(item);
            checked(status)
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod native {
    use super::AuthError;

    pub(super) const BACKEND: &str = "unavailable";
    pub(super) fn put(_: &str, _: &str) -> Result<(), AuthError> {
        Err(AuthError::StoreUnavailable)
    }
    pub(super) fn get(_: &str) -> Result<String, AuthError> {
        Err(AuthError::StoreUnavailable)
    }
    pub(super) fn delete(_: &str) -> Result<(), AuthError> {
        Err(AuthError::StoreUnavailable)
    }
}
