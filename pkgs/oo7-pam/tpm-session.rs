//! The TPM broker runs only as root inside the authenticated session stack.
//! A failed enrolled-user release never falls back to the PAM login password.

use crate::ffi::pam_handle_t;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const BROKER: &str = "@tpmHelper@";
const TIMEOUT: &str = "@timeout@";
const AUTH_MARKER: &[u8] = b"oo7_tpm_authenticated\0";
static AUTHENTICATED: u8 = 1;

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_getenv(pamh: *mut pam_handle_t, name: *const c_char) -> *const c_char;
}

fn command(operation: &str, user: &str) -> Command {
    let mut command = Command::new(TIMEOUT);
    command
        .args(["--kill-after=2s", "40s", BROKER, operation, "--user", user])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

pub unsafe fn managed(pamh: *mut pam_handle_t) -> bool {
    // SAFETY: fixed libc query; PAM pointers are valid for the caller's hook.
    if BROKER.is_empty() || unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let Ok(user) = (unsafe { crate::get_user(pamh) }) else {
        return true;
    };
    // Any failure other than the broker's explicit "not enrolled" status is
    // fail-closed. Broken custody must not reactivate password-based handoff.
    match command("probe", &user).status() {
        Ok(status) => status.code() != Some(3),
        Err(_) => true,
    }
}

pub unsafe fn authenticate(pamh: *mut pam_handle_t) -> Option<c_int> {
    if !unsafe { managed(pamh) } {
        return None;
    }
    if !unsafe { authenticated_service(pamh) } {
        return Some(crate::ffi::PAM_SUCCESS);
    }
    // Canix's greetd login stack installs this after requisite pam_unix. Store only a
    // static, non-secret marker in this authenticated PAM handle; autologin or
    // callers that skip the auth stack cannot obtain it through session open.
    // SAFETY: marker/name storage is static; PAM need not free that storage.
    Some(unsafe {
        crate::ffi::pam_set_data(
            pamh,
            AUTH_MARKER.as_ptr().cast(),
            std::ptr::addr_of!(AUTHENTICATED).cast_mut().cast(),
            None,
        )
    })
}

unsafe fn session(pamh: *mut pam_handle_t) -> Option<String> {
    // SAFETY: PAM owns this NUL-terminated environment value for the hook.
    let ptr = unsafe { pam_getenv(pamh, c"XDG_SESSION_ID".as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

unsafe fn authenticated_service(pamh: *mut pam_handle_t) -> bool {
    let mut service_ptr = std::ptr::null();
    // PAM_SERVICE=1 is Linux-PAM's service-name item. Non-desktop login never
    // releases a key, even for enrolled users whose OS password is available.
    // SAFETY: the active PAM handle owns the service string. Never dereference
    // it unless pam_get_item succeeded and returned a non-null pointer.
    (unsafe { crate::ffi::pam_get_item(pamh, 1, &mut service_ptr) }) == crate::ffi::PAM_SUCCESS
        && !service_ptr.is_null()
        && unsafe { CStr::from_ptr(service_ptr as *const c_char) }.to_bytes() == b"greetd"
}

pub unsafe fn open(pamh: *mut pam_handle_t, auto_start: bool) -> Option<c_int> {
    if !unsafe { managed(pamh) } {
        return None;
    }
    if !unsafe { authenticated_service(pamh) } {
        return Some(crate::ffi::PAM_SUCCESS);
    }
    let mut marker = std::ptr::null();
    // SAFETY: PAM owns the context and writes a borrowed pointer to static
    // non-secret data. Only pointer identity is checked, never dereferenced.
    if unsafe { crate::ffi::pam_get_data(pamh, AUTH_MARKER.as_ptr().cast(), &mut marker) }
        != crate::ffi::PAM_SUCCESS
        || marker != std::ptr::addr_of!(AUTHENTICATED).cast()
    {
        tracing::warn!("TPM handoff requires this PAM handle's authentication checkpoint");
        return Some(crate::ffi::PAM_SUCCESS);
    }
    let result = (|| {
        let user = unsafe { crate::get_user(pamh) }.map_err(|_| ())?;
        let session = unsafe { session(pamh) }.ok_or(())?;
        let (uid, gid) = crate::get_user_credentials(&user).ok_or(())?;
        let output = command("release", &user)
            .args(["--service", "greetd", "--session", &session])
            .output()
            .map_err(|_| ())?;
        let bytes = Zeroizing::new(output.stdout);
        if !output.status.success()
            || !bytes.starts_with(b"oo7-tpm-v1\0")
            || bytes.len() > 512 * 1024
        {
            return Err(());
        }
        let message = crate::protocol::PamMessage::unlock(user, bytes.to_vec());
        crate::socket::send_tpm_secret_to_daemon(message, uid, gid, auto_start).map_err(|_| ())
    })();
    if result.is_err() {
        // Release receipts are only useful with a successful collection
        // handoff. Revoke even when the broker output/daemon acknowledgement
        // failed, rather than leaving an earlier receipt authorizing rbw.
        unsafe {
            close(pamh);
        }
        tracing::warn!("TPM keyring handoff failed; enrolled collections remain locked");
    }
    // Keyring failure must not disable OS login or attempt to reset a collection.
    Some(crate::ffi::PAM_SUCCESS)
}

pub unsafe fn close(pamh: *mut pam_handle_t) {
    if !unsafe { managed(pamh) } {
        return;
    }
    if let (Ok(user), Some(session)) = (unsafe { crate::get_user(pamh) }, unsafe { session(pamh) })
    {
        let _ = command("revoke", &user)
            .args(["--session", &session])
            .status();
    }
}
