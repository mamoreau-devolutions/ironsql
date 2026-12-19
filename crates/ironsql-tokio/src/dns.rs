//! Canonical host names, for Kerberos service principal names.
//!
//! Like other Windows authentication clients, the SPN is built from the canonical (fully qualified) name of the
//! server rather than the name as typed: `db` becomes `MSSQLSvc/db.example.com:1433`, and a DNS alias resolves to
//! the host it points to.

#![expect(unsafe_code, reason = "getaddrinfo with AI_CANONNAME is not available in std")]

use std::net::IpAddr;

/// Resolves the canonical name of `host`, or `None` when it is an IP address or cannot be resolved.
pub(crate) async fn canonical_host_name(host: &str) -> Option<String> {
    if host.parse::<IpAddr>().is_ok()
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
    {
        return None;
    }
    let owned = host.to_owned();
    let name = tokio::task::spawn_blocking(move || lookup(&owned))
        .await
        .ok()
        .flatten()?;
    // Some resolvers answer with the name as given, or with an address; only keep a usable host name.
    let name = name.trim_end_matches('.').to_owned();
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    tracing::debug!(host, canonical = %name, "canonical host name");
    Some(name)
}

#[cfg(windows)]
fn lookup(host: &str) -> Option<String> {
    use core::ptr;

    use windows_sys::Win32::Networking::WinSock::{
        ADDRINFOW, AF_UNSPEC, AI_CANONNAME, FreeAddrInfoW, GetAddrInfoW, WSACleanup, WSADATA, WSAStartup,
    };

    let mut wsa = WSADATA::default();
    // SAFETY: `wsa` is a valid out pointer; WSAStartup is reference counted and paired with WSACleanup below.
    if unsafe { WSAStartup(0x0202, &mut wsa) } != 0 {
        return None;
    }

    let node: Vec<u16> = host.encode_utf16().chain(core::iter::once(0)).collect();
    let hints = ADDRINFOW {
        ai_flags: i32::try_from(AI_CANONNAME).unwrap_or(0),
        ai_family: i32::from(AF_UNSPEC),
        ..ADDRINFOW::default()
    };
    let mut result: *mut ADDRINFOW = ptr::null_mut();
    // SAFETY: `node` is NUL-terminated, `hints` and `result` are valid pointers.
    let status = unsafe { GetAddrInfoW(node.as_ptr(), ptr::null(), &hints, &mut result) };

    let mut name = None;
    if status == 0 && !result.is_null() {
        // SAFETY: on success `result` points to a list allocated by GetAddrInfoW; the first entry carries the
        // canonical name as a NUL-terminated string when AI_CANONNAME is set.
        let canonical = unsafe { (*result).ai_canonname };
        if !canonical.is_null() {
            let mut len = 0;
            loop {
                // SAFETY: `canonical` is NUL-terminated and `len` has not passed the terminator yet.
                let unit = unsafe { canonical.add(len) };
                // SAFETY: as above, `unit` is within the string.
                if unsafe { unit.read() } == 0 {
                    break;
                }
                len += 1;
            }
            // SAFETY: `len` UTF-16 units precede the terminator.
            name = Some(String::from_utf16_lossy(unsafe {
                core::slice::from_raw_parts(canonical, len)
            }));
        }
        // SAFETY: `result` was allocated by GetAddrInfoW and is freed once.
        unsafe { FreeAddrInfoW(result) };
    }
    // SAFETY: pairs the successful WSAStartup above.
    unsafe { WSACleanup() };
    name
}

#[cfg(unix)]
fn lookup(host: &str) -> Option<String> {
    use core::ptr;
    use std::ffi::{CStr, CString};

    let node = CString::new(host).ok()?;
    // SAFETY: an all-zero `addrinfo` is a valid "no hints" value.
    let mut hints: libc::addrinfo = unsafe { core::mem::zeroed() };
    hints.ai_flags = libc::AI_CANONNAME;
    hints.ai_family = libc::AF_UNSPEC;
    let mut result: *mut libc::addrinfo = ptr::null_mut();
    // SAFETY: `node` is NUL-terminated, `hints` and `result` are valid pointers.
    let status = unsafe { libc::getaddrinfo(node.as_ptr(), ptr::null(), &hints, &mut result) };
    if status != 0 || result.is_null() {
        return None;
    }
    // SAFETY: on success `result` points to a list allocated by getaddrinfo; the first entry carries the canonical
    // name when AI_CANONNAME is set.
    let canonical = unsafe { (*result).ai_canonname };
    let name = if canonical.is_null() {
        None
    } else {
        // SAFETY: `ai_canonname` is a NUL-terminated string owned by the list.
        Some(unsafe { CStr::from_ptr(canonical) }.to_string_lossy().into_owned())
    };
    // SAFETY: `result` was allocated by getaddrinfo and is freed once.
    unsafe { libc::freeaddrinfo(result) };
    name
}

#[cfg(not(any(windows, unix)))]
fn lookup(_: &str) -> Option<String> {
    None
}
