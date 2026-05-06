// Admin-imposed policy via HKLM\SOFTWARE\Hawcx\Agent\* (Phase A.6 PR-6).
//
// Per spec §3 + §13.1, the MSI installer (PR-7) writes these registry
// keys at install time so the agent can apply admin policy without
// requiring an env-var dance on every customer fleet. PR-6 reads
// them; PR-7 writes them.
//
// **Best-effort.** Every read fails-soft to "no override" — a missing
// or unreadable key means the agent falls back to its built-in default.
// This keeps dev / lab boxes (which never run the MSI) functional
// without HKLM writes.
//
// **Read on demand, not cached.** The current ~3 readers are all on
// non-hot paths: `settings::save` reads `MaxPresenceTtlSecs` once per
// settings-write (manual user action; rare); `heartbeat::loop` reads
// `HeartbeatEndpoint` once per 60s tick. No caching layer means an
// admin who pushes a registry-policy update via GPO sees it apply to
// the next read without restarting the agent — a small but real ergo
// win for fleet operators.

#![cfg_attr(not(windows), allow(dead_code, unused_variables))]

/// HKLM subkey path the MSI populates. Load-bearing string —
/// `installer/wix/Hawcx.wxs` (PR-7) writes here.
#[cfg(windows)]
const POLICY_SUBKEY: &str = "SOFTWARE\\Hawcx\\Agent";

/// Operator-imposed cap on `presence_ttl_secs`. Settings UI can never
/// raise the dashboard slider above this; a user who picks a higher
/// value via the dashboard gets it clamped at save time. `None` means
/// "no cap" (built-in 3600s ceiling still applies).
///
/// Use case: a security-conscious operator who wants to forbid the
/// "skip Hello for an hour" option that the bare dashboard exposes.
/// Setting `MaxPresenceTtlSecs = 60` (REG_DWORD) caps the slider at
/// the safe default forever.
pub fn max_presence_ttl_secs() -> Option<u32> {
    read_dword("MaxPresenceTtlSecs")
}

/// Opt-in network heartbeat endpoint (HTTPS URL). When set, the
/// `heartbeat` task POSTs the same JSON payload it writes to disk to
/// this URL every 60s. **Default empty == no network calls.** This is
/// the only outbound non-IDP HTTP traffic the agent ever makes; opting
/// in is an explicit operator decision.
#[allow(dead_code)] // wired by the heartbeat module in this PR; see heartbeat.rs::network_post
pub fn heartbeat_endpoint() -> Option<String> {
    read_string("HeartbeatEndpoint").filter(|s| !s.trim().is_empty())
}

/// When `1`, the per-user firstrun helper (PR-7) skips writing the
/// HKCU Run-key. Effectively disables autostart-per-session without
/// uninstalling the agent. PR-6 reads it for diagnostics; PR-7 reads
/// it from the firstrun helper.
#[allow(dead_code)] // consumed by hawcx-agent-firstrun.exe in PR-7
pub fn disable_autostart() -> bool {
    matches!(read_dword("DisableAutostart"), Some(n) if n != 0)
}

#[cfg(windows)]
fn read_dword(value_name: &str) -> Option<u32> {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    };

    let subkey = HSTRING::from(POLICY_SUBKEY);
    let value = HSTRING::from(value_name);

    let mut hkey = HKEY::default();
    let open_result = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, 0, KEY_READ, &mut hkey) };
    if open_result != ERROR_SUCCESS {
        return None;
    }

    let mut data: u32 = 0;
    let mut data_size: u32 = std::mem::size_of::<u32>() as u32;
    let mut value_type = REG_DWORD;
    let query_result = unsafe {
        RegQueryValueExW(
            hkey,
            &value,
            None,
            Some(&mut value_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_size),
        )
    };

    let _ = unsafe { RegCloseKey(hkey) };

    if query_result == ERROR_SUCCESS && value_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn read_dword(_value_name: &str) -> Option<u32> {
    None
}

#[cfg(windows)]
fn read_string(value_name: &str) -> Option<String> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ,
    };

    let subkey = HSTRING::from(POLICY_SUBKEY);
    let value = HSTRING::from(value_name);

    // Two-pass: first call with null buffer to get required size,
    // second call with allocated buffer. RegGetValueW handles
    // expansion for REG_EXPAND_SZ if requested; we want plain REG_SZ
    // only via RRF_RT_REG_SZ.
    let mut needed_bytes: u32 = 0;
    let probe = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut needed_bytes),
        )
    };
    if probe != ERROR_SUCCESS || needed_bytes == 0 {
        return None;
    }

    // `needed_bytes` is in BYTES (not chars). REG_SZ is null-terminated
    // UTF-16, so the count is even. Allocate a u16 buffer the right size.
    let needed_u16 = (needed_bytes as usize).div_ceil(2);
    let mut buf: Vec<u16> = vec![0u16; needed_u16];

    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut _),
            Some(&mut needed_bytes),
        )
    };
    if read != ERROR_SUCCESS {
        return None;
    }

    // Strip trailing nulls and decode.
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16(&buf[..nul_pos]).ok()?;
    let _ = unsafe { RegCloseKey(HKEY_LOCAL_MACHINE) }; // no-op on predefined key, but keeps the symmetry
    Some(s)
}

#[cfg(not(windows))]
fn read_string(_value_name: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a dev box without the MSI installed, all three reads should
    /// return None / default. This is the spec's "fail-soft" property:
    /// the agent must boot cleanly without HKLM keys present.
    #[test]
    fn reads_fail_soft_on_unprovisioned_box() {
        // We can't pre-populate HKLM in unit tests (would need admin
        // and would persist beyond the test). The dev machine running
        // these tests has no MSI installed so the reads should
        // gracefully return None.
        //
        // This is also what runs in CI on cargo test — a fresh
        // GitHub Actions runner has no Hawcx HKLM keys, so all three
        // helpers must not panic and must return the safe default.
        let _ttl = max_presence_ttl_secs();
        let _ep = heartbeat_endpoint();
        let _autostart = disable_autostart();
        // Test passes if no panic; specific values depend on whether
        // the developer's box has the MSI installed.
    }
}
