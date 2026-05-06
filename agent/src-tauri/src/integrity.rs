// Self-integrity check (Phase A.6 PR-2).
//
// At startup, the agent verifies its own Authenticode signature against
// `WinVerifyTrust`. The check distinguishes:
//
// - **Verified**: the binary on disk has a valid Authenticode signature.
//   In production we'll layer a thumbprint allowlist on top once the EV
//   cert is procured (Phase A.6 PR-8). For now, any valid signature
//   passes.
// - **Unsigned**: no Authenticode signature at all (`TRUST_E_NOSIGNATURE`).
//   Always fine in dev (`#[cfg(debug_assertions)]`); in release builds
//   we treat it as `Tampered` because the official build pipeline always
//   signs.
// - **Tampered**: signature present but invalid (file modified after
//   signing, expired cert, untrusted root, etc.). Triggers restricted
//   mode regardless of build profile.
//
// The check runs early in `main.rs` startup. On `Tampered`, we set the
// global `restricted_mode` flag on `AppState` so every Hello-gated
// handler returns `503 INTEGRITY_FAILED`. `/v1/health` continues to
// return 200 with an `integrity` field surfacing the failure for ops.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Outcome of `verify_self()`. Serialized into `/v1/health` so ops can
/// see the integrity state without spelunking the Event Log.
/// `Deserialize` is wired so the heartbeat payload (which embeds this)
/// can round-trip via JSON in tests.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntegrityStatus {
    /// Signature valid. `thumbprint` is the SHA-1 hex of the leaf
    /// certificate's `to_be_signed` blob — uppercase, no separators.
    /// Once the EV cert is procured this is the value the allowlist
    /// constant will match against.
    Verified { thumbprint: Option<String> },
    /// `TRUST_E_NOSIGNATURE`. In dev builds (`debug_assertions` true),
    /// this is the expected state for a `cargo build` artifact and the
    /// agent runs normally. In release builds it indicates either a
    /// build-pipeline misconfiguration or post-build tampering and is
    /// treated as `Tampered`-equivalent at the policy layer.
    Unsigned,
    /// Signature is present but invalid. File was modified after
    /// signing, certificate is untrusted/expired, or the timestamp
    /// signature failed. Always restricted-mode-worthy.
    Tampered { reason: String },
}

impl IntegrityStatus {
    /// True when the agent should enter restricted mode (refuse Hello-
    /// gated paths). Decoupled from the variant so policy can flex per
    /// build profile.
    pub fn enforces_restricted_mode(&self) -> bool {
        match self {
            IntegrityStatus::Verified { .. } => false,
            IntegrityStatus::Unsigned => {
                // Dev builds boot without signing; release builds must
                // be signed by the official pipeline. Same code, two
                // policies.
                !cfg!(debug_assertions)
            }
            IntegrityStatus::Tampered { .. } => true,
        }
    }

    /// Plain-English summary for the Event Log entry. The `Tampered`
    /// reason is intentionally flowed through so an operator triaging
    /// `Hawcx Desktop Agent` Event ID 3001 sees the underlying
    /// HRESULT / message rather than just "tampered."
    pub fn human_summary(&self) -> String {
        match self {
            IntegrityStatus::Verified { thumbprint } => {
                let t = thumbprint.as_deref().unwrap_or("(unknown)");
                format!("Authenticode signature verified (thumbprint {t})")
            }
            IntegrityStatus::Unsigned => "Binary is unsigned (TRUST_E_NOSIGNATURE)".to_string(),
            IntegrityStatus::Tampered { reason } => {
                format!("Authenticode verification failed: {reason}")
            }
        }
    }
}

/// Verify the running binary against `WinVerifyTrust`. On Windows, this
/// reads the binary at `std::env::current_exe()`. On non-Windows builds
/// (the test machinery on macOS/Linux for cross-checking), this returns
/// `Unsigned` so unit tests of policy layers don't need to spin up a
/// real Authenticode chain.
pub fn verify_self() -> IntegrityStatus {
    #[cfg(not(windows))]
    {
        return IntegrityStatus::Unsigned;
    }

    #[cfg(windows)]
    {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                return IntegrityStatus::Tampered {
                    reason: format!("could not resolve current_exe: {e}"),
                };
            }
        };
        verify_path(&exe)
    }
}

#[cfg(windows)]
fn verify_path(path: &std::path::Path) -> IntegrityStatus {
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let path_h = HSTRING::from(path.as_os_str());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_h.as_ptr()),
        hFile: windows::Win32::Foundation::HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    // Struct-update syntax over `Default::default()` zero-fill. This
    // satisfies clippy::field_reassign_with_default and keeps the
    // newtype-wrapped enum types (UICHOICE, REVOCATION_CHECKS,
    // STATE_ACTION) preserved correctly.
    let mut wtd = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        pwszURLReference: PWSTR::null(),
        ..Default::default()
    };

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let result = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action_guid,
            std::ptr::addr_of_mut!(wtd) as *mut _,
        )
    };

    // Always close the WinTrust state handle. Doing this before the
    // result match keeps the cleanup path exception-safe.
    let mut close_wtd = wtd;
    close_wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action_guid,
            std::ptr::addr_of_mut!(close_wtd) as *mut _,
        )
    };

    // Map HRESULT to status. The full table:
    // https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust
    const ERROR_SUCCESS: i32 = 0;
    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x80096010u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111u32 as i32;
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B0004u32 as i32;
    const CERT_E_EXPIRED: i32 = 0x800B0101u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B010Cu32 as i32;
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109u32 as i32;

    match result {
        ERROR_SUCCESS => {
            // Thumbprint extraction via WTHelper APIs is non-trivial
            // (separate `wintrust!WTHelperProvDataFromStateData` etc.)
            // and not necessary for PR-2's scope: the policy layer only
            // distinguishes Verified / Unsigned / Tampered. Adding the
            // thumbprint becomes mandatory in PR-8 when the build
            // pipeline pins specific publisher thumbprints; we'll
            // augment then. For now leave None.
            IntegrityStatus::Verified { thumbprint: None }
        }
        TRUST_E_NOSIGNATURE => IntegrityStatus::Unsigned,
        TRUST_E_BAD_DIGEST => IntegrityStatus::Tampered {
            reason: "TRUST_E_BAD_DIGEST: file modified after signing".to_string(),
        },
        TRUST_E_EXPLICIT_DISTRUST => IntegrityStatus::Tampered {
            reason: "TRUST_E_EXPLICIT_DISTRUST: publisher in distrust list".to_string(),
        },
        TRUST_E_SUBJECT_NOT_TRUSTED => IntegrityStatus::Tampered {
            reason: "TRUST_E_SUBJECT_NOT_TRUSTED: subject is not trusted".to_string(),
        },
        CERT_E_EXPIRED => IntegrityStatus::Tampered {
            reason: "CERT_E_EXPIRED: signing certificate expired".to_string(),
        },
        CERT_E_REVOKED => IntegrityStatus::Tampered {
            reason: "CERT_E_REVOKED: signing certificate revoked".to_string(),
        },
        CERT_E_UNTRUSTEDROOT => IntegrityStatus::Tampered {
            reason: "CERT_E_UNTRUSTEDROOT: certificate chain root not trusted".to_string(),
        },
        TRUST_E_PROVIDER_UNKNOWN => IntegrityStatus::Tampered {
            reason: "TRUST_E_PROVIDER_UNKNOWN: trust provider not registered".to_string(),
        },
        other => IntegrityStatus::Tampered {
            reason: format!("WinVerifyTrust returned 0x{:08X}", other as u32),
        },
    }
}

/// Resolve the path of the running binary. Public for diagnostics
/// (Event Log emission, /v1/health debug surfaces) and for the
/// integration test below. Currently only the test consumes it; PR-3
/// onwards will surface this from the dashboard's Engineering tab.
#[allow(dead_code)]
pub fn current_exe_path() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_restricted_mode_policy() {
        assert!(!IntegrityStatus::Verified { thumbprint: None }.enforces_restricted_mode());
        assert!(IntegrityStatus::Tampered {
            reason: "x".to_string()
        }
        .enforces_restricted_mode());
        // `Unsigned` is build-profile dependent. The unit test running
        // here is itself a debug build (`cargo test`), so the policy
        // permits it.
        assert!(!IntegrityStatus::Unsigned.enforces_restricted_mode());
    }

    #[test]
    fn human_summary_includes_thumbprint_or_reason() {
        let v = IntegrityStatus::Verified {
            thumbprint: Some("DEADBEEF".to_string()),
        };
        assert!(v.human_summary().contains("DEADBEEF"));
        let t = IntegrityStatus::Tampered {
            reason: "X happened".to_string(),
        };
        assert!(t.human_summary().contains("X happened"));
    }

    #[cfg(windows)]
    #[test]
    fn verify_self_returns_a_status_for_the_test_binary() {
        // The test binary itself is unsigned (debug build) — we expect
        // `Unsigned`. This proves the WinVerifyTrust FFI machinery
        // works end-to-end without crashing on a real path. If the
        // result happens to be `Verified` (e.g. if a future contributor
        // signs their dev cert), accept that too — we're only asserting
        // the call doesn't panic.
        let status = verify_self();
        match status {
            IntegrityStatus::Unsigned | IntegrityStatus::Verified { .. } => {}
            IntegrityStatus::Tampered { ref reason } => {
                panic!("verify_self() unexpectedly reported Tampered: {reason}");
            }
        }
    }
}
