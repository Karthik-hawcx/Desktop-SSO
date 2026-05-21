// Self-integrity check (Phase A.6 PR-2 + GA prereq #9a).
//
// At startup, the agent verifies its own Authenticode signature against
// `WinVerifyTrust`. The check distinguishes:
//
// - **Verified**: the binary on disk has a valid Authenticode signature.
//   GA prereq #9a layers a thumbprint allowlist on top via `apply_allowlist`:
//   when `EXPECTED_THUMBPRINTS` is non-empty AND the verified signature's
//   thumbprint is not in the list, the status is downgraded to
//   `Tampered` so the agent enters restricted mode. The allowlist is
//   intentionally empty in this PR — it becomes load-bearing once Phase
//   A.6 PR-8 (EV cert procurement) populates it AND adds the actual
//   thumbprint extraction in `verify_path`. Until then the allowlist
//   plumbing is a no-op that pre-stages the enforcement surface.
// - **Unsigned**: no Authenticode signature at all (`TRUST_E_NOSIGNATURE`).
//   Always fine in dev (`#[cfg(debug_assertions)]`); in release builds
//   we treat it as `Tampered` because the official build pipeline always
//   signs.
// - **Tampered**: signature present but invalid (file modified after
//   signing, expired cert, untrusted root, etc.) OR the signature's
//   thumbprint is not in `EXPECTED_THUMBPRINTS` (post-PR-8). Triggers
//   restricted mode regardless of build profile.
//
// The check runs early in `main.rs` startup. On `Tampered`, we set the
// global `restricted_mode` flag on `AppState` so every Hello-gated
// handler returns `503 INTEGRITY_FAILED`. `/v1/health` continues to
// return 200 (or 503 in restricted mode, per IVV #5) with an `integrity`
// field surfacing the failure for ops.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// SHA-1 thumbprints (uppercase hex, no separators) of Hawcx's known-good
/// Authenticode signing certificates. Empty today; populated by Phase A.6
/// PR-8 with the EV cert thumbprint(s) once issued. Multiple entries are
/// allowed so cert rotation can overlap old + new without flipping every
/// running agent into `Tampered` during the cut-over window.
///
/// **Semantics:**
/// - Empty slice → allowlist enforcement disabled. `apply_allowlist` is a
///   no-op. This is the current state — the WinVerifyTrust path in
///   `verify_path` does not yet extract the thumbprint (`Verified.thumbprint`
///   is always `None`), so the allowlist would have nothing to compare
///   against anyway. PR-8 lands the FFI extraction AND populates this
///   constant in the same change.
/// - Non-empty + extracted thumbprint matches any entry → pass-through.
/// - Non-empty + extracted thumbprint does NOT match → downgrade to
///   `Tampered` with a clear reason. Restricted mode follows.
/// - Non-empty + thumbprint is `None` → pass-through (extraction failed
///   or not wired). PR-8 will tighten this to also downgrade if the
///   build pipeline guarantees extraction never returns `None` for
///   a signed binary.
///
/// Comparison is case-insensitive against ASCII because Windows tooling
/// (certutil, PowerShell `Get-AuthenticodeSignature`) sometimes renders
/// thumbprints in mixed case.
pub const EXPECTED_THUMBPRINTS: &[&str] = &[
    // Populated by PR-8 once SSL.com (or chosen CA) issues the EV cert.
    // Entries are SHA-1 of the leaf certificate, uppercase, no separators.
];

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

    /// Apply the thumbprint allowlist policy. See `EXPECTED_THUMBPRINTS`
    /// for the full semantics. Idempotent — applying twice yields the
    /// same result. Called after `verify_self()` in startup wiring.
    ///
    /// `allowlist` is taken as an argument (rather than reading
    /// `EXPECTED_THUMBPRINTS` directly) so unit tests can pin the
    /// enforcement behavior against a fixed list without depending on
    /// the live constant being populated.
    pub fn apply_allowlist(self, allowlist: &[&str]) -> IntegrityStatus {
        // No allowlist configured → pass-through. Same behavior as the
        // pre-#9a code path.
        if allowlist.is_empty() {
            return self;
        }
        match &self {
            IntegrityStatus::Verified {
                thumbprint: Some(t),
            } => {
                let matches = allowlist
                    .iter()
                    .any(|expected| expected.eq_ignore_ascii_case(t));
                if matches {
                    self
                } else {
                    IntegrityStatus::Tampered {
                        reason: format!(
                            "thumbprint {t} is not in EXPECTED_THUMBPRINTS allowlist (signed by an unrecognized cert)"
                        ),
                    }
                }
            }
            // Thumbprint extraction not yet wired (PR-8). The allowlist
            // is configured but there's nothing to compare against, so
            // we have to pass through — otherwise every signed-but-pre-
            // extraction agent would flip to Tampered, including dev
            // boxes that haven't pulled PR-8's FFI yet. PR-8 lands
            // extraction + a non-empty allowlist in the same change so
            // this branch becomes unreachable on signed release builds.
            IntegrityStatus::Verified { thumbprint: None } => self,
            // Unsigned / already-Tampered untouched by the allowlist.
            _ => self,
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

    // ----- Allowlist policy (GA prereq #9a) -----------------------------
    //
    // The allowlist constant is empty today; `EXPECTED_THUMBPRINTS` will
    // be populated by PR-8 once the EV cert is issued. These tests pin
    // both the no-op (empty allowlist) behavior we ship today AND the
    // enforced behavior PR-8 will flip on.

    #[test]
    fn allowlist_empty_is_a_no_op_for_verified_with_thumbprint() {
        let verified = IntegrityStatus::Verified {
            thumbprint: Some("AABBCCDD".into()),
        };
        let after = verified.clone().apply_allowlist(&[]);
        assert!(matches!(
            after,
            IntegrityStatus::Verified { thumbprint: Some(ref t) } if t == "AABBCCDD"
        ));
    }

    #[test]
    fn allowlist_empty_is_a_no_op_for_verified_without_thumbprint() {
        // This is today's reality: WinVerifyTrust path returns
        // `Verified { thumbprint: None }` until PR-8 wires WTHelper
        // extraction. The allowlist must not break this case.
        let v = IntegrityStatus::Verified { thumbprint: None };
        let after = v.apply_allowlist(&[]);
        assert!(matches!(
            after,
            IntegrityStatus::Verified { thumbprint: None }
        ));
    }

    #[test]
    fn allowlist_empty_passes_through_unsigned_and_tampered() {
        let u = IntegrityStatus::Unsigned;
        assert!(matches!(u.apply_allowlist(&[]), IntegrityStatus::Unsigned));
        let t = IntegrityStatus::Tampered { reason: "x".into() };
        assert!(matches!(
            t.apply_allowlist(&[]),
            IntegrityStatus::Tampered { .. }
        ));
    }

    #[test]
    fn allowlist_with_extracted_thumbprint_passes_when_listed() {
        let v = IntegrityStatus::Verified {
            thumbprint: Some("AABBCCDDEEFF0011".into()),
        };
        let after = v.apply_allowlist(&["aabbccddeeff0011"]);
        assert!(
            matches!(after, IntegrityStatus::Verified { thumbprint: Some(ref t) } if t == "AABBCCDDEEFF0011"),
            "case-insensitive match should accept lowercase entry against uppercase thumbprint"
        );
    }

    #[test]
    fn allowlist_with_extracted_thumbprint_rejects_when_unlisted() {
        let v = IntegrityStatus::Verified {
            thumbprint: Some("AABBCCDDEEFF0011".into()),
        };
        let after = v.apply_allowlist(&["1122334455667788"]);
        match after {
            IntegrityStatus::Tampered { reason } => {
                assert!(
                    reason.contains("AABBCCDDEEFF0011"),
                    "Tampered reason should name the rejected thumbprint for ops triage; got: {reason}"
                );
                assert!(
                    reason.contains("allowlist"),
                    "Tampered reason should mention the allowlist so operators know the policy kicked in; got: {reason}"
                );
            }
            other => panic!("expected Tampered, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_handles_rotation_overlap_with_multiple_entries() {
        // Cert rotation: both old + new thumbprints live in the allowlist
        // during the cut-over window. Either should pass.
        let allowlist = &["OLDCERTAABB", "NEWCERTCCDD"];
        let old = IntegrityStatus::Verified {
            thumbprint: Some("OLDCERTAABB".into()),
        };
        let new = IntegrityStatus::Verified {
            thumbprint: Some("NEWCERTCCDD".into()),
        };
        assert!(matches!(
            old.apply_allowlist(allowlist),
            IntegrityStatus::Verified { .. }
        ));
        assert!(matches!(
            new.apply_allowlist(allowlist),
            IntegrityStatus::Verified { .. }
        ));
    }

    #[test]
    fn allowlist_with_thumbprint_none_passes_through_when_allowlist_configured() {
        // Until PR-8 wires WTHelper extraction, `Verified { thumbprint:
        // None }` is the production-build reality. The allowlist must
        // pass it through even when configured — otherwise enabling
        // the allowlist would brick every signed agent on disk that
        // pre-dates PR-8's FFI work.
        let v = IntegrityStatus::Verified { thumbprint: None };
        let after = v.apply_allowlist(&["AABBCCDD"]);
        assert!(matches!(
            after,
            IntegrityStatus::Verified { thumbprint: None }
        ));
    }

    #[test]
    fn allowlist_constant_is_empty_in_this_pr() {
        // Pin the property explicitly so a careless PR-8 PR that forgets
        // to populate the allowlist alongside the WTHelper extraction
        // can't silently disable the allowlist enforcement. PR-8 should
        // both populate this constant AND remove (or invert) this test.
        assert!(
            EXPECTED_THUMBPRINTS.is_empty(),
            "EXPECTED_THUMBPRINTS must be empty until PR-8 lands the WTHelper thumbprint extraction. Populating this allowlist without extraction would brick every signed release because thumbprint is always None pre-extraction. See integrity.rs file-header comment for the full ordering."
        );
    }
}
