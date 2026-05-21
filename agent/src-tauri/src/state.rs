// Shared dependencies handlers extract via axum's State.
// Cloning AppState is cheap — every field is an Arc.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use crate::config::Config;
use crate::idp_client::IdpClient;
use crate::integrity::IntegrityStatus;
use crate::storage::KeyStore;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub idp: Arc<dyn IdpClient>,
    pub key_store: Arc<dyn KeyStore>,
    /// Set once during Tauri's `setup` callback. Handlers use it to fire
    /// app-level events (e.g. `device-enrolled` so the tray can rebuild
    /// its Accounts submenu after a successful `/v1/sdk_setup_device`).
    /// `None` in unit tests that construct `AppState` directly.
    pub app_handle: Arc<OnceLock<tauri::AppHandle>>,
    /// Phase A.6 PR-2 — integrity check outcome at startup. Surfaces in
    /// `/v1/health` so ops can see why the agent is in restricted mode.
    /// Cloned cheaply (small enum); never mutated after startup.
    pub integrity: Arc<IntegrityStatus>,
    /// Phase A.6 — set true at startup if `integrity.enforces_restricted_mode()`,
    /// later flipped by the kill-switch advisory fetcher (PR-3) on
    /// deny-list match. Hello-gated handlers refuse with `503
    /// INTEGRITY_FAILED` when this is set. `/v1/health` keeps working
    /// so ops can see what happened.
    pub restricted_mode: Arc<AtomicBool>,
    /// GA prereq #10 — per-session bearer token. 32 bytes of OS-CSPRNG
    /// entropy, base64url-encoded. Generated once at agent startup,
    /// persisted nowhere except `port.json` (which is ACL'd to the
    /// current Windows user). Consumers send it as
    /// `Authorization: Bearer <token>` and `server::check_bearer_token`
    /// compares against this value. Today no routes mount the middleware
    /// — the token is generated + exposed to enable cross-component
    /// rollout (SDK reads from port.json, sends header) before
    /// enforcement flips on in a follow-up PR. Cheap clone (Arc<String>).
    pub bearer_token: Arc<String>,
}

impl AppState {
    pub fn is_restricted(&self) -> bool {
        self.restricted_mode.load(Ordering::Relaxed)
    }

    /// Flip the restricted-mode flag. PR-2 only sets it once at
    /// startup; PR-3's kill-switch advisory will toggle it after
    /// startup based on the fetched advisory's deny-list. The setter
    /// is also used by the post-this-PR `setup.rs::challenge_handler`
    /// test to exercise the guard path.
    #[allow(dead_code)]
    pub fn set_restricted(&self, value: bool) {
        self.restricted_mode.store(value, Ordering::Relaxed);
    }

    /// Boilerplate for unit tests that don't care about the integrity /
    /// restricted-mode invariants. Returns `(integrity, restricted_mode)`
    /// representing "Verified, not restricted" — i.e. the post-startup
    /// state of a healthy agent. Tests of restricted-mode behavior
    /// should construct these manually.
    #[cfg(test)]
    pub fn test_integrity_pair() -> (Arc<IntegrityStatus>, Arc<AtomicBool>) {
        (
            Arc::new(IntegrityStatus::Verified { thumbprint: None }),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// Test-only — deterministic bearer-token value so handler tests
    /// can construct `AppState` without dragging in OS-CSPRNG.
    #[cfg(test)]
    pub fn test_bearer_token() -> Arc<String> {
        Arc::new("test-token-do-not-ship".to_string())
    }
}

/// Generate a fresh per-session bearer token. 32 bytes from `OsRng`,
/// encoded base64url (no padding). Called once at agent startup; the
/// resulting `Arc<String>` lives on `AppState` and is mirrored into
/// `port.json` for SDK consumers. Each agent restart produces a new
/// token — there's no persistence — so a stolen token expires at
/// next agent restart automatically.
pub fn generate_bearer_token() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_bearer_token_is_32_bytes_base64url() {
        let t = generate_bearer_token();
        // 32 bytes → 43 base64url chars (no padding).
        assert_eq!(t.len(), 43, "32 random bytes encode to 43 base64url chars");
        // Character set: base64url alphabet only (A-Z, a-z, 0-9, -, _).
        for c in t.chars() {
            assert!(
                c.is_ascii_alphanumeric() || c == '-' || c == '_',
                "unexpected char {c:?} in bearer token"
            );
        }
    }

    #[test]
    fn two_tokens_differ_with_overwhelming_probability() {
        // Birthday-bound for 256 bits: a collision in two draws is
        // ~2^-256. If this test ever fails, the RNG is broken.
        let a = generate_bearer_token();
        let b = generate_bearer_token();
        assert_ne!(a, b, "two independent token draws must differ");
    }
}
