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
}
