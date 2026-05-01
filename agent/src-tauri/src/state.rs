// Shared dependencies handlers extract via axum's State.
// Cloning AppState is cheap — every field is an Arc.

use std::sync::{Arc, OnceLock};

use crate::config::Config;
use crate::idp_client::IdpClient;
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
}
