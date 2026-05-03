// GET /v1/health — liveness probe used by the SDK wrapper to detect agent
// presence. Always returns 200 with a small JSON document. See spec §4.4.3.

use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::state::AppState;

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
    version: &'static str,
    supported_methods: Vec<&'static str>,
    /// Phase A.4 — true when this host has a usable TPM 2.0 + Microsoft
    /// Platform Crypto Provider (i.e. `RealBackend::new()` succeeded at
    /// startup). A.4 is the only enrollment path, so this field also
    /// indicates "is the A.4 path active". On TPM-less boxes the agent
    /// returns 502 TPM_REQUIRED from /v1/setup_device_full.
    tpm_available: bool,
}

pub async fn handler(State(_): State<AppState>) -> Json<HealthResponse> {
    let tpm_available = crate::ncrypt::is_available();
    Json(HealthResponse {
        status: "ready",
        version: env!("CARGO_PKG_VERSION"),
        supported_methods: vec![
            "presence_check",
            "authenticate",
            "enroll",
            "list_accounts",
            "uak_create",
            "uak_lookup",
            "uak_derive",
            "uak_delete",
            "setup_device_full",
            "device_challenge_full",
        ],
        tpm_available,
    })
}
