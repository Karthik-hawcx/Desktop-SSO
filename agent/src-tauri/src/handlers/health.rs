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
    /// Phase A.4 — true when HAWCX_TPM_RESIDENT_UAK is on AND a real
    /// NCrypt backend is installed (i.e. this host has a usable TPM 2.0).
    /// On a TPM-less box the toggle alone isn't enough — the agent will
    /// return 502 TPM_REQUIRED if anything tries to use the A.4 path —
    /// so we report the *effective* state, not the raw config.
    tpm_resident_uak: bool,
}

pub async fn handler(State(state): State<AppState>) -> Json<HealthResponse> {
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
        tpm_resident_uak: state.config.tpm_resident_uak && crate::ncrypt::is_available(),
    })
}
