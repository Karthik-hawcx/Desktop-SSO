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
    /// startup). Reflects hardware capability, NOT whether the agent is
    /// currently routing through it. The demo's telemetry chip uses this
    /// to distinguish "TPM STANDBY" (capable but toggle off) from "NO TPM".
    tpm_available: bool,

    /// Phase A.4 — true when HAWCX_TPM_RESIDENT_UAK is on AND
    /// `tpm_available` is true. On a TPM-less box the toggle alone isn't
    /// enough; the agent will return 502 TPM_REQUIRED if anything tries
    /// to use the A.4 path. We report the *effective* state, not the raw
    /// config, so external observers (demo, ops dashboards) can detect
    /// misconfiguration.
    tpm_resident_uak: bool,
}

pub async fn handler(State(state): State<AppState>) -> Json<HealthResponse> {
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
        tpm_resident_uak: state.config.tpm_resident_uak && tpm_available,
    })
}
