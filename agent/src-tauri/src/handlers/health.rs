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
    /// startup). Post-PR-3 cleanup: A.4 is the only enrollment path, so
    /// this field also doubles as "is the A.4 path active". On TPM-less
    /// boxes the agent returns 502 TPM_REQUIRED from /v1/setup_device_full.
    tpm_available: bool,

    /// Backward-compat alias for `tpm_available`. Demo telemetry rendered
    /// before this PR distinguished STANDBY (toggle off, TPM present) from
    /// ACTIVE (toggle on); the toggle is gone now, so STANDBY no longer
    /// occurs. Kept on the wire so older demo builds don't break.
    tpm_resident_uak: bool,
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
        tpm_resident_uak: tpm_available,
    })
}
