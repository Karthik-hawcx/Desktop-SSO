// POST /v1/sdk_setup_device — Phase A enrollment.
//
// Mirrors @hawcx/core/internal/device-handler.js::handleSetupDevice but does
// the full ZKA in Rust and persists the resulting device record in DPAPI
// rather than IndexedDB.
//
// Inputs come from the SDK's `setup_device` step (algorithm, version, domain).
// Output is everything the SDK would have packaged into a `request_challenge`
// action: keyset, hindex, sk2 — base64 strings the wrapper hands straight
// back to the SDK to send to the IDP. The local DeviceRecord is wrapped with
// DPAPI before being persisted under %APPDATA%\Hawcx\agent\keys\sdk\.
//
// Errors:
//   400 — malformed body / unsupported algorithm
//   401 — Hello declined / unavailable
//   500 — keystore write failed

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::biometric::{self, BiometricError};
use crate::error::AgentError;
use crate::state::AppState;
use crate::zka;

#[derive(Debug, Deserialize)]
pub struct SdkSetupRequest {
    pub email: String,
    pub config_id: String,
    pub domain: String,
    /// `algorithm` from the SDK's setup_device step. We only support X25519+...
    /// today; P-256 ECDH is a follow-up.
    pub algorithm: String,
}

#[derive(Debug, Serialize)]
pub struct SdkSetupResponse {
    pub keyset: String,
    pub hindex: String,
    pub sk2: String,
}

pub async fn handler(
    State(state): State<AppState>,
    Json(req): Json<SdkSetupRequest>,
) -> Result<Json<SdkSetupResponse>, AgentError> {
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }
    if req.algorithm != zka::ALGORITHM_X25519 {
        return Err(AgentError::BadRequest(format!(
            "unsupported algorithm '{}' — agent supports only {}",
            req.algorithm,
            zka::ALGORITHM_X25519
        )));
    }

    tracing::info!(email = %req.email, config_id = %req.config_id, "Starting SDK device setup");

    // When the keystore is Hello-gated (TpmKeyStore), save_device_record
    // itself fires Hello cryptographically — adding our own prompt here
    // would mean two consecutive Hello dialogs for one logical operation.
    // For non-gated stores (DpapiKeyStore fallback), keep the explicit gate.
    if !state.key_store.is_hello_gated() {
        let reason = format!("Set up Hawcx on this device for {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    let outcome = zka::setup_device(&req.config_id, &req.email, &req.domain)
        .map_err(|e| AgentError::Internal(format!("zka setup failed: {e}")))?;

    state
        .key_store
        .save_device_record(&req.config_id, &req.email, &outcome.record)
        .map_err(|e| AgentError::Internal(format!("device record persist failed: {e}")))?;

    // Notify the Tauri main loop so the tray's Accounts submenu rebuilds
    // and the freshly enrolled email shows up under "Forget device".
    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event");
        }
    }

    tracing::info!(email = %req.email, "SDK device setup persisted");
    Ok(Json(SdkSetupResponse {
        keyset: outcome.keyset_b64,
        hindex: outcome.hindex_b64,
        sk2: outcome.sk2_b64,
    }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}
