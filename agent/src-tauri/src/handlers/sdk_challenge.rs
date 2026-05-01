// POST /v1/sdk_device_challenge — Phase A login signing.
//
// Mirrors @hawcx/core/internal/device-handler.js::handleDeviceChallenge.
// The SDK's `device_challenge` step gives us:
//   - challenge (base64)
//   - challengeEncoding ("base64")
//   - keyId
//   - algorithm ("Ed25519" — but the wrap algorithm is the device record's)
//   - domain
//   - combinedsalt (base64)
//   - responseEncoding ("base64")
// The agent looks up the DPAPI-encrypted DeviceRecord, fires Hello, runs the
// ZKA tier-1+2 unwrap, signs the (challenge || domain) message with the
// recovered Ed25519 secret, and returns what the SDK packs into a
// submit_signature action.
//
// Errors:
//   404 — DEVICE_NOT_REGISTERED
//   400 — malformed body / unsupported algorithm / invalid challenge
//   401 — Hello declined / unavailable
//   500 — keystore load failed / unexpected zka error

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::biometric::{self, BiometricError};
use crate::error::AgentError;
use crate::state::AppState;
use crate::zka;

#[derive(Debug, Deserialize)]
pub struct SdkChallengeRequest {
    pub email: String,
    pub config_id: String,
    pub key_id: String,
    pub challenge: String,
    pub combinedsalt: String,
    pub domain: String,
}

#[derive(Debug, Serialize)]
pub struct SdkChallengeResponse {
    pub key_id: String,
    pub signature: String,
    pub mapp: String,
}

pub async fn handler(
    State(state): State<AppState>,
    Json(req): Json<SdkChallengeRequest>,
) -> Result<Json<SdkChallengeResponse>, AgentError> {
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }
    if req.key_id.trim().is_empty() {
        return Err(AgentError::BadRequest("key_id is required".into()));
    }

    tracing::info!(
        email = %req.email,
        config_id = %req.config_id,
        key_id = %req.key_id,
        "Starting SDK device challenge"
    );

    if !state
        .key_store
        .device_record_exists(&req.config_id, &req.email)
    {
        return Err(AgentError::DeviceNotRegistered);
    }

    let record = state
        .key_store
        .load_device_record(&req.config_id, &req.email)
        .map_err(|e| AgentError::Internal(format!("device record load failed: {e}")))?;

    if record.expires_at_ms != 0 && record.expires_at_ms < chrono_now_ms() {
        // Record expired; remove it and force a re-enrollment.
        let _ = state
            .key_store
            .delete_device_record(&req.config_id, &req.email);
        return Err(AgentError::BadRequest(
            "device record expired; please re-enroll".into(),
        ));
    }

    // TpmKeyStore::load_device_record already fired Hello cryptographically.
    // Only run the explicit prompt for DPAPI fallback installs.
    if !state.key_store.is_hello_gated() {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    let outcome = zka::handle_device_challenge(
        &record,
        &req.challenge,
        &req.domain,
        &req.combinedsalt,
        &record.algorithm_type,
    )
    .map_err(|e| AgentError::BadRequest(format!("zka challenge failed: {e}")))?;

    tracing::info!(email = %req.email, "SDK device challenge signed");
    Ok(Json(SdkChallengeResponse {
        key_id: req.key_id,
        signature: outcome.signature_b64,
        mapp: outcome.mapp_b64,
    }))
}

fn chrono_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}
