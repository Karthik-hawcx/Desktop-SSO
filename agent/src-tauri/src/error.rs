// Top-level error type for the agent's HTTP layer.
// Each variant maps to a specific HTTP response per spec §4.4.3.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
#[allow(dead_code)] // variants land as the enroll/authenticate handlers come online (Phase 6)
pub enum AgentError {
    #[error("device not registered for this user")]
    DeviceNotRegistered,

    #[error("user declined the Windows Hello prompt")]
    HelloDeclined,

    #[error("Windows Hello unavailable: {0}")]
    HelloUnavailable(String),

    #[error("invalid request: {0}")]
    BadRequest(String),

    #[error("Hawcx IDP rejected request: {0}")]
    IdpRejected(String),

    #[error("TPM 2.0 required for this operation but unavailable on this device")]
    TpmRequired,

    /// The agent has a `DeviceRecord` for this `(config_id, email)` but the
    /// matching TPM-resident UAK is gone — typically caused by a TPM clear,
    /// a Windows feature update that rotated platform credentials, or the
    /// `.dev` blob being copied to a machine where the TPM key never existed.
    /// The SDK / demo's correct response is to fall back to OTP-driven
    /// `setup_device` and re-enroll under a fresh UAK.
    #[error("TPM-resident UAK not found on this device — re-enrollment required")]
    UakLost,

    #[error("internal agent error: {0}")]
    Internal(String),

    /// 409 Conflict — the requested mutation collides with existing on-disk
    /// state (e.g. /v1/uak_create called twice for the same (config_id,
    /// email) where a record already exists). Used to keep state-mutating
    /// endpoints non-destructively idempotent: a retry never silently
    /// overwrites material the IDP still references.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Phase A.6 PR-2 — the agent's self-integrity check failed at
    /// startup, OR a kill-switch advisory (PR-3) deny-listed the
    /// running version. Hello-gated paths refuse with this error
    /// until the binary is replaced (or the advisory is lifted) and
    /// the agent restarted. `/v1/health` continues to work so ops can
    /// see why.
    #[error("agent in restricted mode: {0}")]
    Restricted(String),
}

/// Helper for handler guards. If `state.is_restricted()`, returns the
/// `AgentError::Restricted` variant with a static message; otherwise
/// `Ok(())`. Hello-gated handlers call this at the very top so a
/// tampered or denied agent never reaches a Hello prompt or TPM op.
pub fn guard_restricted_mode(state: &crate::state::AppState) -> Result<(), AgentError> {
    if state.is_restricted() {
        Err(AgentError::Restricted(
            "self-integrity check failed or version deny-listed".to_string(),
        ))
    } else {
        Ok(())
    }
}

impl IntoResponse for AgentError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            AgentError::DeviceNotRegistered => (StatusCode::NOT_FOUND, "DEVICE_NOT_REGISTERED"),
            AgentError::HelloDeclined => (StatusCode::UNAUTHORIZED, "HELLO_DECLINED"),
            AgentError::HelloUnavailable(_) => (StatusCode::UNAUTHORIZED, "HELLO_UNAVAILABLE"),
            AgentError::BadRequest(_) => (StatusCode::BAD_REQUEST, "BAD_REQUEST"),
            AgentError::IdpRejected(_) => (StatusCode::BAD_GATEWAY, "IDP_REJECTED"),
            AgentError::TpmRequired => (StatusCode::BAD_GATEWAY, "TPM_REQUIRED"),
            AgentError::UakLost => (StatusCode::PRECONDITION_FAILED, "UAK_LOST"),
            AgentError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL"),
            AgentError::Conflict(_) => (StatusCode::CONFLICT, "CONFLICT"),
            AgentError::Restricted(_) => (StatusCode::SERVICE_UNAVAILABLE, "INTEGRITY_FAILED"),
        };

        // Log the full error server-side. Client only sees the code + short message.
        // Never include private key bytes, decrypted material, or signature bytes
        // in `self.to_string()` — error variants intentionally only carry safe fields.
        tracing::warn!(error = %self, http_status = %status.as_u16(), "Returning error response");

        let body = Json(json!({
            "error": code,
            "message": self.to_string(),
        }));
        (status, body).into_response()
    }
}
