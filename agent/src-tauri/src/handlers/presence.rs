// POST /v1/presence_check — Option-B presence gate.
//
// Fires Windows Hello and reports the outcome. No keystore touch, no IDP
// call. Used by the SDK wrapper to gate the existing @hawcx/core auth flow
// on a fresh biometric confirmation. The full ZKA replacement still goes
// through /v1/enroll and /v1/authenticate (keystore + IDP) — those remain
// for the eventual full Rust replacement of the Web SDK.
//
// Errors map per spec:
//   401 — user declined Hello / Hello unavailable
//   400 — malformed request body

use axum::Json;
use serde::{Deserialize, Serialize};

use crate::biometric::{self, BiometricError};
use crate::error::AgentError;

#[derive(Debug, Deserialize)]
pub struct PresenceRequest {
    /// What to display in the Hello prompt. Falls back to a generic
    /// reason if the caller doesn't supply one.
    pub reason: Option<String>,
    /// Optional account context. When both `config_id` and `email` are
    /// present, the presence cache is scoped to this `(config_id, email)`
    /// pair — verifying as alice does not satisfy a subsequent
    /// verification as bob. When either is missing, the call falls back
    /// to the universal cache key.
    #[serde(default)]
    pub config_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PresenceResponse {
    status: &'static str,
}

pub async fn handler(
    Json(req): Json<PresenceRequest>,
) -> Result<Json<PresenceResponse>, AgentError> {
    let reason = req
        .reason
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Confirm presence to continue signing in with Hawcx");

    let account = match (req.config_id.as_deref(), req.email.as_deref()) {
        (Some(cfg), Some(email)) if !cfg.trim().is_empty() && !email.trim().is_empty() => {
            Some((cfg, email))
        }
        _ => None,
    };

    tracing::info!(
        reason = %reason,
        scope = if account.is_some() { "per-account" } else { "universal" },
        "Starting presence check"
    );

    let outcome = match account {
        Some((cfg, email)) => biometric::verify_user_presence_for(cfg, email, reason).await,
        None => biometric::verify_user_presence(reason).await,
    };

    outcome.map_err(map_hello)?;

    tracing::info!("Presence check verified");
    Ok(Json(PresenceResponse { status: "verified" }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}
