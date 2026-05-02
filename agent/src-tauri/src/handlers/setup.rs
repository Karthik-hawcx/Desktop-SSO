// Phase A.3.1 — agent runs full setup_device + device_challenge in Rust.
// SDK fork's RemoteCryptoStorage forwards the setup_device prompt and
// device_challenge prompt to these handlers; the SDK's in-browser crypto
// path is bypassed entirely.

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::error::AgentError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct SetupRequest {
    pub config_id: String,
    pub email: String,
    pub domain: String,
    pub algorithm: String,
}

#[derive(Debug, Serialize)]
pub struct SetupResponse {
    pub keyset: String,
    pub hindex: String,
    pub sk2: String,
}

#[derive(Debug, Deserialize)]
pub struct ChallengeRequest {
    pub config_id: String,
    pub email: String,
    pub challenge: String,
    pub domain: String,
}

#[derive(Debug, Serialize)]
pub struct ChallengeResponse {
    pub signature: String,
    pub mapp: String,
}

pub async fn setup_handler(
    State(_state): State<AppState>,
    Json(_req): Json<SetupRequest>,
) -> Result<Json<SetupResponse>, AgentError> {
    Err(AgentError::Internal(
        "setup_device_full not implemented yet".into(),
    ))
}

pub async fn challenge_handler(
    State(_state): State<AppState>,
    Json(_req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AgentError> {
    Err(AgentError::Internal(
        "device_challenge_full not implemented yet".into(),
    ))
}
