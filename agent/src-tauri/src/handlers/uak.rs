// Phase A.3 — UAK proxy endpoints. The SDK's CryptoStorage forwards UAK
// keypair lifecycle and X25519+HKDF derivation to the agent over loopback
// HTTPS. The UAK private bytes are persisted in DPAPI/TPM-wrapped storage
// and never returned to the SDK.
//
// Endpoints:
//   POST /v1/uak_create  — generate + persist; return public JWK
//   POST /v1/uak_lookup  — metadata only (does the record exist?)
//   POST /v1/uak_derive  — Hello-gated; X25519 ECDH + HKDF; return sk0+sk2+ss_bits
//   POST /v1/uak_delete  — remove record (no Hello — see spec §5.4)

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::error::AgentError;
use crate::state::AppState;
use crate::zka::X25519Jwk;

#[derive(Debug, Deserialize)]
pub struct CreateRequest {
    pub config_id: String,
    pub email: String,
    pub domain: String,
}

#[derive(Debug, Serialize)]
pub struct CreateResponse {
    pub public_jwk: X25519Jwk,
}

#[derive(Debug, Deserialize)]
pub struct LookupRequest {
    pub config_id: String,
    pub email: String,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LookupResponse {
    Found {
        exists: bool,
        public_jwk: X25519Jwk,
    },
    NotFound {
        exists: bool,
    },
}

#[derive(Debug, Deserialize)]
pub struct DeriveRequest {
    pub config_id: String,
    pub email: String,
    pub peer_public_jwk: X25519Jwk,
    pub salt0: String,
    pub salt1: String,
}

#[derive(Debug, Serialize)]
pub struct DeriveResponse {
    pub sk0: String,
    pub sk2: String,
    pub ss_bits: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteRequest {
    pub config_id: String,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct DeleteResponse {
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub async fn create_handler(
    State(_state): State<AppState>,
    Json(_req): Json<CreateRequest>,
) -> Result<Json<CreateResponse>, AgentError> {
    Err(AgentError::Internal("uak_create not implemented yet".into()))
}

pub async fn lookup_handler(
    State(_state): State<AppState>,
    Json(_req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, AgentError> {
    Err(AgentError::Internal("uak_lookup not implemented yet".into()))
}

pub async fn derive_handler(
    State(_state): State<AppState>,
    Json(_req): Json<DeriveRequest>,
) -> Result<Json<DeriveResponse>, AgentError> {
    Err(AgentError::Internal("uak_derive not implemented yet".into()))
}

pub async fn delete_handler(
    State(_state): State<AppState>,
    Json(_req): Json<DeleteRequest>,
) -> Result<Json<DeleteResponse>, AgentError> {
    Err(AgentError::Internal("uak_delete not implemented yet".into()))
}
