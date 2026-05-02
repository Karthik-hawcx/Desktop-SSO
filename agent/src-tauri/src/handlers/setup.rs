// Phase A.3.1 — agent runs full setup_device + device_challenge in Rust.
// SDK fork's RemoteCryptoStorage forwards the setup_device prompt and
// device_challenge prompt to these handlers; the SDK's in-browser crypto
// path is bypassed entirely.

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::biometric::{self, BiometricError};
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
    State(state): State<AppState>,
    Json(req): Json<SetupRequest>,
) -> Result<Json<SetupResponse>, AgentError> {
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }

    tracing::info!(
        email = %req.email,
        config_id = %req.config_id,
        "Running A.3.1 setup_device"
    );

    let outcome = crate::zka::setup_device(
        &req.config_id,
        &req.email,
        &req.domain,
        &req.algorithm,
    )
    .map_err(|e| AgentError::Internal(format!("zka setup_device failed: {e}")))?;

    state
        .key_store
        .save_device_record(&req.config_id, &req.email, &outcome.record)
        .map_err(|e| AgentError::Internal(format!("uak persist failed: {e}")))?;

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event");
        }
    }

    Ok(Json(SetupResponse {
        keyset: outcome.keyset_b64,
        hindex: outcome.hindex_b64,
        sk2: outcome.sk2_b64,
    }))
}

pub async fn challenge_handler(
    State(_state): State<AppState>,
    Json(_req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AgentError> {
    Err(AgentError::Internal(
        "device_challenge_full not implemented yet".into(),
    ))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::idp_client::testing::MockIdpClient;
    use crate::storage::DpapiKeyStore;
    use std::sync::Arc;

    fn test_state() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let key_store: Arc<dyn crate::storage::KeyStore> =
            Arc::new(DpapiKeyStore::at_dir(tmp.path().to_path_buf()).expect("store"));
        let mock = Arc::new(MockIdpClient::ok("auth-code", "device-1"));
        let cfg = Arc::new(Config {
            base_url: url::Url::parse("https://test.example/").unwrap(),
            config_id: "test-config-id".into(),
            agent_port: 4443,
        });
        (
            AppState {
                config: cfg,
                idp: mock,
                key_store,
                app_handle: Arc::new(std::sync::OnceLock::new()),
            },
            tmp,
        )
    }

    #[tokio::test]
    async fn setup_handler_persists_record_and_returns_replay_tuple() {
        let (state, _tmp) = test_state();
        let req = SetupRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            domain: "example.com".into(),
            algorithm: crate::zka::ALGORITHM_X25519.into(),
        };
        let resp = setup_handler(State(state.clone()), Json(req))
            .await
            .expect("setup succeeds");

        assert!(!resp.0.keyset.is_empty());
        assert!(!resp.0.hindex.is_empty());
        assert!(!resp.0.sk2.is_empty());

        // Record persisted with the same tuple + a populated Ed25519 secret.
        let record = state
            .key_store
            .load_device_record("tenant-A", "alice@example.com")
            .expect("record persisted");
        assert_eq!(record.keyset_b64, resp.0.keyset);
        assert_eq!(record.hindex_b64, resp.0.hindex);
        assert_eq!(record.sk2_b64, resp.0.sk2);
        assert_ne!(record.ed25519_secret, [0u8; 32]);
        // UAK private bytes dropped.
        assert_eq!(record.uak_secret, [0u8; 32]);

        // read_replay_tuple returns the same triple without touching the
        // wrapped record.
        let tuple = state
            .key_store
            .read_replay_tuple("tenant-A", "alice@example.com");
        assert_eq!(
            tuple,
            Some((resp.0.keyset, resp.0.hindex, resp.0.sk2))
        );
    }
}
