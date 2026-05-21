// POST /v1/enroll — user-presence-gated device enrollment.
//
// Flow per spec §4.4.3:
//   1. Trigger Hello with reason "Enroll this device with Hawcx for {email}"
//   2. Generate a fresh Ed25519 keypair, encrypt with DPAPI, persist
//   3. POST public_key + enrollment_token to the Hawcx IDP
//   4. Return 200 { status: "enrolled", device_id } on success
//
// Errors map per spec:
//   401 — user declined Hello / Hello unavailable
//   502 — IDP rejected the registration
//   400 — malformed request body

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::biometric::{self, BiometricError};
use crate::crypto;
use crate::error::AgentError;
use crate::state::AppState;
use crate::wire::RegisterDeviceRequest;

#[derive(Debug, Deserialize)]
pub struct EnrollRequest {
    pub email: String,
    pub enrollment_token: String,
    pub config_id: String,
}

#[derive(Debug, Serialize)]
pub struct EnrollResponse {
    status: &'static str,
    device_id: String,
}

pub async fn handler(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, AgentError> {
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.enrollment_token.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "enrollment_token is required".into(),
        ));
    }

    tracing::info!(email_hash = %crate::redact_email(&req.email), "Starting enrollment");

    let reason = format!("Enroll this device with Hawcx for {}", req.email);
    biometric::verify_user_presence(&reason)
        .await
        .map_err(map_hello)?;

    let verifying_key = state
        .key_store
        .generate_and_store(&req.email)
        .map_err(|e| AgentError::Internal(format!("key store failure: {e}")))?;

    let public_key_b64 = crypto::encode_public_key(&verifying_key);
    let idp_req = RegisterDeviceRequest {
        email: &req.email,
        public_key: &public_key_b64,
        enrollment_token: &req.enrollment_token,
        config_id: &req.config_id,
    };

    let resp = state
        .idp
        .register_device(&idp_req)
        .await
        .map_err(|e| AgentError::IdpRejected(e.to_string()))?;

    tracing::info!(email_hash = %crate::redact_email(&req.email), device_id = %resp.device_id, "Enrollment complete");
    Ok(Json(EnrollResponse {
        status: "enrolled",
        device_id: resp.device_id,
    }))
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

    fn test_state() -> (AppState, tempfile::TempDir, Arc<MockIdpClient>) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let key_store: Arc<dyn crate::storage::KeyStore> =
            Arc::new(DpapiKeyStore::at_dir(tmp.path().to_path_buf()).expect("store"));
        let mock = Arc::new(MockIdpClient::ok("auth-code", "device-1"));
        let cfg = Arc::new(Config {
            base_url: url::Url::parse("https://test.example/").unwrap(),
            config_id: "test-config-id".into(),
            agent_port: 4443,
            dashboard_enabled: false,
        });
        let (integrity, restricted_mode) = AppState::test_integrity_pair();
        (
            AppState {
                config: cfg,
                idp: mock.clone(),
                key_store,
                app_handle: Arc::new(std::sync::OnceLock::new()),
                integrity,
                restricted_mode,
                bearer_token: AppState::test_bearer_token(),
            },
            tmp,
            mock,
        )
    }

    #[test]
    fn empty_email_is_bad_request() {
        let req = EnrollRequest {
            email: "".into(),
            enrollment_token: "tok".into(),
            config_id: "k".into(),
        };
        // Construct AppState only to satisfy the type; we never reach key store.
        let (state, _tmp, _mock) = test_state();
        // Run on a tiny tokio current_thread runtime.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result =
            rt.block_on(async { handler(axum::extract::State(state), axum::Json(req)).await });
        assert!(matches!(result, Err(AgentError::BadRequest(_))));
    }

    #[test]
    fn empty_enrollment_token_is_bad_request() {
        let req = EnrollRequest {
            email: "x@example.com".into(),
            enrollment_token: "".into(),
            config_id: "k".into(),
        };
        let (state, _tmp, _mock) = test_state();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result =
            rt.block_on(async { handler(axum::extract::State(state), axum::Json(req)).await });
        assert!(matches!(result, Err(AgentError::BadRequest(_))));
    }
}
