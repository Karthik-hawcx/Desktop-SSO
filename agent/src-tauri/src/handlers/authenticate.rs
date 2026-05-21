// POST /v1/authenticate — Hello-gated assertion signing.
//
// Flow per spec §4.4.3:
//   1. Look up local encrypted keypair by sha256(email). Missing → 404.
//   2. Decrypt the private key with DPAPI.
//   3. Trigger Hello with reason "Sign in to Hawcx as {email}".
//   4. Sign the challenge bytes with Ed25519.
//   5. POST the signed assertion to the Hawcx IDP.
//   6. Return 200 { status: "success", authorization_code }.
//
// Errors map per spec:
//   404 — DEVICE_NOT_REGISTERED
//   401 — user declined Hello / Hello unavailable
//   502 — IDP rejected the assertion
//   400 — malformed request body / unparseable challenge

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::biometric::{self, BiometricError};
use crate::crypto;
use crate::error::AgentError;
use crate::state::AppState;
use crate::wire::VerifyAssertionRequest;

#[derive(Debug, Deserialize)]
pub struct AuthenticateRequest {
    pub email: String,
    /// base64url-encoded challenge bytes from the Hawcx IDP.
    pub challenge: String,
    pub correlation_id: String,
    pub config_id: String,
}

#[derive(Debug, Serialize)]
pub struct AuthenticateResponse {
    status: &'static str,
    authorization_code: String,
}

pub async fn handler(
    State(state): State<AppState>,
    Json(req): Json<AuthenticateRequest>,
) -> Result<Json<AuthenticateResponse>, AgentError> {
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.correlation_id.trim().is_empty() {
        return Err(AgentError::BadRequest("correlation_id is required".into()));
    }

    tracing::info!(
        email_hash = %crate::redact_email(&req.email),
        correlation_id = %req.correlation_id,
        "Starting authenticate"
    );

    if !state.key_store.exists(&req.email) {
        tracing::info!(email_hash = %crate::redact_email(&req.email), "Device not registered for this email");
        return Err(AgentError::DeviceNotRegistered);
    }

    let signing_key = state
        .key_store
        .load(&req.email)
        .map_err(|e| AgentError::Internal(format!("key store load failure: {e}")))?;

    // Decode the challenge BEFORE Hello so a malformed challenge fails fast
    // without bothering the user with a prompt.
    let challenge_bytes = crypto::decode_challenge(&req.challenge)
        .map_err(|e| AgentError::BadRequest(format!("invalid challenge encoding: {e}")))?;

    let reason = format!("Sign in to Hawcx as {}", req.email);
    biometric::verify_user_presence(&reason)
        .await
        .map_err(map_hello)?;

    let signature = crypto::sign(&signing_key, &challenge_bytes);
    let signature_b64 = crypto::encode_signature(&signature);

    let idp_req = VerifyAssertionRequest {
        email: &req.email,
        challenge: &req.challenge,
        signature: &signature_b64,
        correlation_id: &req.correlation_id,
        config_id: &req.config_id,
    };

    let resp = state
        .idp
        .verify_assertion(&idp_req)
        .await
        .map_err(|e| AgentError::IdpRejected(e.to_string()))?;

    tracing::info!(
        email_hash = %crate::redact_email(&req.email),
        correlation_id = %req.correlation_id,
        "Authenticate complete"
    );
    Ok(Json(AuthenticateResponse {
        status: "success",
        authorization_code: resp.authorization_code,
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

    fn test_state() -> (AppState, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let key_store: Arc<dyn crate::storage::KeyStore> =
            Arc::new(DpapiKeyStore::at_dir(tmp.path().to_path_buf()).expect("store"));
        let mock = Arc::new(MockIdpClient::ok("auth-code-xyz", "device-1"));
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
                idp: mock,
                key_store,
                app_handle: Arc::new(std::sync::OnceLock::new()),
                integrity,
                restricted_mode,
                bearer_token: AppState::test_bearer_token(),
            },
            tmp,
        )
    }

    #[test]
    fn unenrolled_device_returns_404() {
        let req = AuthenticateRequest {
            email: "no-such-user@example.com".into(),
            challenge: "Y2hhbGxlbmdl".into(),
            correlation_id: "corr-1".into(),
            config_id: "k".into(),
        };
        let (state, _tmp) = test_state();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result =
            rt.block_on(async { handler(axum::extract::State(state), axum::Json(req)).await });
        assert!(matches!(result, Err(AgentError::DeviceNotRegistered)));
    }

    #[test]
    fn malformed_challenge_is_bad_request() {
        let req = AuthenticateRequest {
            email: "user@example.com".into(),
            challenge: "===this is not base64===".into(),
            correlation_id: "corr-1".into(),
            config_id: "k".into(),
        };
        let (state, _tmp) = test_state();
        // Pre-enroll so the challenge decode is the failing path (not the 404).
        state
            .key_store
            .generate_and_store("user@example.com")
            .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result =
            rt.block_on(async { handler(axum::extract::State(state), axum::Json(req)).await });
        assert!(matches!(result, Err(AgentError::BadRequest(_))));
    }
}
