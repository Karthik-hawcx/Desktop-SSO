// Hawcx IDP HTTP client + trait abstraction.
//
// Per spec §4.8: 5s connect / 10s total timeout, no retries. Endpoints:
//   POST {base}/v1/devices/register   — device registration
//   POST {base}/v1/auth/assertion     — assertion verification
// (Final paths/payloads pending §7 #1 — see wire.rs.)
//
// The `IdpClient` trait exists so handlers can be exercised against a
// `MockIdpClient` in tests without standing up wiremock servers.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use thiserror::Error;
use url::Url;

use crate::config::Config;
use crate::wire::{
    IdpErrorBody, RegisterDeviceRequest, RegisterDeviceResponse, VerifyAssertionRequest,
    VerifyAssertionResponse,
};

#[derive(Debug, Error)]
pub enum IdpError {
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("IDP returned {status}: {body}")]
    Rejected { status: u16, body: String },
    #[error("could not build request URL: {0}")]
    Url(String),
}

#[async_trait]
pub trait IdpClient: Send + Sync {
    async fn register_device(
        &self,
        req: &RegisterDeviceRequest<'_>,
    ) -> Result<RegisterDeviceResponse, IdpError>;

    async fn verify_assertion(
        &self,
        req: &VerifyAssertionRequest<'_>,
    ) -> Result<VerifyAssertionResponse, IdpError>;
}

pub struct HawcxIdpClient {
    base_url: Url,
    http: Client,
}

impl HawcxIdpClient {
    pub fn from_config(cfg: &Config) -> Result<Self, IdpError> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(IdpError::Transport)?;
        Ok(Self {
            base_url: cfg.base_url.clone(),
            http,
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, IdpError> {
        self.base_url
            .join(path)
            .map_err(|e| IdpError::Url(e.to_string()))
    }
}

// Header name carrying the Hawcx Config ID. Confirmed via @hawcx/oauth-client's
// public type definitions (HawcxOAuthConfig.configId comment: "X-Config-Id").
const CONFIG_ID_HEADER: &str = "X-Config-Id";

#[async_trait]
impl IdpClient for HawcxIdpClient {
    async fn register_device(
        &self,
        req: &RegisterDeviceRequest<'_>,
    ) -> Result<RegisterDeviceResponse, IdpError> {
        let url = self.endpoint("/v1/devices/register")?;
        let resp = self
            .http
            .post(url)
            .header(CONFIG_ID_HEADER, req.config_id)
            .json(req)
            .send()
            .await?;
        decode_response(resp).await
    }

    async fn verify_assertion(
        &self,
        req: &VerifyAssertionRequest<'_>,
    ) -> Result<VerifyAssertionResponse, IdpError> {
        let url = self.endpoint("/v1/auth/assertion")?;
        let resp = self
            .http
            .post(url)
            .header(CONFIG_ID_HEADER, req.config_id)
            .json(req)
            .send()
            .await?;
        decode_response(resp).await
    }
}

async fn decode_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, IdpError> {
    let status = resp.status();
    if !status.is_success() {
        let raw = resp.text().await.unwrap_or_default();
        // Try to surface a structured IDP error if present, otherwise pass
        // the raw body through.
        let body = match serde_json::from_str::<IdpErrorBody>(&raw) {
            Ok(parsed) => parsed.error.or(parsed.message).unwrap_or(raw),
            Err(_) => raw,
        };
        return Err(IdpError::Rejected {
            status: status.as_u16(),
            body,
        });
    }
    Ok(resp.json().await?)
}

/// Convenience: construct a boxed dyn IDP client for handler injection.
pub fn build(cfg: &Config) -> Result<Arc<dyn IdpClient>, IdpError> {
    Ok(Arc::new(HawcxIdpClient::from_config(cfg)?))
}

// ---- test helper --------------------------------------------------------

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::Mutex;

    /// In-memory stub used by handler tests. Captures the requests it receives
    /// so tests can assert on them.
    pub struct MockIdpClient {
        pub register_response: RegisterDeviceResponse,
        pub verify_response: VerifyAssertionResponse,
        pub last_register_email: Mutex<Option<String>>,
        pub last_verify_correlation: Mutex<Option<String>>,
    }

    impl MockIdpClient {
        pub fn ok(authorization_code: &str, device_id: &str) -> Self {
            Self {
                register_response: RegisterDeviceResponse {
                    device_id: device_id.to_string(),
                },
                verify_response: VerifyAssertionResponse {
                    authorization_code: authorization_code.to_string(),
                },
                last_register_email: Mutex::new(None),
                last_verify_correlation: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl IdpClient for MockIdpClient {
        async fn register_device(
            &self,
            req: &RegisterDeviceRequest<'_>,
        ) -> Result<RegisterDeviceResponse, IdpError> {
            *self.last_register_email.lock().unwrap() = Some(req.email.to_string());
            Ok(self.register_response.clone())
        }

        async fn verify_assertion(
            &self,
            req: &VerifyAssertionRequest<'_>,
        ) -> Result<VerifyAssertionResponse, IdpError> {
            *self.last_verify_correlation.lock().unwrap() = Some(req.correlation_id.to_string());
            Ok(self.verify_response.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn config_for(base_url: &str) -> Config {
        Config {
            base_url: Url::parse(base_url).unwrap(),
            config_id: "test-config-id".into(),
            agent_port: 4443,
            dashboard_enabled: false,
        }
    }

    #[tokio::test]
    async fn register_device_posts_to_v1_devices_register() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/devices/register"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_id": "device-abc",
            })))
            .mount(&server)
            .await;

        let client = HawcxIdpClient::from_config(&config_for(&server.uri())).unwrap();
        let req = RegisterDeviceRequest {
            email: "test@example.com",
            public_key: "pk",
            enrollment_token: "token",
            config_id: "test-key",
        };
        let resp = client.register_device(&req).await.expect("register");
        assert_eq!(resp.device_id, "device-abc");
    }

    #[tokio::test]
    async fn verify_assertion_returns_authorization_code() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/assertion"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "authorization_code": "auth-code-xyz",
            })))
            .mount(&server)
            .await;

        let client = HawcxIdpClient::from_config(&config_for(&server.uri())).unwrap();
        let req = VerifyAssertionRequest {
            email: "test@example.com",
            challenge: "Y2hhbGxlbmdl",
            signature: "c2lnbmF0dXJl",
            correlation_id: "corr-1",
            config_id: "test-key",
        };
        let resp = client.verify_assertion(&req).await.expect("verify");
        assert_eq!(resp.authorization_code, "auth-code-xyz");
    }

    #[tokio::test]
    async fn idp_500_surfaces_as_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/assertion"))
            .respond_with(ResponseTemplate::new(503).set_body_string("upstream busy"))
            .mount(&server)
            .await;

        let client = HawcxIdpClient::from_config(&config_for(&server.uri())).unwrap();
        let req = VerifyAssertionRequest {
            email: "x@x.com",
            challenge: "Y2g",
            signature: "c2c",
            correlation_id: "c",
            config_id: "k",
        };
        let err = client.verify_assertion(&req).await.unwrap_err();
        match err {
            IdpError::Rejected { status, .. } => assert_eq!(status, 503),
            other => panic!("expected Rejected, got {other:?}"),
        }
    }
}
