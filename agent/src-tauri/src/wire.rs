// Wire types for the Hawcx IDP HTTP API.
//
// IMPORTANT: the exact request/response shapes are pending §7 #1 confirmation
// from SK at kickoff. The fields here capture the spec's described semantics
// and the agent's needs (email, public_key, signature, correlation_id, etc.).
// Once SK confirms the real schema, this is the *only* file that should
// change — IdpClient and the handlers code against these types and won't
// need to be rewritten.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
pub struct RegisterDeviceRequest<'a> {
    pub email: &'a str,
    /// base64url-encoded 32-byte Ed25519 public key
    pub public_key: &'a str,
    /// Token returned by the existing email-OTP enrollment flow.
    pub enrollment_token: &'a str,
    pub config_id: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterDeviceResponse {
    /// Identifier the IDP assigns to the freshly enrolled device. Returned
    /// to the caller for diagnostics.
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyAssertionRequest<'a> {
    pub email: &'a str,
    /// The challenge bytes the IDP issued, returned verbatim (base64url).
    pub challenge: &'a str,
    /// base64url-encoded 64-byte Ed25519 signature over the raw challenge bytes.
    pub signature: &'a str,
    pub correlation_id: &'a str,
    pub config_id: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifyAssertionResponse {
    /// OAuth authorization code that the demo backend will hand to
    /// `oauth.exchangeCode` (`@hawcx/oauth-client`).
    pub authorization_code: String,
}

/// Generic error payload IDP rejections may carry. Field names match the
/// agent's own error envelope so callers can pass them through unchanged.
#[derive(Debug, Clone, Deserialize)]
pub struct IdpErrorBody {
    pub error: Option<String>,
    pub message: Option<String>,
}
