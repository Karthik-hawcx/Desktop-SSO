// GET /v1/health — liveness probe used by the SDK wrapper to detect agent
// presence. Always returns 200 with a small JSON document. See spec §4.4.3.

use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::integrity::IntegrityStatus;
use crate::state::AppState;

#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
    version: &'static str,
    /// Loopback bind, e.g. `127.0.0.1:4443`. Reflects the active
    /// `HAWCX_AGENT_PORT` so the dashboard's Status tab top-bar shows
    /// the real port instead of a hardcoded literal. Always
    /// `127.0.0.1:<port>` — the agent only ever binds loopback.
    bind: String,
    supported_methods: Vec<&'static str>,
    /// Phase A.4 — true when this host has a usable TPM 2.0 + Microsoft
    /// Platform Crypto Provider (i.e. `RealBackend::new()` succeeded at
    /// startup). A.4 is the only enrollment path, so this field also
    /// indicates "is the A.4 path active". On TPM-less boxes the agent
    /// returns 502 TPM_REQUIRED from /v1/setup_device_full.
    tpm_available: bool,
    /// Static profile/algorithm attestation surfaced for the demo's
    /// "three preconditions" panel and the §12 algorithm-constants strip.
    /// These values are properties of the *code*, not of the running host
    /// — equivalent to a build-time manifest. Safe to expose; they tell
    /// an evaluator which Hawcx_v1_Windows_Agent_Profile we implement
    /// without revealing any per-session state.
    preconditions: Preconditions,
    /// Phase A.6 PR-2 — outcome of the self-integrity check at startup.
    /// Surfaces whether the agent has degraded into restricted mode
    /// (Hello-gated handlers refusing with `503 INTEGRITY_FAILED`) and
    /// why. SIEM dashboards can split fleets by `integrity.status`.
    integrity: IntegrityStatus,
    /// Phase A.6 PR-2 — true if the agent is currently refusing
    /// Hello-gated requests because the integrity check failed OR a
    /// kill-switch advisory matched. Convenience boolean over
    /// `integrity` so dashboards don't need to switch on the variant.
    restricted: bool,
}

#[derive(Serialize)]
pub struct Preconditions {
    /// Whether a Hello presence verification is recent enough that a
    /// signature against the TPM-resident UAK could complete *now* without
    /// a fresh prompt. `None` when no Hello has been observed since startup
    /// or the last cache clear. See `biometric.rs::last_presence_seconds`.
    /// Field is the age in seconds; `null` means "no recent Hello".
    last_hello_age_seconds: Option<u64>,
    /// Crypto profile constants. Static; mirrors §12 of
    /// `docs/SECURITY-ARCHITECTURE.md`.
    profile: Profile,
    /// Per-host TPM/KSP details. `provider`/`export_policy` are present
    /// only when a real backend is installed (TPM-less hosts get nulls).
    tpm: Tpm,
}

#[derive(Serialize)]
pub struct Profile {
    /// Hawcx Windows Agent Profile version we implement. Bump when the
    /// algorithm choices below change in a wire-incompatible way.
    profile: &'static str,
    kdf: &'static str,
    wrap: &'static str,
    sig: &'static str,
    kex: &'static str,
    dfp_version: &'static str,
    split: &'static str,
}

#[derive(Serialize)]
pub struct Tpm {
    available: bool,
    /// NCrypt KSP name when `available` is true. Static — we only ever
    /// open keys via `MS_PLATFORM_CRYPTO_PROVIDER`.
    provider: Option<&'static str>,
    /// `NCRYPT_EXPORT_POLICY_PROPERTY` set on every UAK at create time.
    /// Static `0` — non-extractable. The field is `null` on TPM-less hosts
    /// because no key is ever created there.
    export_policy: Option<u32>,
    /// True only when both `available` is true AND a recent Hello sits in
    /// the presence cache. The single boolean a UI can colour-code green
    /// to mean "all three preconditions are satisfied right now".
    ready_to_sign: bool,
}

/// Construct the agent's health response. Shared by the HTTP handler
/// (`GET /v1/health`) and the dashboard IPC command
/// (`dashboard_health`). Pure read; no I/O beyond presence-cache lookup.
pub fn build_response(state: &AppState) -> HealthResponse {
    let tpm_available = crate::ncrypt::is_available();
    let last_hello_age_seconds = crate::biometric::last_presence_seconds();
    let ready_to_sign = tpm_available && last_hello_age_seconds.is_some();

    // Phase A.6 PR-6 — same fallback-aware lookup as heartbeat: prefer
    // the actual bound port over the configured port. Multi-user / FUS
    // hosts that fell back to ephemeral get the real value here.
    let bind_port = crate::port_json::bound_port().unwrap_or(state.config.agent_port);

    HealthResponse {
        status: "ready",
        version: env!("CARGO_PKG_VERSION"),
        bind: format!("127.0.0.1:{bind_port}"),
        supported_methods: vec![
            "presence_check",
            "authenticate",
            "enroll",
            "list_accounts",
            "uak_create",
            "uak_lookup",
            "uak_derive",
            "uak_delete",
            "setup_device_full",
            "device_challenge_full",
        ],
        tpm_available,
        preconditions: Preconditions {
            last_hello_age_seconds,
            profile: Profile {
                profile: "Hawcx_v1_Windows_Agent_Profile",
                kdf: "HKDF-SHA256",
                wrap: "AES-GCM-256",
                sig: "Ed25519",
                kex: "X25519",
                dfp_version: "v@1",
                split: "2-of-2 XOR",
            },
            tpm: Tpm {
                available: tpm_available,
                provider: tpm_available.then_some("MS_PLATFORM_CRYPTO_PROVIDER"),
                export_policy: tpm_available.then_some(0),
                ready_to_sign,
            },
        },
        integrity: (*state.integrity).clone(),
        restricted: state.is_restricted(),
    }
}

pub async fn handler(
    State(state): State<AppState>,
) -> (axum::http::StatusCode, Json<HealthResponse>) {
    let response = build_response(&state);
    // When the agent is in restricted mode every Hello-gated handler
    // returns 503 INTEGRITY_FAILED. Previously /v1/health returned 200
    // unconditionally, lulling SDK / probe / on-call into false-positive
    // green while every downstream call returned 503. Mirror the
    // restricted-mode bit into the HTTP status so a single probe surface
    // tells the truth; the full JSON body is still returned so
    // observability can read `integrity` for the specific reason.
    let status = if response.restricted {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    } else {
        axum::http::StatusCode::OK
    };
    (status, Json(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::idp_client::testing::MockIdpClient;
    use crate::integrity::IntegrityStatus;
    use crate::storage::DpapiKeyStore;
    use axum::extract::State;
    use axum::response::IntoResponse;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    fn test_state(restricted: bool) -> (AppState, tempfile::TempDir) {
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
        let integrity = Arc::new(IntegrityStatus::Verified { thumbprint: None });
        (
            AppState {
                config: cfg,
                idp: mock,
                key_store,
                app_handle: Arc::new(std::sync::OnceLock::new()),
                integrity,
                restricted_mode: Arc::new(AtomicBool::new(restricted)),
                bearer_token: AppState::test_bearer_token(),
            },
            tmp,
        )
    }

    #[tokio::test]
    async fn health_returns_200_when_not_restricted() {
        let (state, _tmp) = test_state(false);
        let response = handler(State(state)).await.into_response();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn health_returns_503_when_restricted() {
        let (state, _tmp) = test_state(true);
        let response = handler(State(state)).await.into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
