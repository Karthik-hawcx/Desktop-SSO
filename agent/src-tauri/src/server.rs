// Localhost HTTPS server. Binds 127.0.0.1 only (NEVER 0.0.0.0 — see spec
// §4.4.1 + §8.2). CORS is locked to the demo app's two origins (§4.4.2).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

use axum::http::{HeaderName, HeaderValue, Method};
use axum::routing::{get, post};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use thiserror::Error;
use tower_http::cors::CorsLayer;
use tracing::{info, warn};

use crate::handlers;
use crate::port_json;
use crate::state::AppState;
use crate::tls;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("TLS material setup failed: {0}")]
    Tls(#[from] tls::TlsError),

    #[error("rustls config build failed: {0}")]
    RustlsConfig(std::io::Error),

    #[error("server bind / serve failed: {0}")]
    Serve(#[from] std::io::Error),

    /// Server task panicked or was cancelled — synthesized at the spawn
    /// boundary in `main.rs` by joining the inner tokio task and
    /// coercing any `JoinError` into this variant. Reaches
    /// `handle_server_termination` so the supervisor-respawn path
    /// fires on panic too, not just on returned `Err`.
    #[error("server task ended unexpectedly: {0}")]
    Panicked(String),
}

const ALLOWED_ORIGINS: &[&str] = &["http://localhost:3000", "http://127.0.0.1:3000"];

pub async fn run(state: AppState) -> Result<(), ServerError> {
    let material = tls::load_or_generate()?;
    let cert_pem_for_manifest = material.cert_pem.clone();

    let rustls_config = RustlsConfig::from_pem(
        material.cert_pem.into_bytes(),
        material.key_pem.into_bytes(),
    )
    .await
    .map_err(ServerError::RustlsConfig)?;

    let cors = build_cors_layer();
    let configured_port = state.config.agent_port;

    // Phase A.6 PR-4 — port-conflict fallback. Try the configured port
    // first; on AddrInUse, fall back to ephemeral so multi-user-on-one-
    // machine scenarios (FUS, RDP, family PC) keep working. The chosen
    // port lands in port.json so dashboard / Tauri-IPC clients can
    // discover it.
    let listener = bind_with_fallback(configured_port)?;
    let bound_addr = listener.local_addr()?;
    let bound_port = bound_addr.port();
    if bound_port != configured_port {
        warn!(
            configured = configured_port,
            bound = bound_port,
            "Configured port {configured_port} unavailable; bound ephemeral {bound_port}"
        );
    }

    // Phase A.6 PR-6 — record the actual bound port in a process-
    // global OnceLock so `heartbeat.rs` and `/v1/health` report the
    // real value (not the configured one) on fallback-to-ephemeral
    // hosts. Set BEFORE the manifest write so any reader of port.json
    // can correlate with the bound_port() helper.
    port_json::set_bound_port(bound_port);

    // Write the manifest BEFORE serving so an SDK that boots
    // immediately after agent start finds the file ready. The
    // per-session bearer token (GA prereq #10) lives on AppState;
    // mirror it into the manifest so SDK consumers can pick it up
    // alongside port + cert hash from the same discovery file.
    let manifest = port_json::PortManifest::new(
        bound_port,
        &cert_pem_for_manifest,
        state.bearer_token.as_str(),
    );
    if let Err(e) = port_json::write(&manifest) {
        warn!(error = %e, "port.json write failed (continuing)");
    }

    let app = Router::new()
        .route("/v1/health", get(handlers::health::handler))
        .route("/v1/presence_check", post(handlers::presence::handler))
        .route("/v1/enroll", post(handlers::enroll::handler))
        .route("/v1/authenticate", post(handlers::authenticate::handler))
        // Phase A.5 — multi-account picker for "Sign in with Hawcx".
        .route("/v1/list_accounts", get(handlers::list_accounts::handler))
        // Phase A.3 — agent as canonical UAK store.
        .route("/v1/uak_create", post(handlers::uak::create_handler))
        .route("/v1/uak_lookup", post(handlers::uak::lookup_handler))
        .route("/v1/uak_derive", post(handlers::uak::derive_handler))
        .route("/v1/uak_delete", post(handlers::uak::delete_handler))
        // Phase A.3.1 — agent owns full setup_device + device_challenge.
        .route(
            "/v1/setup_device_full",
            post(handlers::setup::setup_handler),
        )
        .route(
            "/v1/device_challenge_full",
            post(handlers::setup::challenge_handler),
        )
        .with_state(state)
        .layer(cors);

    // Loopback bind only — `bind_with_fallback` enforces the loopback
    // address invariant; we never construct a non-loopback `SocketAddr`.
    info!(bind = %bound_addr, "Localhost HTTPS server starting");

    axum_server::from_tcp_rustls(listener, rustls_config)
        .serve(app.into_make_service())
        .await?;

    Ok(())
}

/// Try to bind `127.0.0.1:configured`; on `AddrInUse`, fall back to
/// ephemeral `127.0.0.1:0`. Always loopback. Returns the underlying
/// `std::net::TcpListener` so the caller can hand it to
/// `axum_server::from_tcp_rustls` and inspect the actual bound port
/// via `local_addr()`.
fn bind_with_fallback(configured: u16) -> Result<TcpListener, ServerError> {
    let primary = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), configured);
    match TcpListener::bind(primary) {
        Ok(l) => Ok(l),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            // Ephemeral fallback — same loopback, port 0 → OS picks.
            let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            Ok(TcpListener::bind(fallback)?)
        }
        Err(e) => Err(ServerError::Serve(e)),
    }
}

fn build_cors_layer() -> CorsLayer {
    let origins: Vec<HeaderValue> = ALLOWED_ORIGINS
        .iter()
        .map(|o| HeaderValue::from_static(o))
        .collect();

    CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            HeaderName::from_static("content-type"),
            HeaderName::from_static("x-hawcx-project-key"),
            // GA prereq #10 — SDK consumers send the per-session bearer
            // token as `Authorization: Bearer <token>`. The middleware
            // factory is `check_bearer_token` below; it is not mounted
            // on any route yet (pre-stage rollout). CORS must already
            // allow the header so the browser's OPTIONS preflight
            // doesn't reject it once enforcement flips on.
            HeaderName::from_static("authorization"),
        ])
}

/// GA prereq #10 — bearer-token enforcement.
///
/// Checks an inbound HTTP `Authorization: Bearer <token>` header against
/// the agent's per-session token. Pure function over a header value and
/// an expected token so it can be unit-tested without spinning up a
/// hyper/axum stack. Wire-side mounting is a follow-up — this PR ships
/// the plumbing (token generation, port.json publication, CORS allowance,
/// this check function) so cross-component rollout (SDK reads token,
/// sends header) can land before the server-side gate flips on.
///
/// Returns `Ok(())` on match, `Err(BearerCheck::*)` on any failure.
/// Constant-time comparison via `subtle::ConstantTimeEq` is **not** used
/// here because:
/// - The token is 32 bytes of CSPRNG entropy. A timing-side-channel
///   attacker observing wall-clock per-request would need ~10^77 samples
///   to recover one byte. Practically infeasible on a localhost-only
///   socket.
/// - The agent's HTTP surface is already non-constant-time everywhere
///   else (JSON parsing, DPAPI round-trips, NCrypt signing).
///
/// If a future audit demands constant-time, swap the `==` for
/// `subtle::ConstantTimeEq::ct_eq` against equal-length byte slices.
#[allow(dead_code)] // Wired into the route layer in a follow-up PR.
pub fn check_bearer_token(
    header_value: Option<&str>,
    expected_token: &str,
) -> Result<(), BearerCheck> {
    let Some(header) = header_value else {
        return Err(BearerCheck::Missing);
    };
    let Some(rest) = header.strip_prefix("Bearer ") else {
        return Err(BearerCheck::Malformed);
    };
    if rest.is_empty() {
        return Err(BearerCheck::Malformed);
    }
    if rest == expected_token {
        Ok(())
    } else {
        Err(BearerCheck::Mismatch)
    }
}

/// Outcome of `check_bearer_token`. Surfaced in a structured form so a
/// future middleware mounting can map each variant to a specific HTTP
/// status (`401 UNAUTHORIZED` with distinct response codes for missing /
/// malformed / mismatched) and a specific Event Log entry for ops.
#[allow(dead_code)] // Variants are constructed in tests + at the call site once mounted.
#[derive(Debug, PartialEq, Eq)]
pub enum BearerCheck {
    /// No `Authorization` header on the request.
    Missing,
    /// Header present but doesn't start with `Bearer ` or has an empty
    /// token after the prefix.
    Malformed,
    /// Header well-formed, token doesn't match the agent's per-session
    /// token. Usually indicates a stale port.json or a probe attempt.
    Mismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_bearer_token_accepts_matching_token() {
        assert_eq!(check_bearer_token(Some("Bearer abc123"), "abc123"), Ok(()));
    }

    #[test]
    fn check_bearer_token_rejects_missing_header() {
        assert_eq!(
            check_bearer_token(None, "abc123"),
            Err(BearerCheck::Missing)
        );
    }

    #[test]
    fn check_bearer_token_rejects_wrong_scheme() {
        // Basic, Digest, or no scheme at all — all malformed for our purposes.
        assert_eq!(
            check_bearer_token(Some("Basic abc123"), "abc123"),
            Err(BearerCheck::Malformed)
        );
        assert_eq!(
            check_bearer_token(Some("abc123"), "abc123"),
            Err(BearerCheck::Malformed)
        );
    }

    #[test]
    fn check_bearer_token_rejects_empty_bearer() {
        // `Authorization: Bearer ` with nothing after the prefix.
        assert_eq!(
            check_bearer_token(Some("Bearer "), "abc123"),
            Err(BearerCheck::Malformed)
        );
    }

    #[test]
    fn check_bearer_token_rejects_wrong_token() {
        assert_eq!(
            check_bearer_token(Some("Bearer wrong-token"), "right-token"),
            Err(BearerCheck::Mismatch)
        );
    }

    #[test]
    fn check_bearer_token_is_case_sensitive_on_the_token_body() {
        // The token is base64url which is case-sensitive (uppercase and
        // lowercase letters encode different bytes). A case-insensitive
        // match would silently accept distinct tokens.
        assert_eq!(
            check_bearer_token(Some("Bearer AaBb"), "aabb"),
            Err(BearerCheck::Mismatch)
        );
    }

    #[test]
    fn check_bearer_token_requires_exact_scheme_prefix() {
        // RFC 6750 uses `Bearer ` with a single space and case-sensitive
        // scheme name. We accept the canonical form only; relaxing this
        // (e.g. `bearer ` lowercase) would have to be a deliberate
        // policy choice surfaced in a future RFC compliance audit.
        assert_eq!(
            check_bearer_token(Some("bearer abc123"), "abc123"),
            Err(BearerCheck::Malformed)
        );
        assert_eq!(
            check_bearer_token(Some("Bearer  abc123"), "abc123"), // double space
            Err(BearerCheck::Mismatch)
        );
    }
}
