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
    // immediately after agent start finds the file ready.
    let manifest = port_json::PortManifest::new(bound_port, &cert_pem_for_manifest);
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
        ])
}
