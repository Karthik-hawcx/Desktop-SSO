// Localhost HTTPS server. Binds 127.0.0.1 only (NEVER 0.0.0.0 — see spec
// §4.4.1 + §8.2). CORS is locked to the demo app's two origins (§4.4.2).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::http::{HeaderName, HeaderValue, Method};
use axum::routing::{get, post};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use thiserror::Error;
use tower_http::cors::CorsLayer;
use tracing::info;

use crate::handlers;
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
}

const ALLOWED_ORIGINS: &[&str] = &["http://localhost:3000", "http://127.0.0.1:3000"];

pub async fn run(state: AppState) -> Result<(), ServerError> {
    let material = tls::load_or_generate()?;

    let rustls_config = RustlsConfig::from_pem(
        material.cert_pem.into_bytes(),
        material.key_pem.into_bytes(),
    )
    .await
    .map_err(ServerError::RustlsConfig)?;

    let cors = build_cors_layer();
    let port = state.config.agent_port;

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

    // Loopback bind only. Reject any change that would point at 0.0.0.0.
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    info!(bind = %addr, "Localhost HTTPS server starting");

    axum_server::bind_rustls(addr, rustls_config)
        .serve(app.into_make_service())
        .await?;

    Ok(())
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
