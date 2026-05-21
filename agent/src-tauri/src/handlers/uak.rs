// Phase A.3 — UAK proxy endpoints. The SDK's CryptoStorage forwards UAK
// keypair lifecycle and X25519+HKDF derivation to the agent over loopback
// HTTPS. The UAK private bytes are persisted in DPAPI/TPM-wrapped storage
// and never returned to the SDK.
//
// Endpoints:
//   POST /v1/uak_create  — generate + persist; return public JWK. 409 CONFLICT
//                          on a second create for an existing (config_id, email)
//                          rather than silent overwrite (IVV #6 idempotency gate).
//   POST /v1/uak_lookup  — Hello-gated on the A.3.1 fast path (IVV #1). The
//                          per-account presence cache (default 60s) keeps
//                          back-to-back picker → fail → picker flows
//                          friction-free. Returns the (keyset, hindex, sk2)
//                          replay tuple to authenticated callers.
//   POST /v1/uak_derive  — Hello-gated; X25519 ECDH + HKDF; return sk0+sk2+ss_bits
//   POST /v1/uak_delete  — remove record (no Hello — see spec §5.4)
//
// All four handlers refuse with 503 INTEGRITY_FAILED via
// `crate::error::guard_restricted_mode` when the agent's self-integrity
// check has failed or a kill-switch advisory has matched.

use axum::extract::State;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tauri::Emitter;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::biometric::{self, BiometricError};
use crate::error::AgentError;
use crate::state::AppState;
use crate::zka::{
    derive_sk0_sk2, x25519_public_from_jwk, x25519_public_to_jwk, DeviceRecord, X25519Jwk,
    ALGORITHM_ED25519,
};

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
        #[serde(skip_serializing_if = "Option::is_none")]
        public_jwk: Option<X25519Jwk>,
        /// Phase A.3.1 IDP-replay tuple. Empty for pre-A.3.1 records;
        /// populated when the agent owns the full setup_device flow.
        #[serde(skip_serializing_if = "Option::is_none")]
        keyset: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hindex: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sk2: Option<String>,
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
    State(state): State<AppState>,
    Json(req): Json<CreateRequest>,
) -> Result<Json<CreateResponse>, AgentError> {
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }

    // Idempotency gate. /v1/uak_create races trivially when two browser
    // tabs load the demo in parallel or when an SDK retries a late
    // response. The IDP holds the public key from the *first* successful
    // create; silently overwriting the private key here desyncs the agent
    // from the IDP and silently bricks the account. Existence is probed
    // without firing Hello — only the .dev file presence is checked.
    // Callers that genuinely want to re-enroll must call /v1/uak_delete
    // first.
    if state
        .key_store
        .has_device_record(&req.config_id, &req.email)
    {
        return Err(AgentError::Conflict(
            "uak already exists for this (config_id, email); delete first to re-enroll".into(),
        ));
    }

    tracing::info!(
        email_hash = %crate::redact_email(&req.email),
        config_id = %req.config_id,
        "Creating UAK record"
    );

    // Fresh X25519 keypair. Ed25519 fields stay zero — the SDK still owns
    // signing-key derivation post-A.3 (see spec §3 "Agent record ↔ UAK").
    let uak_secret = X25519Secret::random_from_rng(OsRng);
    let uak_public = X25519Public::from(&uak_secret);
    let public_bytes = uak_public.to_bytes();

    // The agent's DeviceRecord doesn't carry domain — it's keyed on
    // (config_id, email) and the SDK can re-supply domain at derive time.
    // We accept domain in the request for symmetry with the SDK's
    // setup_device flow but don't persist it.
    let _ = &req.domain;
    let record = DeviceRecord {
        schema_version: DeviceRecord::SUPPORTED_SCHEMA_VERSION,
        config_id: req.config_id.clone(),
        email: req.email.clone(),
        algorithm_type: ALGORITHM_ED25519.into(),
        salt0: [0u8; 32],
        tpm_key_handle_name: String::new(),
        uak_secret: uak_secret.to_bytes(),
        peer_public: Vec::new(),
        combinedprs: Vec::new(),
        iv0: [0u8; 12],
        ed25519_secret: [0u8; 32],
        keyset_b64: String::new(),
        hindex_b64: String::new(),
        sk2_b64: String::new(),
        enrolled_at_ms: chrono_now_ms(),
        expires_at_ms: 0,
    };

    // spawn_blocking around save_device_record — TpmKeyStore fires
    // Windows Hello synchronously via wrap_blocking_for_storage, which
    // parks the calling thread for the full user-interaction window
    // (5-30s typical). Without spawn_blocking, two concurrent stalled
    // prompts on the default multi-thread tokio runtime starve the
    // workers serving /v1/health, the heartbeat loop, and every other
    // HTTP path. spawn_blocking moves the work to the dedicated blocking
    // pool (tokio default: 512 threads) so the async runtime keeps
    // responding to other requests while Hello waits on the user.
    let key_store = state.key_store.clone();
    let cfg = req.config_id.clone();
    let em = req.email.clone();
    let rec = record;
    tokio::task::spawn_blocking(move || key_store.save_device_record(&cfg, &em, &rec))
        .await
        .map_err(|e| AgentError::Internal(format!("save_device_record join error: {e}")))?
        .map_err(|e| AgentError::Internal(format!("uak persist failed: {e}")))?;

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit device-enrolled event");
        }
    }

    Ok(Json(CreateResponse {
        public_jwk: x25519_public_to_jwk(&public_bytes),
    }))
}

fn chrono_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub async fn lookup_handler(
    State(state): State<AppState>,
    Json(req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, AgentError> {
    // Restricted-mode guard. Lookup became Hello-gated when PR #39 closed
    // IVV #1 (replay-tuple exfiltration without Hello); a Hello-gated path
    // must also refuse before reaching either Hello or a TPM op when the
    // agent's integrity is in question, matching create_handler /
    // derive_handler / delete_handler. Without this, a presence-cache hit
    // in restricted mode would release the (keyset, hindex, sk2) tuple
    // with 200 OK while every other Hello-gated handler returns 503
    // INTEGRITY_FAILED — a gap in the restricted-mode contract.
    crate::error::guard_restricted_mode(&state)?;

    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    // Phase A.3.1 fast path: probe-then-gate-then-read. The cheap
    // `has_replay_tuple` (TpmKeyStore: Path::is_file on the .meta sidecar;
    // no parse, no decrypt) tells us whether an A.3.1 record exists for
    // this account. If it does, fire Hello BEFORE the actual `.meta`
    // contents are read off disk, so an unauthenticated sibling process
    // cannot harvest replay material simply by knowing an email address.
    // The presence cache (default per-account, 60s TTL) keeps the
    // back-to-back picker click → fail → click flows friction-free. Race
    // window: if the record is deleted between probe and read,
    // `read_replay_tuple` returns None and we fall through to the legacy
    // path — same outcome the caller would see if the delete had landed
    // a single microsecond earlier.
    if state.key_store.has_replay_tuple(&req.config_id, &req.email) {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
        if let Some((keyset, hindex, sk2)) = state
            .key_store
            .read_replay_tuple(&req.config_id, &req.email)
        {
            return Ok(Json(LookupResponse::Found {
                exists: true,
                public_jwk: None,
                keyset: Some(keyset),
                hindex: Some(hindex),
                sk2: Some(sk2),
            }));
        }
    }

    // Legacy / A.3 path: unwrap the DeviceRecord (fires Hello on
    // TpmKeyStore). spawn_blocking — see create_handler for the
    // runtime-starvation rationale.
    let key_store = state.key_store.clone();
    let cfg = req.config_id.clone();
    let em = req.email.clone();
    let load_result = tokio::task::spawn_blocking(move || key_store.load_device_record(&cfg, &em))
        .await
        .map_err(|e| AgentError::Internal(format!("load_device_record join error: {e}")))?;
    match load_result {
        Ok(record) => {
            let public_x25519 = X25519Public::from(&X25519Secret::from(record.uak_secret));
            let jwk = x25519_public_to_jwk(&public_x25519.to_bytes());
            Ok(Json(LookupResponse::Found {
                exists: true,
                public_jwk: Some(jwk),
                keyset: None,
                hindex: None,
                sk2: None,
            }))
        }
        Err(_) => Ok(Json(LookupResponse::NotFound { exists: false })),
    }
}

pub async fn derive_handler(
    State(state): State<AppState>,
    Json(req): Json<DeriveRequest>,
) -> Result<Json<DeriveResponse>, AgentError> {
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    let salt0 = URL_SAFE_NO_PAD
        .decode(&req.salt0)
        .map_err(|e| AgentError::BadRequest(format!("salt0 base64url decode: {e}")))?;
    let salt1 = URL_SAFE_NO_PAD
        .decode(&req.salt1)
        .map_err(|e| AgentError::BadRequest(format!("salt1 base64url decode: {e}")))?;

    let peer_public = x25519_public_from_jwk(&req.peer_public_jwk)
        .map_err(|e| AgentError::BadRequest(format!("peer_public_jwk: {e}")))?;

    // TpmKeyStore::load_device_record fires Hello cryptographically. For
    // DPAPI fallback (non-TPM machines) run an explicit presence gate.
    let hello_was_implicit = state.key_store.is_hello_gated();
    if !hello_was_implicit {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    // spawn_blocking — load_device_record fires Hello on TpmKeyStore;
    // see create_handler for the runtime-starvation rationale.
    let key_store = state.key_store.clone();
    let cfg = req.config_id.clone();
    let em = req.email.clone();
    let record = tokio::task::spawn_blocking(move || key_store.load_device_record(&cfg, &em))
        .await
        .map_err(|e| AgentError::Internal(format!("load_device_record join error: {e}")))?
        .map_err(|e| AgentError::Internal(format!("uak load failed: {e}")))?;

    // Record load succeeded ⇒ if TpmKeyStore was in use, Hello fired during
    // wrap-key derivation. Update the presence cache so /v1/health reflects
    // it; see biometric::note_presence_for for the rationale.
    if hello_was_implicit {
        biometric::note_presence_for(&req.config_id, &req.email);
    }

    let (sk0, sk2, ss_bits) = derive_sk0_sk2(&record.uak_secret, &peer_public, &salt0, &salt1)
        .map_err(|e| AgentError::Internal(format!("derive failed: {e}")))?;

    Ok(Json(DeriveResponse {
        sk0: URL_SAFE_NO_PAD.encode(sk0),
        sk2: URL_SAFE_NO_PAD.encode(sk2),
        ss_bits: URL_SAFE_NO_PAD.encode(ss_bits),
    }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}

pub async fn delete_handler(
    State(state): State<AppState>,
    Json(req): Json<DeleteRequest>,
) -> Result<Json<DeleteResponse>, AgentError> {
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    // Pre-check existence via the no-Hello probe. Pre-IVV-medium this
    // path used `load_device_record`, which on `TpmKeyStore` fires
    // Hello via `tpm::unwrap_blocking_for_storage` — a surprise prompt
    // on the user's "Forget device" click that the IVV audit flagged
    // as a MEDIUM. `has_device_record` is a pure `Path::is_file()`
    // probe (no I/O beyond `stat`) and `read_tpm_key_handle_name`
    // reads the plaintext `.meta` sidecar on `TpmKeyStore` (also no
    // Hello). Net: forgetting an account now never fires a biometric
    // prompt.
    if !state
        .key_store
        .has_device_record(&req.config_id, &req.email)
    {
        return Ok(Json(DeleteResponse {
            deleted: false,
            reason: Some("not_found".into()),
        }));
    }
    // `read_tpm_key_handle_name` returns `None` for A.3.1 records
    // (empty `tpm_key_handle_name` field) and for non-existent
    // records. We've already proven existence above via
    // `has_device_record`, so `None` here unambiguously means "this
    // is an A.3.1 record with no NCrypt-resident UAK to wipe."
    let tpm_name = state
        .key_store
        .read_tpm_key_handle_name(&req.config_id, &req.email)
        .unwrap_or_default();

    // spawn_blocking — file I/O is fast, but consistent with the rest
    // of the handler and matches how delete_tpm_key (NCrypt) is wrapped
    // immediately below.
    let key_store = state.key_store.clone();
    let cfg = req.config_id.clone();
    let em = req.email.clone();
    tokio::task::spawn_blocking(move || key_store.delete_device_record(&cfg, &em))
        .await
        .map_err(|e| AgentError::Internal(format!("delete_device_record join error: {e}")))?
        .map_err(|e| AgentError::Internal(format!("uak delete failed: {e}")))?;

    if !tpm_name.is_empty() {
        // spawn_blocking — delete_tpm_key is an NCrypt FFI call that
        // can briefly block on a TPM round-trip; keep the runtime
        // responsive.
        let key_store = state.key_store.clone();
        let name = tpm_name.clone();
        let result = tokio::task::spawn_blocking(move || key_store.delete_tpm_key(&name))
            .await
            .map_err(|e| AgentError::Internal(format!("delete_tpm_key join error: {e}")))?;
        if let Err(e) = result {
            // Don't propagate: the on-disk record is already gone. Log and
            // continue so the user's "Forget" action completes even if the
            // TPM key delete failed (TPM may be locked or unavailable).
            tracing::warn!(
                error = %e,
                name = %tpm_name,
                "delete_tpm_key failed; on-disk record gone but TPM key may remain"
            );
        }
    }

    if let Some(handle) = state.app_handle.get() {
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(
                error = %e,
                "Failed to emit device-enrolled event after delete"
            );
        }
    }

    Ok(Json(DeleteResponse {
        deleted: true,
        reason: None,
    }))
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
            },
            tmp,
        )
    }

    #[tokio::test]
    async fn delete_removes_record() {
        let (state, _tmp) = test_state();
        let _ = create_handler(
            State(state.clone()),
            Json(CreateRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
            }),
        )
        .await
        .unwrap();
        let resp = delete_handler(
            State(state.clone()),
            Json(DeleteRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .expect("delete");
        assert!(resp.0.deleted);
        let lookup = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .unwrap();
        match lookup.0 {
            LookupResponse::NotFound { .. } => {}
            LookupResponse::Found { .. } => panic!("record should be gone"),
        }
    }

    #[tokio::test]
    async fn delete_unknown_email_reports_not_found() {
        let (state, _tmp) = test_state();
        let resp = delete_handler(
            State(state),
            Json(DeleteRequest {
                config_id: "tenant-A".into(),
                email: "ghost@example.com".into(),
            }),
        )
        .await
        .expect("delete");
        assert!(!resp.0.deleted);
        assert_eq!(resp.0.reason.as_deref(), Some("not_found"));
    }

    #[tokio::test]
    #[ignore = "derive_handler invokes biometric::verify_user_presence_for which needs Windows Hello hardware; CI runners don't have it. Run locally on a Hello-equipped box with `cargo test -- --ignored derive_matches_webcrypto_reference`."]
    async fn derive_matches_webcrypto_reference() {
        // Loads tests/fixtures/uak_derive_reference.json and asserts the
        // agent's derive_handler produces byte-identical sk0/sk2/ss_bits.
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/uak_derive_reference.json"
        ))
        .expect("fixture parse");

        let uak_private = hex::decode(fixture["uak_private_hex"].as_str().unwrap()).unwrap();
        let peer_public = hex::decode(fixture["peer_public_hex"].as_str().unwrap()).unwrap();
        let salt0 = hex::decode(fixture["salt0_hex"].as_str().unwrap()).unwrap();
        let salt1 = hex::decode(fixture["salt1_hex"].as_str().unwrap()).unwrap();
        let expected_sk0 = hex::decode(fixture["sk0_hex"].as_str().unwrap()).unwrap();
        let expected_sk2 = hex::decode(fixture["sk2_hex"].as_str().unwrap()).unwrap();
        let expected_ss = hex::decode(fixture["ss_bits_hex"].as_str().unwrap()).unwrap();

        let (state, _tmp) = test_state();
        let mut uak_arr = [0u8; 32];
        uak_arr.copy_from_slice(&uak_private);
        let record = crate::zka::DeviceRecord {
            schema_version: crate::zka::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: uak_arr,
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [0u8; 32],
            keyset_b64: String::new(),
            hindex_b64: String::new(),
            sk2_b64: String::new(),
            enrolled_at_ms: 0,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-A", "alice@example.com", &record)
            .unwrap();

        let mut peer_arr = [0u8; 32];
        peer_arr.copy_from_slice(&peer_public);
        let req = DeriveRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            peer_public_jwk: crate::zka::x25519_public_to_jwk(&peer_arr),
            salt0: URL_SAFE_NO_PAD.encode(&salt0),
            salt1: URL_SAFE_NO_PAD.encode(&salt1),
        };

        let resp = derive_handler(State(state), Json(req))
            .await
            .expect("derive succeeds");

        let sk0 = URL_SAFE_NO_PAD.decode(&resp.0.sk0).unwrap();
        let sk2 = URL_SAFE_NO_PAD.decode(&resp.0.sk2).unwrap();
        let ss = URL_SAFE_NO_PAD.decode(&resp.0.ss_bits).unwrap();

        assert_eq!(sk0, expected_sk0, "sk0 byte-equality with WebCrypto");
        assert_eq!(sk2, expected_sk2, "sk2 byte-equality with WebCrypto");
        assert_eq!(ss, expected_ss, "ss_bits byte-equality with WebCrypto");
    }

    #[tokio::test]
    async fn lookup_returns_exists_after_create() {
        let (state, _tmp) = test_state();
        let _ = create_handler(
            State(state.clone()),
            Json(CreateRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
            }),
        )
        .await
        .expect("create");

        let resp = lookup_handler(
            State(state.clone()),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .expect("lookup");
        match resp.0 {
            LookupResponse::Found {
                exists, public_jwk, ..
            } => {
                assert!(exists);
                // Legacy A.3 record (no replay tuple) → fall-through path returns pubkey.
                let jwk = public_jwk.expect("legacy record returns pubkey via load_device_record");
                let raw = crate::zka::x25519_public_from_jwk(&jwk).unwrap();
                assert_eq!(raw.len(), 32);
            }
            LookupResponse::NotFound { .. } => panic!("expected Found"),
        }
    }

    /// In restricted mode, every Hello-gated handler must refuse before
    /// reaching either a Hello prompt or a TPM op (the contract `setup.rs`,
    /// `handlers/uak.rs::{create,derive,delete}_handler`, and PR #21 PR-2
    /// established). After PR #39 adds a Hello gate to `lookup_handler`'s
    /// A.3.1 fast path, the handler is now Hello-gated and must enforce
    /// the same invariant.
    #[tokio::test]
    async fn lookup_refuses_in_restricted_mode() {
        let (state, _tmp) = test_state();
        // Seed an A.3.1 record so the fast path is reachable absent the
        // restricted guard.
        let record = crate::zka::DeviceRecord {
            schema_version: crate::zka::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "tenant-R".into(),
            email: "restricted@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [0u8; 32],
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [9u8; 32],
            keyset_b64: "RESTRICTED_KEYSET".into(),
            hindex_b64: "RESTRICTED_HINDEX".into(),
            sk2_b64: "RESTRICTED_SK2".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-R", "restricted@example.com", &record)
            .unwrap();
        // Pre-seed presence too so a missing guard would otherwise satisfy
        // both the Hello gate and the legacy fallback path — isolating the
        // assertion to the restricted-mode refusal.
        crate::biometric::note_presence_for("tenant-R", "restricted@example.com");

        state.set_restricted(true);

        let result = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-R".into(),
                email: "restricted@example.com".into(),
            }),
        )
        .await;

        match result {
            Err(AgentError::Restricted(_)) => {}
            Ok(_) => panic!(
                "expected Restricted refusal in restricted mode; lookup_handler released the \
                 replay tuple — the integrity gate is bypassable on the Hello-gated path"
            ),
            Err(other) => panic!("expected AgentError::Restricted, got {other:?}"),
        }
    }

    /// Verifies the Hello gate exists on the A.3.1 fast path. Without it,
    /// /v1/uak_lookup returns the (keyset, hindex, sk2) replay tuple to any
    /// local-user-equivalent process — a marquee security regression.
    ///
    /// Self-skips on machines that actually have Hello hardware available
    /// (where firing the gate would prompt the developer). On CI Windows
    /// runners without Hello, CheckAvailabilityAsync returns DeviceNotPresent
    /// fast and the gate maps to AgentError::HelloUnavailable without ever
    /// showing a dialog.
    #[tokio::test]
    async fn lookup_a3_1_without_cached_presence_fires_hello_gate() {
        use windows::Security::Credentials::UI::{
            UserConsentVerifier, UserConsentVerifierAvailability,
        };
        let availability = tokio::task::spawn_blocking(|| {
            UserConsentVerifier::CheckAvailabilityAsync()
                .expect("check availability")
                .get()
                .expect("await availability")
        })
        .await
        .expect("join");
        if availability == UserConsentVerifierAvailability::Available {
            eprintln!(
                "SKIP lookup_a3_1_without_cached_presence_fires_hello_gate: Hello hardware \
                 present; running would prompt user. Test is exercised on CI runners and on \
                 dev boxes without Hello configured."
            );
            return;
        }

        let (state, _tmp) = test_state();
        let record = crate::zka::DeviceRecord {
            schema_version: crate::zka::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "tenant-G".into(),
            email: "gate-test@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [0u8; 32],
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [9u8; 32],
            keyset_b64: "GATE_TEST_KEYSET".into(),
            hindex_b64: "GATE_TEST_HINDEX".into(),
            sk2_b64: "GATE_TEST_SK2".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-G", "gate-test@example.com", &record)
            .unwrap();

        crate::biometric::clear_presence_cache();

        let result = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-G".into(),
                email: "gate-test@example.com".into(),
            }),
        )
        .await;

        match result {
            Err(AgentError::HelloUnavailable(_)) | Err(AgentError::HelloDeclined) => {}
            Ok(_) => panic!(
                "expected Hello gate to fire and fail on a no-Hello runner; got Ok — \
                 the replay tuple was released without a presence check (the bug)"
            ),
            Err(other) => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[tokio::test]
    async fn lookup_a3_1_record_uses_meta_fast_path_no_pubkey() {
        let (state, _tmp) = test_state();
        let record = crate::zka::DeviceRecord {
            schema_version: crate::zka::DeviceRecord::SUPPORTED_SCHEMA_VERSION,
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            algorithm_type: crate::zka::ALGORITHM_ED25519.into(),
            salt0: [0u8; 32],
            tpm_key_handle_name: String::new(),
            uak_secret: [0u8; 32], // A.3.1 record — no UAK
            peer_public: Vec::new(),
            combinedprs: Vec::new(),
            iv0: [0u8; 12],
            ed25519_secret: [9u8; 32],
            keyset_b64: "META_FAST_KEYSET".into(),
            hindex_b64: "META_FAST_HINDEX".into(),
            sk2_b64: "META_FAST_SK2".into(),
            enrolled_at_ms: 1000,
            expires_at_ms: 0,
        };
        state
            .key_store
            .save_device_record("tenant-A", "alice@example.com", &record)
            .unwrap();

        // Seed the presence cache so the new Hello gate on the A.3.1 fast
        // path is satisfied without firing UserConsentVerifier (CI runners
        // have no Hello hardware; a real prompt would fail).
        crate::biometric::note_presence_for("tenant-A", "alice@example.com");

        let resp = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
            }),
        )
        .await
        .unwrap();

        match resp.0 {
            LookupResponse::Found {
                exists,
                public_jwk,
                keyset,
                hindex,
                sk2,
            } => {
                assert!(exists);
                assert!(public_jwk.is_none(), "A.3.1 fast path should skip pubkey");
                assert_eq!(keyset.as_deref(), Some("META_FAST_KEYSET"));
                assert_eq!(hindex.as_deref(), Some("META_FAST_HINDEX"));
                assert_eq!(sk2.as_deref(), Some("META_FAST_SK2"));
            }
            _ => panic!("expected Found"),
        }
    }

    #[tokio::test]
    async fn lookup_returns_not_found_for_unknown_email() {
        let (state, _tmp) = test_state();
        let resp = lookup_handler(
            State(state),
            Json(LookupRequest {
                config_id: "tenant-A".into(),
                email: "ghost@example.com".into(),
            }),
        )
        .await
        .expect("lookup");
        match resp.0 {
            LookupResponse::NotFound { exists } => assert!(!exists),
            LookupResponse::Found { .. } => panic!("expected NotFound"),
        }
    }

    #[tokio::test]
    async fn create_twice_returns_conflict() {
        let (state, _tmp) = test_state();
        // First create succeeds.
        let _ = create_handler(
            State(state.clone()),
            Json(CreateRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
            }),
        )
        .await
        .expect("first create succeeds");

        // Second create for the same (config_id, email) must NOT overwrite
        // the on-disk record. The IDP holds the public key from the first
        // create; silently replacing the private key here desyncs the agent
        // from the IDP and silently bricks the account.
        let err = create_handler(
            State(state),
            Json(CreateRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
            }),
        )
        .await
        .expect_err("second create must fail");
        match err {
            AgentError::Conflict(_) => {}
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_persists_and_returns_jwk() {
        let (state, _tmp) = test_state();
        let req = CreateRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            domain: "example.com".into(),
        };
        let resp = create_handler(State(state.clone()), Json(req))
            .await
            .expect("create succeeds");
        // JWK must round-trip back to 32 raw bytes.
        let raw = crate::zka::x25519_public_from_jwk(&resp.0.public_jwk).expect("decode");
        assert_eq!(raw.len(), 32);
        // A subsequent load_device_record must succeed.
        let _record = state
            .key_store
            .load_device_record("tenant-A", "alice@example.com")
            .expect("record persisted");
    }
}
