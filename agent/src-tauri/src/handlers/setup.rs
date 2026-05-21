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
    /// Phase A.4 — IDP-returned combinedsalt (carries d_server in the
    /// trailing 32 bytes for A.4 records). Required for A.4 path; A.3.1
    /// records ignore it.
    #[serde(default)]
    pub combinedsalt: String,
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
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() {
        return Err(AgentError::BadRequest("email is required".into()));
    }
    if req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest("config_id is required".into()));
    }

    // Phase A.4 is the only enrollment path post-cleanup. Without a TPM,
    // return 502 TPM_REQUIRED at the typed boundary so operators see a
    // clear failure instead of a half-formed mock-backed record.
    if !crate::ncrypt::is_available() {
        tracing::warn!(
            email_hash = %crate::redact_email(&req.email),
            config_id = %req.config_id,
            "TPM unavailable — returning TpmRequired"
        );
        return Err(AgentError::TpmRequired);
    }

    tracing::info!(
        email_hash = %crate::redact_email(&req.email),
        config_id = %req.config_id,
        "Running setup_device (A.4 NCrypt P-256)"
    );

    // Spec §4.4: enrollment must be presence-gated. TpmKeyStore fires Hello
    // implicitly during wrap-key derivation; on the DPAPI fallback no Hello
    // would otherwise fire, so we gate explicitly here. The 60s presence
    // cache means the immediately-following challenge_handler call doesn't
    // double-prompt on the same (config_id, email).
    let hello_was_implicit = state.key_store.is_hello_gated();
    if !hello_was_implicit {
        let reason = format!("Enroll this device with Hawcx for {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    // spawn_blocking — zka_a4::setup_device drives the NCrypt FFI
    // (create-or-open a TPM-resident P-256 key + sign a transcript)
    // which can park the calling thread on TPM round-trips. Keep the
    // tokio runtime responsive for /v1/health, heartbeat, and other
    // requests; see uak::create_handler for the broader rationale.
    let cfg = req.config_id.clone();
    let em = req.email.clone();
    let dom = req.domain.clone();
    let alg = req.algorithm.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        crate::zka_a4::setup_device(crate::ncrypt::default_backend(), &cfg, &em, &dom, &alg)
    })
    .await
    .map_err(|e| AgentError::Internal(format!("zka_a4::setup_device join error: {e}")))?
    .map_err(map_zka_setup)?;

    // spawn_blocking — save_device_record fires Hello on TpmKeyStore.
    // Move outcome.record into the closure; outcome's other fields
    // (keyset_b64 / hindex_b64 / sk2_b64) are still accessible for
    // SetupResponse below.
    let key_store = state.key_store.clone();
    let cfg = req.config_id.clone();
    let em = req.email.clone();
    let record = outcome.record;
    tokio::task::spawn_blocking(move || key_store.save_device_record(&cfg, &em, &record))
        .await
        .map_err(|e| AgentError::Internal(format!("save_device_record join error: {e}")))?
        .map_err(|e| AgentError::Internal(format!("uak persist failed: {e}")))?;

    // The keystore op has now succeeded. If Hello fired implicitly inside
    // it (TpmKeyStore path), record that in the presence cache so the
    // /v1/health endpoint surfaces `last_hello_age_seconds` correctly.
    // Spec §4.10 — the cache holds an Instant only, no key material.
    if hello_was_implicit {
        biometric::note_presence_for(&req.config_id, &req.email);
    }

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
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AgentError> {
    crate::error::guard_restricted_mode(&state)?;
    if req.email.trim().is_empty() || req.config_id.trim().is_empty() {
        return Err(AgentError::BadRequest(
            "email and config_id required".into(),
        ));
    }

    // Hello gate (DPAPI fallback path; TpmKeyStore fires Hello during load).
    let hello_was_implicit = state.key_store.is_hello_gated();
    if !hello_was_implicit {
        let reason = format!("Sign in to Hawcx as {}", req.email);
        biometric::verify_user_presence_for(&req.config_id, &req.email, &reason)
            .await
            .map_err(map_hello)?;
    }

    // spawn_blocking — load_device_record fires Hello on TpmKeyStore via
    // unwrap_blocking_for_storage; see uak::create_handler for the
    // runtime-starvation rationale.
    let key_store_for_load = state.key_store.clone();
    let cfg_for_load = req.config_id.clone();
    let em_for_load = req.email.clone();
    let record = tokio::task::spawn_blocking(move || {
        key_store_for_load.load_device_record(&cfg_for_load, &em_for_load)
    })
    .await
    .map_err(|e| AgentError::Internal(format!("load_device_record join error: {e}")))?
    .map_err(|e| AgentError::Internal(format!("record load failed: {e}")))?;

    // Record load succeeded ⇒ if TpmKeyStore was in use, Hello fired during
    // wrap-key derivation. Update the presence cache so /v1/health reflects
    // it; see biometric::note_presence_for for the rationale.
    if hello_was_implicit {
        biometric::note_presence_for(&req.config_id, &req.email);
    }

    // Dispatch on record shape. A.4 records (the only kind newly created
    // post-PR-3) carry `tpm_key_handle_name`. Pre-PR-3 A.3.1 records on
    // disk have it empty and continue to verify via the legacy in-memory
    // X25519 path until they age out / users re-enroll.
    //
    // The `path` field in this log line is the only signal we have for
    // "what fraction of live records are still A.3.1". Once `legacy_a3_1`
    // hits zero across a deployment, the legacy `zka::handle_device_challenge`
    // path can be safely deleted. Don't delete this log line — it's the
    // only thing that tells us when the cleanup is safe.
    //
    // Clone `tpm_key_handle_name` once up front so we can keep using it
    // for the post-dispatch backfill after `record` may be moved into
    // the spawn_blocking closure on the A.4 branch.
    let tpm_key_handle_name = record.tpm_key_handle_name.clone();
    let path = if tpm_key_handle_name.is_empty() {
        "legacy_a3_1"
    } else {
        "tpm_a4"
    };
    tracing::info!(
        path,
        config_id = %req.config_id,
        email_hash = %crate::redact_email(&req.email),
        "challenge_handler dispatch"
    );

    let outcome = if !tpm_key_handle_name.is_empty() {
        // A.4 record. Guard: if NCrypt isn't available on this host (e.g.
        // record was migrated from another machine, or the TPM stack
        // disappeared), surface the typed error instead of panicking
        // inside `default_backend()`.
        if !crate::ncrypt::is_available() {
            return Err(AgentError::TpmRequired);
        }
        if req.combinedsalt.trim().is_empty() {
            return Err(AgentError::BadRequest(
                "combinedsalt required for A.4 records".into(),
            ));
        }
        // spawn_blocking — zka_a4::handle_device_challenge calls into NCrypt
        // (sign on the TPM-resident UAK) which can park the calling thread
        // on the TPM round-trip. Move `record` into the closure; we already
        // captured `tpm_key_handle_name` above for post-dispatch use.
        let challenge = req.challenge.clone();
        let combinedsalt = req.combinedsalt.clone();
        let domain = req.domain.clone();
        let record_a4 = record;
        let challenge_result = tokio::task::spawn_blocking(move || {
            crate::zka_a4::handle_device_challenge(
                crate::ncrypt::default_backend(),
                &record_a4,
                &challenge,
                &combinedsalt,
                &domain,
            )
        })
        .await
        .map_err(|e| AgentError::Internal(format!("handle_device_challenge join error: {e}")))?;
        match challenge_result {
            Ok(o) => o,
            Err(e) => {
                let mapped = map_zka_setup(e);
                // Agent-side auto-cleanup: if the persistent NCrypt UAK is
                // gone, the on-disk DeviceRecord that referenced it is
                // permanently dead (we cannot re-derive SS without that
                // key, and creating a fresh key under the same name would
                // produce a different SS). Best-effort delete the
                // orphaned record so the next sign-in attempt naturally
                // proceeds as a fresh device → IDP triggers OTP-driven
                // re-enrollment. Failure to delete is non-fatal (we still
                // surface UAK_LOST to the SDK; the orphan just lingers on
                // disk until manual Forget). Not wrapped in spawn_blocking
                // — `delete_device_record` is filesystem-only (no Hello,
                // no NCrypt) so the brief sync call is acceptable on the
                // error path.
                if matches!(mapped, AgentError::UakLost) {
                    if let Err(de) = state
                        .key_store
                        .delete_device_record(&req.config_id, &req.email)
                    {
                        tracing::warn!(
                            error = %de,
                            email_hash = %crate::redact_email(&req.email),
                            config_id = %req.config_id,
                            "auto-cleanup of orphaned UAK_LOST record failed"
                        );
                    } else {
                        tracing::info!(
                            email_hash = %crate::redact_email(&req.email),
                            config_id = %req.config_id,
                            "auto-cleaned orphaned DeviceRecord after UAK_LOST"
                        );
                        // Match the post-deletion contract used by
                        // forget_account_by_hash + handlers::uak::delete_handler:
                        // emit device-enrolled so main.rs's listener rebuilds
                        // the tray's Accounts submenu. Without this, the
                        // picker still shows the now-stale email row until
                        // the next manual enroll/forget or agent restart.
                        if let Some(handle) = state.app_handle.get() {
                            if let Err(emit_err) = handle.emit("device-enrolled", ()) {
                                tracing::warn!(
                                    error = %emit_err,
                                    "Failed to emit device-enrolled after UAK_LOST cleanup"
                                );
                            }
                        }
                    }
                }
                return Err(mapped);
            }
        }
    } else {
        // Legacy A.3.1 path — pure-Rust X25519 / HKDF / Ed25519 work, no
        // Hello, no NCrypt. Synchronous call is fine.
        //
        // `zka::handle_device_challenge` is `#[deprecated]` so this site
        // opts into the warning with `#[allow(deprecated)]`. The function
        // is the last live call site of the legacy sign path; when
        // `path="legacy_a3_1"` logs hit zero across a deployment this
        // whole `else` branch + the deprecated function can both be
        // deleted.
        #[allow(deprecated)]
        let outcome = crate::zka::handle_device_challenge(&record, &req.challenge, &req.domain)
            .map_err(|e| AgentError::Internal(format!("zka sign failed: {e}")))?;
        outcome
    };

    // Bump last_used_at_ms in the picker sidecar and tell the tray to
    // rebuild its Accounts submenu so "X ago" reflects this sign-in.
    // Best-effort — never fail the sign-in over picker metadata.
    let now_ms = crate::crypto::now_ms();
    // Pass the previously-captured tpm_key_handle_name so TpmKeyStore can
    // backfill it into the plaintext .meta sidecar for records enrolled
    // before that field was added. Without this, the dashboard's phase
    // pill mis-renders pre-PR-15 A.4 records as A.3.1.
    let backfill = (!tpm_key_handle_name.is_empty()).then_some(tpm_key_handle_name.as_str());
    if let Err(e) = state
        .key_store
        .touch_last_used(&req.config_id, &req.email, now_ms, backfill)
    {
        tracing::warn!(
            error = %e,
            email_hash = %crate::redact_email(&req.email),
            config_id = %req.config_id,
            "touch_last_used failed; tray picker timestamps may lag"
        );
    }
    if let Some(handle) = state.app_handle.get() {
        // The "device-enrolled" event name is now overloaded as a
        // generic "tray needs to rebuild Accounts" signal; emit on
        // every successful sign-in so timestamps refresh.
        if let Err(e) = handle.emit("device-enrolled", ()) {
            tracing::warn!(error = %e, "Failed to emit tray refresh after sign-in");
        }
    }

    Ok(Json(ChallengeResponse {
        signature: outcome.signature_b64,
        mapp: outcome.mapp_b64,
    }))
}

fn map_hello(e: BiometricError) -> AgentError {
    match e {
        BiometricError::Canceled => AgentError::HelloDeclined,
        other => AgentError::HelloUnavailable(other.to_string()),
    }
}

/// Maps `ZkaError` from the A.4 path to the agent's HTTP error vocabulary.
///
/// All three actionable cases are now matched on typed enum variants
/// (no more `msg.contains(...)` dispatch — promoted in IVV-cleanup-
/// batch-1 via `impl From<NCryptError> for ZkaError` in `zka.rs`):
/// - `ZkaError::UakLost` → `AgentError::UakLost` (HTTP 412 UAK_LOST).
///   The persistent NCrypt UAK named in this record is gone — TPM
///   clear, Windows feature update, or the `.dev` blob copied from
///   another box. The SDK should fall through to OTP-driven
///   re-enrollment.
/// - `ZkaError::TpmRequired` → `AgentError::TpmRequired` (HTTP 502
///   TPM_REQUIRED). TPM 2.0 unavailable on this host.
/// - `ZkaError::UserDeclined` → `AgentError::HelloDeclined` (HTTP 401).
///   Matches `map_hello`'s biometric-gate behavior for cancelled-by-
///   user prompts during TPM-bound operations.
/// - `_` → `AgentError::Internal` (HTTP 500). Wildcard catch-all (e.g.
///   HRESULT failures, malformed key material, base64 decode failures).
///
/// On a TPM-less Windows box, every new enrollment attempt returns 502
/// TPM_REQUIRED — there is no A.3.1 enrollment fallback (it was retired
/// in PR #10). `main.rs` logs a `WARN` at startup when the TPM is
/// unavailable.
fn map_zka_setup(e: crate::zka::ZkaError) -> AgentError {
    match &e {
        crate::zka::ZkaError::UakLost => AgentError::UakLost,
        crate::zka::ZkaError::TpmRequired => AgentError::TpmRequired,
        crate::zka::ZkaError::UserDeclined => AgentError::HelloDeclined,
        _ => AgentError::Internal(format!("zka_a4 op failed: {e}")),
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

    #[tokio::test]
    async fn challenge_handler_refuses_when_restricted_mode_set() {
        // PR-2 invariant: if the agent's self-integrity check failed
        // (or a kill-switch advisory matched), every Hello-gated
        // handler must refuse with `AgentError::Restricted` BEFORE
        // touching the keystore or firing Hello. This test pokes the
        // bool directly to simulate the post-startup state.
        use axum::extract::State;
        let (state, _tmp) = test_state();
        state.set_restricted(true);

        let req = ChallengeRequest {
            email: "alice@example.com".into(),
            config_id: "test-config-id".into(),
            challenge: String::new(),
            domain: "example.com".into(),
            combinedsalt: String::new(),
        };
        let result = challenge_handler(State(state), axum::Json(req)).await;
        match result {
            Err(crate::error::AgentError::Restricted(_)) => {}
            other => panic!("expected Restricted error, got {other:?}"),
        }
    }

    #[tokio::test]
    #[ignore = "fires Windows Hello via UserConsentVerifier; run manually with `cargo test -- --ignored`"]
    async fn challenge_handler_signs_with_stored_ed25519() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        use ed25519_dalek::Verifier;

        let (state, _tmp) = test_state();
        let setup_resp = setup_handler(
            State(state.clone()),
            Json(SetupRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                domain: "example.com".into(),
                algorithm: crate::zka::ALGORITHM_ED25519.into(),
            }),
        )
        .await
        .unwrap();

        let challenge_b64 = STANDARD.encode(b"server-issued-challenge");
        let resp = challenge_handler(
            State(state.clone()),
            Json(ChallengeRequest {
                config_id: "tenant-A".into(),
                email: "alice@example.com".into(),
                challenge: challenge_b64.clone(),
                domain: "example.com".into(),
                combinedsalt: String::new(), // A.3.1 record path doesn't use it
            }),
        )
        .await
        .expect("sign succeeds");

        // Verify signature against pus extracted from keyset.
        let keyset = STANDARD.decode(&setup_resp.0.keyset).unwrap();
        let sk2 = STANDARD.decode(&setup_resp.0.sk2).unwrap();
        let (iv2, ct) = keyset.split_at(12);
        let plaintext = {
            use aes_gcm::aead::{Aead, KeyInit, Payload};
            use aes_gcm::{Aes256Gcm, Nonce};
            let key: [u8; 32] = sk2.try_into().unwrap();
            let cipher = Aes256Gcm::new(&key.into());
            let nonce = Nonce::from_slice(iv2);
            cipher
                .decrypt(nonce, Payload { msg: ct, aad: &[] })
                .unwrap()
        };
        let pus_raw: [u8; 32] = plaintext[..32].try_into().unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&pus_raw).unwrap();

        let sig_bytes = STANDARD.decode(&resp.0.signature).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes.as_slice().try_into().unwrap());
        let mut expected = STANDARD.decode(&challenge_b64).unwrap();
        expected.extend_from_slice(b"example.com");
        verifying
            .verify(&expected, &sig)
            .expect("signature must verify");
    }

    #[tokio::test]
    #[ignore = "fires Windows Hello via UserConsentVerifier on DPAPI fallback path; run manually with `cargo test -- --ignored`"]
    async fn setup_handler_persists_record_and_returns_replay_tuple() {
        let (state, _tmp) = test_state();
        let req = SetupRequest {
            config_id: "tenant-A".into(),
            email: "alice@example.com".into(),
            domain: "example.com".into(),
            algorithm: crate::zka::ALGORITHM_ED25519.into(),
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
        assert_eq!(tuple, Some((resp.0.keyset, resp.0.hindex, resp.0.sk2)));
    }
}
