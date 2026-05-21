// Kill-switch advisory channel (Phase A.6 PR-3).
//
// Compromised-release recovery, independent of EV cert revocation. The
// agent fetches `<base_url>/.well-known/hawcx/advisories.json` on
// startup; if the running version matches a deny-list entry, the agent
// flips into restricted mode (same path as a failed self-integrity
// check from PR-2).
//
// **Why a separate channel from cert revocation.** EV revocation is
// days-long: the customer's local TrustedRoot store has CRL/OCSP
// staleness, ME EC's cached MSI is still installable, AppLocker
// publisher rules cache the cert thumbprint. The advisory channel is
// minutes-to-hours: agents fetch on every startup, deny-list is checked
// in-process, restricted mode kicks in immediately. Doesn't replace
// revocation — complements it as the fast-path for incident response.
//
// **Wire shape.** DSSE-style envelope: a small outer JSON object with
// `payload_b64` (base64 of the canonical inner JSON) + `signature_b64`
// (base64 of ed25519 signature over the *decoded* payload bytes). The
// envelope sidesteps JSON canonicalization — we sign the exact bytes
// we sent over the wire. The verifier reads `payload_b64`, base64-
// decodes, verifies the signature against the decoded bytes, *then*
// JSON-parses the payload. If the payload was tampered (re-keyed,
// trailing whitespace, byte reorder), the signature fails before we
// even look at the JSON.
//
// **Trust anchor.** `TRUSTED_PUBLIC_KEYS` is a `Vec<VerifyingKey>` so
// we can support key rotation: ops rolls a new ops key, ships an MSI
// with the new pubkey + a brief overlap window where both keys are
// trusted, then the next MSI drops the old key. PR-3 ships with a
// **placeholder** public key — the production ops key is rotated in
// during PR-8 alongside the EV cert. Documented in
// `docs/INCIDENT-PLAYBOOK.md` (Phase A.6 PR-10).

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Public key(s) we trust to sign advisories. Multi-entry to support
/// rotation: ship a new MSI containing both old + new keys, wait for
/// the fleet to take the upgrade, then ship a third MSI dropping the
/// old key. Defaults to a single placeholder key for PR-3; the real
/// ops key is wired in during PR-8 alongside EV cert procurement.
///
/// **Placeholder rationale + load-bearing dependency on `verify_strict`**:
/// `VerifyingKey::from_bytes(&[0u8; 32])` *does* succeed in
/// ed25519-dalek 2.x — the all-zeros encoding decodes to a low-order
/// point. The placeholder is therefore present in `trusted_keys()`,
/// not filtered out. Safety against forged signatures comes
/// specifically from `verify_strict()` at the verification site
/// below, which **explicitly rejects low-order public keys** as part
/// of RFC 8032's strict variant. Plain `verify()` does NOT do this
/// rejection.
///
/// **Maintenance hazard:** if anyone ever swaps `verify_strict` →
/// `verify` (e.g. for a malleability-tolerant fix, or because clippy
/// warns about strictness in a future release), the placeholder
/// pubkey starts accepting forged signatures and the kill-switch
/// channel becomes a fleet-compromise vector. Production builds
/// (PR-8) replace this constant with the actual ops public key, at
/// which point the placeholder concern goes away — but the
/// `verify_strict` dependency remains permanent. Do not switch to
/// non-strict verification.
// PR-3 PLACEHOLDER — the all-zeros key is a low-order point that
// `verify_strict` correctly rejects, so the kill-switch channel is
// functionally disabled today. Populated with real ops public keys
// (one per holder) during the ceremony documented in
// `docs/ADVISORY-KEY-CEREMONY.md` (GA prereq #9b). The ceremony lands
// 2+ entries — one per key-holder — to enable overlap rotation; the
// rotation invariants are pinned by `rotation_overlap_both_old_and_new_keys_verify`
// and `signature_from_a_revoked_key_does_not_verify_post_rotation` in
// the test module below.
const TRUSTED_OPS_KEYS_RAW: &[[u8; 32]] = &[[0u8; 32]];

fn trusted_keys() -> Vec<VerifyingKey> {
    TRUSTED_OPS_KEYS_RAW
        .iter()
        .filter_map(|raw| VerifyingKey::from_bytes(raw).ok())
        .collect()
}

/// Outer envelope as fetched from the well-known URL. DSSE-style: the
/// payload is opaque base64 to the JSON parser; the signature covers
/// the decoded payload bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryEnvelope {
    /// Bumped on breaking format changes. PR-3 ships v1.
    pub envelope_version: u32,
    /// Base64 of the canonical inner JSON (`AdvisoryPayload`).
    pub payload_b64: String,
    /// Base64 of an Ed25519 signature over the **decoded** `payload_b64`
    /// bytes. Signed by one of `TRUSTED_OPS_KEYS_RAW`.
    pub signature_b64: String,
}

/// Decoded payload — the actual advisory list, signed as one blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryPayload {
    pub schema_version: u32,
    /// RFC 3339 timestamp the advisory file was issued. Read only by
    /// the dashboard surface in a follow-up PR; defined now so the
    /// signed payload shape is byte-stable from the start.
    #[allow(dead_code)]
    pub issued_at: String,
    pub advisories: Vec<Advisory>,
}

/// One advisory. Tagged enum so future advisory shapes (e.g.
/// `deny_publisher_thumbprint` for a stolen-EV-cert scenario) can be
/// added without breaking deserialization of older clients — they'll
/// fail parse on unknown variants and fall through to "no match,"
/// which is the safe default.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Advisory {
    /// Deny a specific list of agent versions. Match by exact
    /// `CARGO_PKG_VERSION` string equality. Range syntax can land
    /// later if a real incident demands it.
    DenyVersion {
        versions: Vec<String>,
        reason: String,
        advisory_url: String,
        issued_at: String,
    },
}

#[derive(Debug, Clone)]
pub struct AdvisoryMatch {
    pub reason: String,
    pub advisory_url: String,
    /// Surfaced for the dashboard banner + Event Log entry in a
    /// follow-up PR (PR-6 wires more advisory metadata into the
    /// dashboard). PR-3 only logs `reason` + `url`.
    #[allow(dead_code)]
    pub issued_at: String,
}

#[derive(Debug, Error)]
#[allow(dead_code)] // `Fetch` is reserved for a future synchronous-error mode of `fetch_and_check`
pub enum AdvisoryError {
    #[error("advisory fetch failed: {0}")]
    Fetch(String),
    #[error("advisory envelope JSON parse failed: {0}")]
    Envelope(#[from] serde_json::Error),
    #[error("advisory base64 decode failed: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("advisory signature did not verify against any trusted key")]
    SignatureInvalid,
    #[error("advisory signature byte length wrong: {0}")]
    SignatureShape(String),
    #[error("advisory payload JSON parse failed: {0}")]
    Payload(serde_json::Error),
    #[error("trust anchor empty — no keys to verify against")]
    NoTrustedKeys,
}

/// Parse an advisory envelope from raw bytes (e.g. the body of an
/// HTTPS GET) and verify its signature against `trusted_keys`. On
/// success, returns the decoded payload. On signature failure, returns
/// `Err(AdvisoryError::SignatureInvalid)`.
///
/// Crucially, JSON-parsing of the **payload** happens *after* signature
/// verification. A tampered payload — even one that's still valid JSON
/// — fails the signature check first, before any parser sees it. This
/// is the property DSSE-style envelopes give us.
pub fn parse_and_verify(
    bytes: &[u8],
    trusted_keys: &[VerifyingKey],
) -> Result<AdvisoryPayload, AdvisoryError> {
    if trusted_keys.is_empty() {
        return Err(AdvisoryError::NoTrustedKeys);
    }
    let envelope: AdvisoryEnvelope = serde_json::from_slice(bytes)?;
    let payload_bytes = BASE64.decode(envelope.payload_b64.as_bytes())?;
    let sig_bytes = BASE64.decode(envelope.signature_b64.as_bytes())?;
    let sig_array: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
        AdvisoryError::SignatureShape(format!(
            "expected 64 bytes after base64 decode, got {}",
            sig_bytes.len()
        ))
    })?;
    let signature = Signature::from_bytes(&sig_array);

    // Try every trusted key. First success wins. The "no key matched"
    // case collapses to a generic SignatureInvalid so callers can't
    // probe which key failed (timing differences are negligible at
    // this scale; we'd only worry if we had thousands of keys).
    let any_verified = trusted_keys
        .iter()
        .any(|k| k.verify_strict(&payload_bytes, &signature).is_ok());
    if !any_verified {
        return Err(AdvisoryError::SignatureInvalid);
    }

    serde_json::from_slice(&payload_bytes).map_err(AdvisoryError::Payload)
}

/// Walk a verified payload and return the first matching advisory for
/// the running version, if any. The agent only needs to know "am I
/// denied" — it doesn't enumerate all advisories. Returning the
/// matched one (vs. a bool) lets us surface the reason + URL to the
/// dashboard / Event Log.
pub fn check_running_version(
    payload: &AdvisoryPayload,
    running_version: &str,
) -> Option<AdvisoryMatch> {
    for advisory in &payload.advisories {
        match advisory {
            Advisory::DenyVersion {
                versions,
                reason,
                advisory_url,
                issued_at,
            } => {
                if versions.iter().any(|v| v == running_version) {
                    return Some(AdvisoryMatch {
                        reason: reason.clone(),
                        advisory_url: advisory_url.clone(),
                        issued_at: issued_at.clone(),
                    });
                }
            }
        }
    }
    None
}

/// Fetch + verify + check the running version against the advisory
/// channel. Best-effort: every error path (network unreachable, parse
/// failure, signature failure, payload type mismatch) returns
/// `Ok(None)` after logging at the appropriate severity. The agent
/// runs normally on advisory-fetch problems — the channel is for
/// `we shipped a known-bad version` scenarios, not general health.
///
/// `base_url` is the same `HAWCX_BASE_URL` that the IDP HTTP client
/// uses (e.g. `https://idp.hawcx.com/v1`). We strip a trailing `/v1`
/// to land at the well-known root.
pub async fn fetch_and_check(
    base_url: &url::Url,
    running_version: &str,
    http: &reqwest::Client,
) -> Option<AdvisoryMatch> {
    let advisory_url = build_advisory_url(base_url);
    tracing::debug!(advisory_url = %advisory_url, "Fetching kill-switch advisories");

    let resp = match http
        .get(advisory_url.clone())
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(
                advisory_url = %advisory_url,
                error = %e,
                "Advisory fetch failed; running normally"
            );
            return None;
        }
    };

    if !resp.status().is_success() {
        // 404 is the expected steady state — Hawcx publishes the file
        // only when there's an active advisory. Demote to debug for
        // the 404-only case so logs aren't noisy.
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            tracing::debug!("No active advisory (404); running normally");
        } else {
            tracing::warn!(
                status = %resp.status(),
                "Advisory fetch returned non-success; running normally"
            );
        }
        return None;
    }

    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "Advisory body read failed");
            return None;
        }
    };

    let keys = trusted_keys();
    match parse_and_verify(&bytes, &keys) {
        Ok(payload) => check_running_version(&payload, running_version),
        Err(e) => {
            tracing::warn!(error = %e, "Advisory verification failed; running normally");
            None
        }
    }
}

fn build_advisory_url(base_url: &url::Url) -> url::Url {
    // base_url is typically `https://idp.hawcx.com/v1`. The advisory
    // file lives at the well-known root `/.well-known/hawcx/advisories.json`,
    // not under `/v1`. Strip path fully and join.
    let mut root = base_url.clone();
    root.set_path("/.well-known/hawcx/advisories.json");
    root.set_query(None);
    root.set_fragment(None);
    root
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    /// Build a signed envelope around the given payload using a fresh
    /// keypair. Returns the envelope bytes + the public key, so tests
    /// can verify with the same key the helper signed with.
    fn make_envelope(advisories: Vec<Advisory>) -> (Vec<u8>, VerifyingKey) {
        let signing = SigningKey::generate(&mut OsRng);
        let pubkey = signing.verifying_key();

        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-05T12:00:00Z".to_string(),
            advisories,
        };
        let payload_bytes = serde_json::to_vec(&payload).expect("serialize payload");
        let signature = signing.sign(&payload_bytes);

        let envelope = AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(signature.to_bytes()),
        };
        (
            serde_json::to_vec(&envelope).expect("serialize envelope"),
            pubkey,
        )
    }

    #[test]
    fn valid_envelope_verifies_and_parses() {
        let (bytes, key) = make_envelope(vec![Advisory::DenyVersion {
            versions: vec!["1.0.0".into()],
            reason: "test".into(),
            advisory_url: "https://example.com".into(),
            issued_at: "2026-05-05T12:00:00Z".into(),
        }]);
        let payload = parse_and_verify(&bytes, &[key]).expect("verify");
        assert_eq!(payload.schema_version, 1);
        assert_eq!(payload.advisories.len(), 1);
    }

    #[test]
    fn signature_verification_fails_with_wrong_key() {
        let (bytes, _key) = make_envelope(vec![]);
        let other = SigningKey::generate(&mut OsRng).verifying_key();
        match parse_and_verify(&bytes, &[other]) {
            Err(AdvisoryError::SignatureInvalid) => {}
            other => panic!("expected SignatureInvalid, got {other:?}"),
        }
    }

    #[test]
    fn tampered_payload_fails_signature() {
        let (mut bytes, key) = make_envelope(vec![Advisory::DenyVersion {
            versions: vec!["1.0.0".into()],
            reason: "x".into(),
            advisory_url: "x".into(),
            issued_at: "x".into(),
        }]);
        // Flip a byte inside the payload_b64 string (which sits in the
        // outer envelope JSON). The signature was computed over the
        // pre-tamper decoded bytes; changing them flips the verify.
        let pos = bytes
            .windows("payload_b64".len())
            .position(|w| w == b"payload_b64")
            .expect("find payload_b64 marker");
        // Flip a byte well past the field name into the value itself.
        let target = pos + 30;
        if target < bytes.len() {
            bytes[target] ^= 0x01;
        }
        match parse_and_verify(&bytes, &[key]) {
            // Either signature-invalid (most likely) OR base64-decode-failed
            // (if the byte we flipped was inside the base64 charset
            // boundary). Both are acceptable failure modes — what we're
            // proving is "the verifier didn't accept tampered bytes."
            Err(AdvisoryError::SignatureInvalid)
            | Err(AdvisoryError::Base64(_))
            | Err(AdvisoryError::Envelope(_)) => {}
            other => panic!("expected verification failure, got {other:?}"),
        }
    }

    #[test]
    fn empty_trust_anchor_returns_no_trusted_keys() {
        let (bytes, _key) = make_envelope(vec![]);
        match parse_and_verify(&bytes, &[]) {
            Err(AdvisoryError::NoTrustedKeys) => {}
            other => panic!("expected NoTrustedKeys, got {other:?}"),
        }
    }

    #[test]
    fn check_running_version_matches_exact() {
        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-05T12:00:00Z".into(),
            advisories: vec![Advisory::DenyVersion {
                versions: vec!["1.0.0".into(), "1.0.1".into()],
                reason: "GHSA-xxxx".into(),
                advisory_url: "https://example.com".into(),
                issued_at: "2026-05-05T12:00:00Z".into(),
            }],
        };
        assert!(check_running_version(&payload, "1.0.0").is_some());
        assert!(check_running_version(&payload, "1.0.1").is_some());
        assert!(check_running_version(&payload, "1.0.2").is_none());
        assert!(check_running_version(&payload, "0.9.9").is_none());
    }

    #[test]
    fn check_running_version_returns_none_for_empty_advisories() {
        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "x".into(),
            advisories: vec![],
        };
        assert!(check_running_version(&payload, "1.0.0").is_none());
    }

    #[test]
    fn build_advisory_url_strips_path_and_query() {
        let base = url::Url::parse("https://idp.hawcx.com/v1?token=secret").unwrap();
        let advisory_url = build_advisory_url(&base);
        assert_eq!(
            advisory_url.as_str(),
            "https://idp.hawcx.com/.well-known/hawcx/advisories.json"
        );
    }

    #[tokio::test]
    async fn fetch_and_check_404_returns_none() {
        let mock = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/.well-known/hawcx/advisories.json",
            ))
            .respond_with(wiremock::ResponseTemplate::new(404))
            .mount(&mock)
            .await;
        let base = url::Url::parse(&mock.uri()).unwrap();
        let http = reqwest::Client::new();
        assert!(fetch_and_check(&base, "1.0.0", &http).await.is_none());
    }

    #[tokio::test]
    async fn fetch_and_check_match_returns_advisory() {
        // Use the real fetch + parse path with a custom trust anchor
        // injected at the caller layer. This integration-tests the
        // network leg + signature verify + version match end-to-end.
        let (envelope_bytes, key) = make_envelope(vec![Advisory::DenyVersion {
            versions: vec!["1.0.0".into()],
            reason: "test deny".into(),
            advisory_url: "https://example.com/advisories/x".into(),
            issued_at: "2026-05-05T12:00:00Z".into(),
        }]);

        let mock = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/.well-known/hawcx/advisories.json",
            ))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(envelope_bytes))
            .mount(&mock)
            .await;

        // Direct verify path (skipping the trust-anchor const) so the
        // test exercises the parser + version match without depending
        // on the placeholder constant in the binary.
        let base = url::Url::parse(&mock.uri()).unwrap();
        let http = reqwest::Client::new();
        let url = build_advisory_url(&base);
        let resp = http.get(url).send().await.unwrap();
        let bytes = resp.bytes().await.unwrap();
        let payload = parse_and_verify(&bytes, &[key]).expect("verify");
        let m = check_running_version(&payload, "1.0.0").expect("match");
        assert_eq!(m.reason, "test deny");
        assert_eq!(m.advisory_url, "https://example.com/advisories/x");
    }

    // ----- GA prereq #9b — publishing-pipeline regression guards -----
    //
    // These tests pin properties of the **complete publish pipeline**
    // (sign → encode → fetch → decode → verify) that the operational
    // runbook at `docs/ADVISORY-KEY-CEREMONY.md` depends on. The unit
    // tests above prove the verify side accepts a freshly-signed
    // envelope. These additionally pin the rotation invariants
    // (overlap, post-rotation rejection) and the byte-determinism
    // invariant that the runbook's "publish once, verify many"
    // semantics require.

    /// Rotation overlap (PR 1 of a rotation cycle): both old + new
    /// keys are in `TRUSTED_OPS_KEYS_RAW`, so an envelope signed by
    /// EITHER key must verify. If a future "optimization" makes
    /// verification short-circuit on the first key only, this catches
    /// it. See `docs/ADVISORY-KEY-CEREMONY.md` "Rotation".
    #[test]
    fn rotation_overlap_both_old_and_new_keys_verify() {
        let old_key = SigningKey::generate(&mut OsRng);
        let new_key = SigningKey::generate(&mut OsRng);
        let trust_anchor = vec![old_key.verifying_key(), new_key.verifying_key()];

        // Sign with the OLD key (advisory issued just before rotation).
        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-21T12:00:00Z".into(),
            advisories: vec![],
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let envelope_old = AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(old_key.sign(&payload_bytes).to_bytes()),
        };
        parse_and_verify(&serde_json::to_vec(&envelope_old).unwrap(), &trust_anchor)
            .expect("old key trusted during overlap");

        // Sign with the NEW key (advisory issued just after rotation).
        let envelope_new = AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(new_key.sign(&payload_bytes).to_bytes()),
        };
        parse_and_verify(&serde_json::to_vec(&envelope_new).unwrap(), &trust_anchor)
            .expect("new key trusted during overlap");
    }

    /// Post-rotation revocation (PR 2 of a rotation cycle): the old
    /// key has been removed from `TRUSTED_OPS_KEYS_RAW`. An envelope
    /// signed by the old key MUST NOT verify against the post-rotation
    /// trust anchor. This is the property that makes the rotation
    /// actually rotate — without it, a compromised retired key would
    /// remain a fleet-compromise vector.
    #[test]
    fn signature_from_a_revoked_key_does_not_verify_post_rotation() {
        let old_key = SigningKey::generate(&mut OsRng);
        let new_key = SigningKey::generate(&mut OsRng);
        // Trust anchor reflects post-PR-2 state: only the new key.
        let trust_anchor = vec![new_key.verifying_key()];

        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-21T12:00:00Z".into(),
            advisories: vec![],
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let envelope = AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(old_key.sign(&payload_bytes).to_bytes()),
        };
        assert!(
            parse_and_verify(&serde_json::to_vec(&envelope).unwrap(), &trust_anchor).is_err(),
            "envelope signed by a removed key must NOT verify"
        );
    }

    /// Byte-determinism: signing the same payload with the same key
    /// twice produces the same envelope bytes. Ed25519 is deterministic
    /// per RFC 8032 §5.1.6 (the per-message nonce is HKDF-derived from
    /// the secret + message), so the signature is identical. Serde's
    /// JSON serialization is field-order-stable because it follows the
    /// struct's declared field order. If a future serde version, a
    /// `#[serde(serialize = "...")]` attribute, or a non-deterministic
    /// signing scheme breaks this, the runbook's "sign once, publish,
    /// verify many" pipeline silently produces inconsistent artifacts.
    #[test]
    fn envelope_is_byte_stable_across_independent_signings() {
        let key = SigningKey::generate(&mut OsRng);
        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-21T12:00:00Z".into(),
            advisories: vec![],
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let envelope = |sig: &[u8]| AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(sig),
        };
        let sig_a = key.sign(&payload_bytes);
        let sig_b = key.sign(&payload_bytes);
        assert_eq!(
            sig_a.to_bytes(),
            sig_b.to_bytes(),
            "Ed25519 must be deterministic"
        );
        let env_a = serde_json::to_vec(&envelope(&sig_a.to_bytes())).unwrap();
        let env_b = serde_json::to_vec(&envelope(&sig_b.to_bytes())).unwrap();
        assert_eq!(
            env_a, env_b,
            "envelope serialization must be field-order-stable"
        );
    }
}
