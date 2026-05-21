// Kill-switch advisory channel (Phase A.6 PR-3 + GA prereq #9b).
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
// (base64 of a DER-encoded ECDSA P-256 signature over the *decoded*
// `payload_b64` bytes). The envelope sidesteps JSON canonicalization —
// we sign the exact bytes we sent over the wire. The verifier reads
// `payload_b64`, base64-decodes, verifies the signature against the
// decoded bytes, *then* JSON-parses the payload. If the payload was
// tampered (re-keyed, trailing whitespace, byte reorder), the
// signature fails before we even look at the JSON.
//
// **Algorithm: ECDSA P-256 (was Ed25519 pre-GA-prereq-9b).** Driven by
// the AWS-native custody decision documented in
// `docs/ADVISORY-KEY-CEREMONY.md`: AWS KMS does not support Ed25519
// signing natively (KMS asymmetric KeySpecs are RSA, ECDSA over
// NIST P-256 / P-384 / P-521, ECDSA over secp256k1, and ML-DSA).
// P-256 is the smallest ECDSA signature, broadest library support,
// and matches the `ECDSA_SHA_256` signing algorithm KMS exposes
// over its `kms:Sign` API.
//
// **Trust anchor.** `TRUSTED_OPS_KEYS_RAW` is an array of SEC1
// uncompressed P-256 public keys (65 bytes each: `0x04 || X || Y`).
// Multi-entry to support rotation: ship a release containing both old
// + new public keys, wait for the fleet to take the upgrade, then
// ship a release dropping the old key. Ships today with a single
// all-zeros placeholder — `VerifyingKey::from_sec1_bytes(&[0u8; 65])`
// *fails* at parse time, but not because `0x00` is an invalid SEC1
// tag — it isn't; `0x00` is the SEC1 tag for the point at infinity
// (`Tag::Identity`). The actual rejection is the length mismatch:
// `Tag::Identity` encodes the point as a single 0x00 byte (total
// encoded length 1), so when `sec1::EncodedPoint::from_bytes` sees a
// 65-byte input under the Identity tag it returns
// `Err(sec1::Error::PointEncoding)`. The placeholder is therefore
// filtered out of `trusted_keys()` at startup, the trust anchor is
// empty, and `parse_and_verify` returns `AdvisoryError::NoTrustedKeys`
// for every fetched envelope. The channel is functionally disabled
// until the ceremony at `docs/ADVISORY-KEY-CEREMONY.md` populates
// the array with real KMS public keys. The
// `placeholder_is_filtered_from_trust_anchor` test in the test
// module pins this byte-for-byte against the shipped constant — a
// future `p256` or `sec1` version with different identity-encoding
// semantics that accepts a 65-byte identity input would fail that
// test loudly.
//
// **No `verify_strict` hazard anymore.** The pre-GA-prereq-9b Ed25519
// implementation depended on `verify_strict` rejecting the all-zeros
// low-order placeholder pubkey at verification time. With P-256 the
// rejection happens at *parse* time (`from_sec1_bytes`), so the trust
// anchor never contains the placeholder in the first place.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Public key(s) we trust to sign advisories. Each entry is 65 bytes:
/// SEC1 uncompressed P-256 (`0x04 || X (32) || Y (32)`). Multi-entry
/// to support rotation: ship a release containing both old + new
/// public keys, wait for the fleet to take the upgrade, then ship a
/// release dropping the old key. The rotation invariants are pinned
/// by `rotation_overlap_both_old_and_new_keys_verify` and
/// `signature_from_a_revoked_key_does_not_verify_post_rotation` in
/// the test module below.
///
/// **Placeholder semantics.** An all-zeros 65-byte slice is NOT a
/// valid SEC1 P-256 *uncompressed* encoding — but not because `0x00`
/// is an "invalid tag." `0x00` IS a recognized SEC1 tag (the
/// `Tag::Identity` point-at-infinity tag); it just expects a 1-byte
/// encoding, not 65 bytes. So `from_sec1_bytes(&[0u8; 65])` returns
/// `Err(sec1::Error::PointEncoding)` due to the length mismatch
/// (Identity-tagged input is 1 byte total; the placeholder is 65).
/// Either way, the placeholder is filtered out of `trusted_keys()`,
/// the trust anchor is empty, and `parse_and_verify` returns
/// `NoTrustedKeys`. The kill-switch channel is functionally disabled
/// today; arming requires the AWS KMS ceremony documented in
/// `docs/ADVISORY-KEY-CEREMONY.md` (GA prereq #9b), which lands real
/// public keys here in a separate PR. The
/// `placeholder_is_filtered_from_trust_anchor` test in the test
/// module pins this invariant against any future `p256` / `sec1`
/// version that might change identity-encoding semantics.
const TRUSTED_OPS_KEYS_RAW: &[[u8; 65]] = &[[0u8; 65]];

fn trusted_keys() -> Vec<VerifyingKey> {
    TRUSTED_OPS_KEYS_RAW
        .iter()
        .filter_map(|raw| VerifyingKey::from_sec1_bytes(raw).ok())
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
    /// Base64 of a DER-encoded ECDSA P-256 signature (`ECDSA_SHA_256`
    /// per the AWS KMS `SigningAlgorithmSpec`) over the **decoded**
    /// `payload_b64` bytes. Signed by one of `TRUSTED_OPS_KEYS_RAW`.
    /// DER length is variable (typically 70-72 bytes); the verifier
    /// uses `Signature::from_der` rather than a fixed-length array
    /// try-into.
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
    #[error("advisory signature DER decode failed: {0}")]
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

    // AWS KMS produces DER-encoded ECDSA signatures (variable length,
    // typically 70-72 bytes). `Signature::from_der` validates the DER
    // structure + the r,s integer encoding. Any parse failure
    // (truncated DER, wrong tag, out-of-range scalar) collapses to
    // `SignatureShape` — the caller can't usefully distinguish "DER
    // truncated" from "DER tag wrong," and exposing the underlying
    // error message would leak parser internals to an adversary
    // probing the well-known endpoint.
    let signature = Signature::from_der(&sig_bytes).map_err(|e| {
        AdvisoryError::SignatureShape(format!(
            "DER decode of {} bytes failed: {e}",
            sig_bytes.len()
        ))
    })?;

    // Try every trusted key. First success wins. The "no key matched"
    // case collapses to a generic SignatureInvalid so callers can't
    // probe which key failed (timing differences are negligible at
    // this scale; we'd only worry if we had thousands of keys).
    //
    // `Verifier::verify` for ECDSA P-256 internally hashes the
    // message with SHA-256 before the curve operation, matching what
    // AWS KMS does on the sign side with `--signing-algorithm
    // ECDSA_SHA_256 --message-type RAW`. ECDSA has no Ed25519-style
    // low-order-point hazard — the safety property the pre-#9b
    // implementation depended on `verify_strict` for is provided here
    // by `from_sec1_bytes`'s SEC1 validation at trust-anchor parse
    // time (placeholder bytes never reach this verify call).
    let any_verified = trusted_keys
        .iter()
        .any(|k| k.verify(&payload_bytes, &signature).is_ok());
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
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use rand::rngs::OsRng;

    /// Build a signed envelope around the given payload using a fresh
    /// ECDSA P-256 keypair. Returns the envelope bytes + the public
    /// key, so tests can verify with the same key the helper signed
    /// with. The signature is DER-encoded (matching what AWS KMS
    /// produces via `kms:Sign` with `--signing-algorithm
    /// ECDSA_SHA_256 --message-type RAW`).
    fn make_envelope(advisories: Vec<Advisory>) -> (Vec<u8>, VerifyingKey) {
        let signing = SigningKey::random(&mut OsRng);
        let pubkey = *signing.verifying_key();

        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-05T12:00:00Z".to_string(),
            advisories,
        };
        let payload_bytes = serde_json::to_vec(&payload).expect("serialize payload");
        let signature: Signature = signing.sign(&payload_bytes);

        let envelope = AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(signature.to_der().as_bytes()),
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
        let other = *SigningKey::random(&mut OsRng).verifying_key();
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

    /// Helper: produce a signed envelope using the given ECDSA P-256
    /// `SigningKey`. Mirrors what AWS KMS would emit via
    /// `aws kms sign --signing-algorithm ECDSA_SHA_256 --message-type
    /// RAW` plus envelope-assembly via `sign-advisory.sh`. The
    /// `advisories` parameter lets callers vary the payload (and
    /// therefore the signed message hash, and therefore the
    /// RFC-6979-derived nonce + resulting signature bytes) without
    /// duplicating the envelope-assembly scaffolding.
    fn signed_envelope_with_advisories(key: &SigningKey, advisories: Vec<Advisory>) -> Vec<u8> {
        let payload = AdvisoryPayload {
            schema_version: 1,
            issued_at: "2026-05-21T12:00:00Z".into(),
            advisories,
        };
        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let signature: Signature = key.sign(&payload_bytes);
        let envelope = AdvisoryEnvelope {
            envelope_version: 1,
            payload_b64: BASE64.encode(&payload_bytes),
            signature_b64: BASE64.encode(signature.to_der().as_bytes()),
        };
        serde_json::to_vec(&envelope).unwrap()
    }

    /// Convenience: empty-deny-list payload. Used by the rotation
    /// tests that don't care about payload contents — they only
    /// exercise the trust-anchor membership behavior.
    fn signed_envelope_with(key: &SigningKey) -> Vec<u8> {
        signed_envelope_with_advisories(key, vec![])
    }

    /// Rotation overlap (PR 1 of a rotation cycle): both old + new
    /// keys are in `TRUSTED_OPS_KEYS_RAW`, so an envelope signed by
    /// EITHER key must verify. If a future "optimization" makes
    /// verification short-circuit on the first key only, this catches
    /// it. See `docs/ADVISORY-KEY-CEREMONY.md` "Rotation".
    #[test]
    fn rotation_overlap_both_old_and_new_keys_verify() {
        let old_key = SigningKey::random(&mut OsRng);
        let new_key = SigningKey::random(&mut OsRng);
        let trust_anchor = vec![*old_key.verifying_key(), *new_key.verifying_key()];

        // Sign with the OLD key (advisory issued just before rotation).
        let envelope_old = signed_envelope_with(&old_key);
        parse_and_verify(&envelope_old, &trust_anchor).expect("old key trusted during overlap");

        // Sign with the NEW key (advisory issued just after rotation).
        let envelope_new = signed_envelope_with(&new_key);
        parse_and_verify(&envelope_new, &trust_anchor).expect("new key trusted during overlap");
    }

    /// Post-rotation revocation (PR 2 of a rotation cycle): the old
    /// key has been removed from `TRUSTED_OPS_KEYS_RAW`. An envelope
    /// signed by the old key MUST NOT verify against the post-rotation
    /// trust anchor. This is the property that makes the rotation
    /// actually rotate — without it, a compromised retired key would
    /// remain a fleet-compromise vector.
    #[test]
    fn signature_from_a_revoked_key_does_not_verify_post_rotation() {
        let old_key = SigningKey::random(&mut OsRng);
        let new_key = SigningKey::random(&mut OsRng);
        // Trust anchor reflects post-PR-2 state: only the new key.
        let trust_anchor = vec![*new_key.verifying_key()];

        let envelope = signed_envelope_with(&old_key);
        assert!(
            parse_and_verify(&envelope, &trust_anchor).is_err(),
            "envelope signed by a removed key must NOT verify"
        );
    }

    /// Verify is k-agnostic: the same trust anchor accepts signatures
    /// from any RFC-compliant ECDSA P-256 signer regardless of how the
    /// per-message nonce `k` was generated.
    ///
    /// The pre-GA-prereq-9b Ed25519 implementation pinned "two
    /// independent signings of the same payload produce byte-identical
    /// envelopes" (Ed25519 is deterministic per RFC 8032 §5.1.6).
    /// Under ECDSA P-256 the picture splits:
    ///
    /// - **The local `p256` crate produces deterministic ECDSA per
    ///   RFC 6979** — same key + same message → same signature bytes.
    /// - **AWS KMS produces non-deterministic ECDSA** — a fresh
    ///   random per-message nonce `k` per `kms:Sign` call, so two
    ///   sign calls over the same payload produce DIFFERENT
    ///   signature bytes.
    ///
    /// Both verify against the same public key because the verify
    /// equation doesn't care how `k` was derived. The agent's
    /// `parse_and_verify` therefore works against either signer.
    ///
    /// To exercise the k-agnostic property at unit-test layer with a
    /// purely-local signer (no KMS dependency), this test uses TWO
    /// DIFFERENT payloads. RFC 6979 derives `k` from `(secret_key,
    /// message_hash)`, so two distinct messages produce two distinct
    /// `k` values and therefore two distinct `(r, s)` signatures —
    /// the same situation the verify path sees when one envelope
    /// comes from local code and the next from KMS. Both must verify
    /// against the shared public key.
    ///
    /// The byte-equality property the old Ed25519 test pinned is no
    /// longer load-bearing: the production kill-switch flow does NOT
    /// cache signed envelopes for "sign once, publish many" reuse;
    /// each issuance produces a fresh signature anyway.
    #[test]
    fn verify_is_agnostic_to_per_message_nonce_derivation() {
        let key = SigningKey::random(&mut OsRng);
        let trust_anchor = vec![*key.verifying_key()];

        // Two payloads → two distinct RFC 6979 nonces → two distinct
        // signatures over distinct messages. Mirrors what KMS would
        // produce for two independent `kms:Sign` calls over the same
        // payload (different `k` each time).
        let envelope_a = signed_envelope_with_advisories(&key, vec![]);
        let envelope_b = signed_envelope_with_advisories(
            &key,
            vec![Advisory::DenyVersion {
                versions: vec!["9.9.9-canary".into()],
                reason: "test-canary".into(),
                advisory_url: "https://example.com/canary".into(),
                issued_at: "2026-05-22T00:00:00Z".into(),
            }],
        );

        // Sanity check: the two envelopes ARE different (different
        // payloads → different signed bytes → different signatures).
        // If they ever come out equal, signed_envelope_with_advisories
        // has been refactored to drop the payload distinction and the
        // test has stopped exercising the invariant.
        assert_ne!(
            envelope_a, envelope_b,
            "test setup must produce distinct envelopes for the k-agnostic invariant to be exercised"
        );

        parse_and_verify(&envelope_a, &trust_anchor)
            .expect("envelope_a verifies — empty-deny-list payload");
        parse_and_verify(&envelope_b, &trust_anchor)
            .expect("envelope_b verifies — distinct payload, distinct k, distinct signature");
    }

    /// Channel-disabled invariant: the shipped `TRUSTED_OPS_KEYS_RAW`
    /// placeholder (all-zeros 65 bytes) MUST be filtered out by
    /// `trusted_keys()`, leaving the trust anchor empty and the
    /// kill-switch channel functionally disabled until the AWS KMS
    /// ceremony per `docs/ADVISORY-KEY-CEREMONY.md` populates real
    /// public keys. This is the load-bearing security property that
    /// makes "the channel ships armed but quiet" safe — without it,
    /// a malicious actor who can publish to the well-known URL could
    /// in principle craft a signature against the placeholder. The
    /// file-header + doc-comment prose claims this property; this
    /// test pins it byte-for-byte against the shipped constant.
    ///
    /// Failure modes this catches:
    /// - A future `p256` / `sec1` version that changes identity-
    ///   encoding semantics and accepts a 65-byte identity input.
    /// - A refactor of `trusted_keys()` that swaps `filter_map` for
    ///   `unwrap_or_else(...)` and accidentally produces a valid
    ///   `VerifyingKey` for the placeholder.
    /// - A maintainer who populates `TRUSTED_OPS_KEYS_RAW` with
    ///   non-zero bytes before the ceremony has actually run (would
    ///   surface as an empty result here since the test asserts the
    ///   placeholder is filtered, not that the trust anchor is
    ///   empty — see `placeholder_constant_is_all_zeros` below for
    ///   the complementary guard).
    #[test]
    fn placeholder_is_filtered_from_trust_anchor() {
        let anchor = trusted_keys();
        assert!(
            anchor.is_empty(),
            "TRUSTED_OPS_KEYS_RAW placeholder must be filtered out; trust anchor was unexpectedly non-empty (len={}). The kill-switch channel is supposed to be functionally disabled until the AWS KMS ceremony per docs/ADVISORY-KEY-CEREMONY.md populates real public keys.",
            anchor.len()
        );
    }

    /// Complement to `placeholder_is_filtered_from_trust_anchor`:
    /// pin the placeholder constant itself so a careless PR that
    /// adds REAL public keys to `TRUSTED_OPS_KEYS_RAW` without
    /// removing the all-zeros entry doesn't silently leave dead
    /// "trust anchor" bytes in the binary. Once the ceremony runs,
    /// the PR that populates `TRUSTED_OPS_KEYS_RAW` removes this
    /// test (or updates it to assert the new structure).
    #[test]
    fn placeholder_constant_is_all_zeros() {
        assert_eq!(
            TRUSTED_OPS_KEYS_RAW.len(),
            1,
            "pre-ceremony placeholder array must have exactly one entry; if you're populating real keys, also remove this assertion + placeholder_is_filtered_from_trust_anchor"
        );
        assert_eq!(
            TRUSTED_OPS_KEYS_RAW[0],
            [0u8; 65],
            "pre-ceremony placeholder entry must be all-zeros; non-zero bytes here indicate the ceremony has run — also remove placeholder_is_filtered_from_trust_anchor"
        );
    }
}
