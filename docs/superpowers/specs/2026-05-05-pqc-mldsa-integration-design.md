# PQC integration — ML-DSA-65 spike + composite hybrid on the advisory channel

**Status:** draft
**Author:** Selva Kumaraswamy, CTO
**Drafted via:** brainstormed with Claude on 2026-05-05
**Touches:** `agent/src-tauri/src/advisories.rs`, `agent/src-tauri/Cargo.toml`, new module `agent/src-tauri/src/pqc.rs`

---

## 1. Goal

Stand up a usable, tested ML-DSA-65 building block in the agent (the **A spike**) and ship the first production-grade post-quantum signature verification on a surface we own end-to-end (**C-narrow** — the kill-switch advisory channel).

The customer-visible artefact: the agent's advisory channel becomes **composite hybrid** — every advisory payload must verify under *both* an Ed25519 trust root *and* an ML-DSA-65 trust root before it is honoured. A break of either algorithm in isolation no longer compromises the kill-switch.

The internal artefact: a small, well-isolated `pqc` module (`keygen` + `sign` + `verify` over ML-DSA-65) with NIST KAT (Known Answer Test) coverage and an in-CI cross-implementation check, so future PQ surfaces (an agent-signed device-revoke ack, the IDP-challenge signing path) can adopt it without re-litigating algorithm choice or crate selection.

## 2. Non-goals

- **End-to-end PQ on the IDP-challenge signing path.** That requires `hx_auth` to grow a parallel ML-DSA verifier and a `algorithm_type` discriminator on `DeviceRecord`. Out of scope for this spec; tracked separately as a future "Phase B" effort.
- **Agent-side ML-DSA *signing* surface.** The agent does not produce ML-DSA signatures in this work — verify-only. No DPAPI/TPM-wrapped ML-DSA private key, no `DeviceRecord` schema bump, no key-custody story for an outbound PQ signature. (When a real consumer of agent-signed PQ messages appears, we'll do that work then.)
- **ML-DSA parameter sets other than ML-DSA-65.** No 44, no 87. Single parameter set keeps test surface minimal.
- **Kyber / ML-KEM (PQ key exchange).** Different problem (KEM, not signature) and different surface (TLS / ECDH). Out of scope.
- **Signing-side key custody for the publisher.** *Where* Hawcx ops generates and protects the ML-DSA-65 signing key (HSM, KMS, air-gapped laptop, etc.) is an ops decision. The agent only consumes the public side. The spec defines the trust-root pubkey constant + rotation mechanism but stays silent on the publisher's HSM choice.
- **Replacing the existing Ed25519 trust root on the advisory channel.** Composite hybrid means *both* keep verifying. Removing Ed25519 is a future deprecation event, gated on fleet adoption telemetry; explicitly out of scope.

## 3. Sub-decisions (locked during scoping)

| Q | Decision |
|---|---|
| **Scope** | A (spike) + C-narrow (verify-only on advisory channel). |
| **Parameter set** | **ML-DSA-65** (NIST Cat 3, ~AES-192 equivalent). 1952 B pubkey, ~3293 B signature. |
| **Hybrid posture** | **Composite** — payload carries both `sig_ed25519` and `sig_mldsa65`; verifier requires *both* to succeed in steady state (Phase 2). Phase 1 (this PR) keeps the gate behind a const flag so the cutover is a separate, smaller release. Defence in depth against single-algorithm failure. |
| **Rollout phases** | **Phase 1**: publisher dual-signs, agent verifies Ed25519 only (this PR ships in this state — `aws-lc-rs` ML-DSA verify wired in but the require-both gate is feature-flagged off until publisher is dual-signing reliably). **Phase 2**: agent requires both (flip the feature flag, ship MSI). **Phase 3** (out of scope, future): drop Ed25519 entirely. |
| **Trust root key id** | Both `sig_ed25519` and `sig_mldsa65` carry a `key_id` string so future rotation does not require binary surgery. Agents match `key_id` against the embedded multi-key trust root (mirroring the existing `Vec<VerifyingKey>` rotation pattern in `advisories.rs::trusted_keys`). |
| **Primary crate** | **`aws-lc-rs`** (already a transitive dep via `rustls = { features = ["aws-lc-rs"] }`). Adds zero new C-toolchain surface on Windows MSVC. Same FIPS posture as the rest of the agent's TLS stack. |
| **Cross-check crate** | RustCrypto `ml-dsa` as a `dev-dependencies` only. NIST KAT vectors run through both; cross-impl byte-equality test runs every CI build. Not shipped in the binary. |
| **Module placement** | New `agent/src-tauri/src/pqc.rs` — keygen, sign, verify, KAT-driven test surface. `advisories.rs` consumes only the verify entry point. |
| **Wire format change** | `AdvisoryEnvelope` gains optional `sig_mldsa65_b64`, optional `sig_ed25519_key_id`, optional `sig_mldsa65_key_id`. **Existing `signature_b64` field stays** — both for byte-stability of payloads signed in Phase 1 and so older agents (pre-this-PR) still verify Ed25519 and run normally. `envelope_version` stays at `1`; v2 is reserved for a future breaking change. |
| **Trust root storage** | Two parallel `&[u8; N]` arrays embedded in `advisories.rs` (or moved to a small `trust_roots.rs`): one for the Ed25519 keys (already exists), one new for ML-DSA-65 keys. Each entry tagged with a `key_id` string. Production keys land in PR-8 (placeholder + alongside the existing Ed25519 placeholder until then). |

## 4. Architecture

### 4.1 Module layout

```
agent/src-tauri/src/
├── pqc.rs                    NEW — ML-DSA-65 keygen/sign/verify wrapper around aws-lc-rs.
│                                   Pure functions, no I/O, no Tauri/agent state. Easy to unit test.
├── advisories.rs             EDITED — composite-verify path. Existing Ed25519 path preserved.
├── trust_roots.rs            OPTIONAL — split the embedded pubkey constants out of advisories.rs
│                                        if the file gets cluttered. Mechanical refactor; defer if no-op.
└── ...
```

### 4.2 `pqc.rs` API surface

```rust
// Pure-Rust, no dependencies on the rest of the agent.
//
// Name: ML-DSA-65 (FIPS 204). NIST security category 3.
//
// Pubkey:    1952 bytes
// Signature: ~3293 bytes (variable; the spec gives an upper bound but most
//            sigs are exactly that length — we encode at upper bound).
// Privkey:   4032 bytes (NOT used in this milestone — verify-only).

pub const ML_DSA_65_PUBKEY_LEN: usize = 1952;
pub const ML_DSA_65_SIG_MAX_LEN: usize = 3309;  // FIPS 204 §4 upper bound

#[derive(Debug, thiserror::Error)]
pub enum PqcError {
    #[error("ml-dsa-65 verify failed")]
    VerifyFailed,
    #[error("ml-dsa-65 pubkey wrong byte length: got {0}, expected {ML_DSA_65_PUBKEY_LEN}")]
    PubkeyShape(usize),
    #[error("ml-dsa-65 signature byte length out of range: got {0}")]
    SigShape(usize),
    #[error("aws-lc-rs internal error: {0}")]
    Backend(String),
}

/// Verify-only entry point used by `advisories.rs`. The signing-side counterpart
/// (`sign_mldsa65`) lives in this module too, gated under `#[cfg(test)]` plus
/// behind a `pub(crate)` boundary so no production caller can sign with it
/// — this keeps the agent verify-only without removing the API surface needed
/// by the spike's KAT tests.
pub fn verify_mldsa65(
    pubkey: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError>;

#[cfg(test)]
pub(crate) fn keygen_mldsa65() -> (Vec<u8>, Vec<u8>);  // (pub, priv)

#[cfg(test)]
pub(crate) fn sign_mldsa65(privkey: &[u8], message: &[u8]) -> Result<Vec<u8>, PqcError>;
```

The `#[cfg(test)]`-gated keygen + sign are deliberate. They give the in-tree test suite full lifecycle coverage (generate → sign → verify, plus KAT round-trips) without exposing a "this agent can sign with ML-DSA" capability to production callers. When we later add a real signing surface (a future "Phase B" or a device-revoke ack endpoint), promoting these to `pub` is a one-line change.

### 4.3 Advisory envelope schema (v1, additive)

**Existing v1 (unchanged from PR-3):**

```json
{
  "envelope_version": 1,
  "payload_b64": "<base64 of canonical inner JSON>",
  "signature_b64": "<base64 of Ed25519 signature over decoded payload bytes>"
}
```

**This PR — additive, all new fields optional, v1 stays at 1:**

```json
{
  "envelope_version": 1,
  "payload_b64": "<base64 of canonical inner JSON>",
  "signature_b64": "<base64 of Ed25519 signature — STILL REQUIRED>",
  "sig_ed25519_key_id": "ops-2026-q2",
  "sig_mldsa65_b64": "<base64 of ML-DSA-65 signature over decoded payload bytes>",
  "sig_mldsa65_key_id": "ops-mldsa-2026-q2"
}
```

**Rust shape (`AdvisoryEnvelope`):**

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryEnvelope {
    pub envelope_version: u32,
    pub payload_b64: String,

    /// Ed25519 signature. Required in Phase 1 *and* Phase 2 — composite hybrid
    /// means both must verify, so dropping this field would break the trust model.
    pub signature_b64: String,

    /// Trust-root key id for the Ed25519 signature. None → use any trusted key
    /// (legacy fallback for envelopes written before key_id was introduced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_ed25519_key_id: Option<String>,

    /// Base64 of the ML-DSA-65 signature over the **decoded** payload_b64 bytes.
    /// Phase 1: optional in payloads; agent logs but does not require.
    /// Phase 2: required (absence ⇒ SignatureInvalid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_mldsa65_b64: Option<String>,

    /// Trust-root key id for the ML-DSA-65 signature. Same semantics as sig_ed25519_key_id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_mldsa65_key_id: Option<String>,
}
```

### 4.4 Phased rollout — what verifies what, when

| Phase | Publisher dual-signs? | Agent ML-DSA verify? | Composite required? | Behaviour |
|---|:---:|:---:|:---:|---|
| **0** (today) | no | no | no | Single Ed25519 sig. |
| **1** (this PR ships here) | **yes** | **yes (best-effort)** | **no — feature-flagged off** | New agents log ML-DSA verify result. Decision is still gated on Ed25519 alone. Old agents (pre-this-PR) ignore the new fields and run normally. |
| **2** (later release, behind a const flip) | yes | yes | **yes — composite required** | New agents reject if either Ed25519 fails *or* ML-DSA fails *or* `sig_mldsa65_b64` is absent. |
| **3** (long-term, out of scope) | ML-DSA only | yes | n/a (only ML-DSA) | Ed25519 dropped. |

**Why feature-flag the require-both gate.** The kill-switch is an incident-response tool. Forcing a composite verify in the same MSI that introduces ML-DSA support couples two failure domains: a bug in the new ML-DSA verify path, or a publisher mistake on the ML-DSA signing key, would knock the kill-switch out of service across the fleet. Flipping the flag in a separate, smaller follow-up release (after we've watched the in-the-wild "best effort" telemetry for a release cycle) splits those risks.

The flag is a `const REQUIRE_MLDSA65: bool = false;` in `advisories.rs`. Phase 2 = land a 1-line PR flipping it to `true`.

### 4.5 Verify path (Phase 2 reference)

```
parse_and_verify(bytes, trust_roots) {
    envelope = serde_json::from_slice(bytes)?;
    payload  = base64::decode(envelope.payload_b64)?;

    // ----- Ed25519 leg -----
    sig_ed   = base64::decode(envelope.signature_b64)?;
    ed_key   = trust_roots.ed25519.lookup(envelope.sig_ed25519_key_id)?;
    ed_key.verify_strict(&payload, &sig_ed)
        .map_err(|_| AdvisoryError::SignatureInvalid)?;

    // ----- ML-DSA-65 leg -----
    if REQUIRE_MLDSA65 {
        let sig_pq = base64::decode(envelope.sig_mldsa65_b64.ok_or(SignatureInvalid)?)?;
        let pq_key = trust_roots.mldsa65.lookup(envelope.sig_mldsa65_key_id)?;
        pqc::verify_mldsa65(pq_key, &payload, &sig_pq)
            .map_err(|_| AdvisoryError::SignatureInvalid)?;
    } else if let Some(sig_pq_b64) = &envelope.sig_mldsa65_b64 {
        // Phase 1: best-effort — log the result but don't gate on it.
        let sig_pq = base64::decode(sig_pq_b64)?;
        match trust_roots.mldsa65.lookup(envelope.sig_mldsa65_key_id) {
            Ok(pq_key) => match pqc::verify_mldsa65(pq_key, &payload, &sig_pq) {
                Ok(())  => tracing::info!("ml-dsa-65 advisory verify OK (best-effort)"),
                Err(e) => tracing::warn!(error = %e, "ml-dsa-65 advisory verify FAILED (best-effort)"),
            },
            Err(_) => tracing::warn!("ml-dsa-65 key_id not in trust root (best-effort)"),
        }
    }

    serde_json::from_slice(&payload).map_err(AdvisoryError::Payload)
}
```

The structure mirrors what's already in `advisories.rs::parse_and_verify` — additive only.

## 5. Crate plumbing

### 5.1 `Cargo.toml` changes

```toml
# Phase A.7 — post-quantum signature verify on the advisory channel.
# aws-lc-rs is already a transitive dep via rustls (with feature `aws-lc-rs`).
# Promote to a direct dep so we can opt into the ML-DSA-65 surface. The exact
# version pin and feature flag (likely `unstable` while ML-DSA APIs settle)
# get nailed down in the spike's first commit — see §9 open item 1.
aws-lc-rs = { version = "<verified-in-spike>", features = ["<verified-in-spike>"] }

[dev-dependencies]
ml-dsa = "<verified-in-spike>"   # RustCrypto pure-Rust impl. Cross-check only; not shipped.
```

**Open item, validated in the spike:** the exact `aws-lc-rs` version + feature flag that exposes ML-DSA-65 keygen/sign/verify. As of late 2025 this lives behind an `unstable` feature; by the time this lands, it may have stabilised. The spike's first step is a tiny binary that imports `aws_lc_rs::pq::ml_dsa::ML_DSA_65` (or whatever the final path is), generates a keypair, signs a known message, and verifies — confirming the API surface before the rest of the work proceeds.

### 5.2 Why not RustCrypto `ml-dsa` as primary

Considered and rejected for shipped code:
- `ml-dsa` is pure Rust (audit win) but is not FIPS-validated and has had less production exposure.
- The agent already trusts `aws-lc-rs` for TLS via rustls. Adding a *second* PQ-grade crypto provider doubles the audit surface for no operational benefit.
- The cross-impl test (`ml-dsa` in `dev-dependencies`) gives us the "second-source check" benefit without the dual-provider tax.

If `aws-lc-rs` ML-DSA-65 turns out to be unstable / buggy / behind an inaccessible feature flag, **fall back to RustCrypto `ml-dsa` as primary** — recorded as a contingency, not the plan.

## 6. Tests

| Test | Mechanism | Lives in |
|---|---|---|
| **NIST KAT — verify** | Pull the FIPS 204 KAT vectors (publicly available, ~50 messages × 4 categories), assert `pqc::verify_mldsa65` returns `Ok(())` for each. | `pqc.rs::tests` |
| **NIST KAT — sign + verify round-trip** | For each KAT, sign with `pqc::sign_mldsa65` and compare to the KAT's expected signature byte-for-byte. (ML-DSA-65 is deterministic by default in FIPS 204; randomised signing is a separate mode.) | `pqc.rs::tests` |
| **Cross-impl equality** | Same 32 messages signed by both `aws-lc-rs` and RustCrypto `ml-dsa`; assert the byte-output matches. Catches subtle FIPS 204 deviations. | `pqc.rs::tests` (gated `#[cfg(test)]` since `ml-dsa` is a dev-dep) |
| **Composite verify success** | Build an `AdvisoryEnvelope` with valid Ed25519 + ML-DSA-65 sigs, call `parse_and_verify` with `REQUIRE_MLDSA65 = true`, expect `Ok(_)`. | `advisories.rs::tests` |
| **Composite verify rejects bad ML-DSA** | Same but with a bit-flipped ML-DSA signature; expect `Err(SignatureInvalid)`. | `advisories.rs::tests` |
| **Composite verify rejects missing ML-DSA when required** | Phase-2 envelope with no `sig_mldsa65_b64`; expect `Err(SignatureInvalid)`. | `advisories.rs::tests` |
| **Phase-1 best-effort accepts missing ML-DSA** | Same, with `REQUIRE_MLDSA65 = false`; expect `Ok(_)` and a logged warning. | `advisories.rs::tests` |
| **Phase-1 best-effort tolerates bad ML-DSA** | Bit-flipped ML-DSA + valid Ed25519; expect `Ok(_)` (Ed25519 still gates) and a logged warning. | `advisories.rs::tests` |
| **`key_id` rotation** | Trust root with two ML-DSA-65 pubkeys keyed `"old"` and `"new"`; envelope signed under `"new"`; expect `Ok(_)`. Then rotate the trust root to drop `"old"` and verify the same envelope still parses. | `advisories.rs::tests` |
| **Unknown `key_id`** | `sig_mldsa65_key_id = "stolen-key-2099"` not in trust root; expect `Err(SignatureInvalid)`. | `advisories.rs::tests` |
| **Backward-compat parsing** | Old v1 envelope (no `sig_mldsa65_*` fields at all); Phase-1 agent verifies and runs; Phase-2 agent rejects. | `advisories.rs::tests` |

`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` — all clean before merge, per project convention (`CLAUDE.md::Conventions`).

## 7. Migration / fleet considerations

- **Old agents see new payloads.** Phase 1 publisher dual-signs; old agents ignore the new fields (serde drops them silently — `AdvisoryEnvelope` does not use `deny_unknown_fields`, verified at [advisories.rs:72-81](agent/src-tauri/src/advisories.rs#L72-L81)) and continue verifying Ed25519 only. **No action required from old agents.**
- **New agents see old payloads.** Phase 1: best-effort path tolerates missing ML-DSA, logs a debug message, gates on Ed25519. Phase 2: rejects. So Phase 2 ships *after* the publisher has dual-signed for at least one full release cycle and we've verified via telemetry that no in-the-wild advisory file is single-signed.
- **Publisher signing rollout.** This spec doesn't mandate the publisher's signing infrastructure choices, but the dual-signing flow needs both keys available at signing time. Recommend Hawcx ops dual-sign in the same Makefile / CI step that produces the advisory file — single source of truth, no possibility of one signature being newer than the other.
- **Telemetry for the rollout decision.** Phase 1 agents emit a `tracing::info!` on every successful ML-DSA best-effort verify and a `tracing::warn!` on every failure. Aggregate via the existing log-shipping path (or, if there isn't one, surface the count in the dashboard's diagnostics tab — not strictly required for Phase 2 cutover, but useful).
- **Rotation drill.** Before Phase 2, validate the `key_id` rotation path end-to-end: ship a build with both `"ops-mldsa-2026-q2"` and `"ops-mldsa-2026-q3"` in the trust root; have ops sign an advisory under `"q3"`; confirm the agent verifies; then ship a build dropping `"q2"` and confirm the same advisory still verifies. This proves the rotation mechanism works *before* we have to use it under incident pressure.

## 8. Risks & mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| `aws-lc-rs` ML-DSA-65 API isn't accessible in the version we're pinned to / requires `unstable` feature that breaks downstream `rustls` crypto provider wiring | Medium | Spike's first task is API confirmation. Fallback: RustCrypto `ml-dsa` as primary (already CI-tested via cross-check). |
| ML-DSA-65 signing-side bug in `aws-lc-rs` produces signatures the agent verifies but the cross-check rejects (or vice versa) | Low | Cross-impl test catches this on every CI run. If it fires, halt the rollout and root-cause before merging. |
| Publisher signs the advisory file with a mismatched message hash between the two algorithms (e.g. signs `payload_b64` with one and decoded payload with the other) | Medium-low | Both signatures cover *the same* decoded `payload_b64` bytes — same input semantics as the existing Ed25519 signature, no new variability. Test coverage explicitly asserts both signatures are over `BASE64.decode(payload_b64)`. |
| Composite-verify gate (`REQUIRE_MLDSA65`) gets flipped before the publisher is ready | Medium | The flag is a Rust `const`, requiring an MSI rebuild to flip — not a runtime config. So the flip is intrinsically version-coupled to a release. Add a CI job that asserts `REQUIRE_MLDSA65 == false` on `main` until ops gives the cutover go-ahead. (One-line job; defer if low-friction.) |
| Old agents (pre-this-PR) eventually stop receiving advisories because the publisher bumps `envelope_version` | n/a — out of scope | Phase 1 keeps `envelope_version = 1`. Bumping to v2 is a future event, separate spec. |
| The advisory payload swells past some MTU or parse limit due to the ~3.3KB ML-DSA signature | Very low | Advisory file is delivered over HTTPS with no MTU concerns; `serde_json` has no payload size cap configured here; the `5s` `reqwest::timeout` at [advisories.rs:235](agent/src-tauri/src/advisories.rs#L235) is fine for ~10KB payloads. Document but don't engineer for it. |
| Confusion: someone reads the spec, sees "agent verifies ML-DSA-65", and asks why the IDP-challenge path still uses Ed25519 only | Certain | This spec, §1 + §2, calls out the boundary explicitly. Mention it in `CLAUDE.md` once shipped so future sessions don't re-litigate. |

## 9. Open items (resolve in spike, not blocking the spec)

1. **Exact `aws-lc-rs` API surface for ML-DSA-65.** Path of the type, name of the feature flag, error type. Spike's first commit answers this.
2. **NIST KAT vector source.** NIST CAVP publishes them; pick whether we vendor a small subset (~50 vectors per category) or fetch + verify a hash at build-time. Vendoring is simpler; ~50KB of test data is fine.
3. **Whether `trust_roots.rs` is worth splitting out.** Decide after seeing the diff. If `advisories.rs` grows past ~600 lines with the ML-DSA addition, split.
4. **Phase 1 telemetry channel.** `tracing::info!` is the local-log default; if we want fleet-aggregate stats before flipping Phase 2, plumb it through whatever log-shipping path exists (or add a dashboard counter). Defer until the spike is done — may not be needed if ops dual-signs from a single CI job and we trust their telemetry instead.

## 10. Where this *doesn't* change things

(Important for reviewers familiar with the rest of the agent.)

- **DeviceRecord schema.** Untouched. No `schema_version` bump.
- **Wire protocol with the IDP.** Untouched. `algorithm: "Ed25519"` everywhere.
- **TPM / NCrypt wiring.** Untouched. ML-DSA-65 keys never enter the TPM in this work.
- **Tray UI / dashboard.** Untouched (a future "PQ verify status" indicator could land in the dashboard's diagnostics tab; not required).
- **Demo app.** Untouched.
- **Phase A.6 self-integrity / restricted mode.** Composes cleanly: a failed advisory-verify still flips restricted mode the same way, the only change is *which* signatures must verify.

## 11. References

- FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA), NIST, 2024.
- NIST SP 800-208: Recommendation for Stateful Hash-Based Signature Schemes (and the broader hybrid migration playbook).
- Existing kill-switch advisory channel implementation: `agent/src-tauri/src/advisories.rs` (PR-3, commit `2ce7456`).
- `aws-lc-rs` crate documentation: <https://docs.rs/aws-lc-rs/> (verify ML-DSA path during spike).
- RustCrypto `ml-dsa` crate documentation: <https://docs.rs/ml-dsa/> (cross-check reference).
