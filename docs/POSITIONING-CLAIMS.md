# Positioning claims — what's true today, what's true at GA

A claim-by-claim ledger for security-architect and CISO reads. Each row maps a piece of marketing copy to the code path or doc section that backs it, plus an honest "today" vs "GA" delta so the buyer's security team doesn't catch a gap during diligence.

> "Today" = master branch as of 2026-05-01 (Phase A.6 + Phase A.2 vendored hooks-off).
> "GA" = post-Phase A.3 (`CryptoStorage` proxy fork, byte-exact crypto in Rust, agent as canonical UAK store).

---

## 1. "Windows Hello-gated, hardware-bound credential"

| | Status | Backing |
|---|---|---|
| **Today** | ✅ True | Agent persists a `DeviceRecord` (X25519 + Ed25519) wrapped by an AES-GCM-256 key derived from a deterministic RSA-2048 signature performed by a Hello-gated `KeyCredentialManager` credential. Source: [`agent/src-tauri/src/tpm.rs`](../agent/src-tauri/src/tpm.rs), [`agent/src-tauri/src/storage.rs::TpmKeyStore`](../agent/src-tauri/src/storage.rs). Threat-model coverage: [`docs/SECURITY-ARCHITECTURE.md §5.3`](SECURITY-ARCHITECTURE.md), §7.1, §7.2. |
| **GA** | ✅ True (broader) | Same TPM binding, but the Hawcx UAK itself lives only in the agent — no IndexedDB copy, no WebCrypto in-browser keypair. Survives Incognito, browser-data wipes, profile resets. Source: [`docs/SECURITY-ARCHITECTURE.md §11`](SECURITY-ARCHITECTURE.md). |

**Safe phrasing today:** "Windows Hello-gated, TPM-wrapped device record bound to the Hawcx ZKA credential."
**Safe phrasing at GA:** "Hawcx ZKA credential lives in the TPM, gated by Windows Hello. The credential never leaves the device."

---

## 2. "Phishing-resistant"

| | Status | Backing |
|---|---|---|
| **Today** | 🟡 Partial | The agent's `DeviceRecord` is non-exportable (TPM credential is non-extractable; DPAPI is per-user). But the IDP-trusted UAK is still WebCrypto + IndexedDB and is *not* hardware-bound — phishing resistance there is browser-class, not TPM-class. The Hello pre-gate raises the bar but doesn't close the gap. |
| **GA** | ✅ True | Post-A.3 the UAK is the TPM-wrapped key. Signature requires a live Hello gesture; remote signing without local presence is impossible. Equivalent to FIDO2 hardware-key UV under WebAuthn AAL3 guidance. |

**Safe phrasing today:** "Phishing-resistant Hello gate over a hardware-rooted device record."
**Safe phrasing at GA:** "Phishing-resistant by construction: the credential is non-exportable and signature requires Windows Hello on this device."

---

## 3. "AAL3 / NIST 800-63B compliance"

| | Status | Backing |
|---|---|---|
| **Today** | 🟡 AAL3-track | TPM-bound key + biometric/PIN UV satisfies multi-factor authenticator requirements (something-you-have + something-you-are). No formal attestation document exists yet. |
| **GA** | 🟡 AAL3-track | Same; would benefit from a documented authenticator profile mapping each AAL3 control to a specific code path / configuration. |

**Safe phrasing:** "AAL3-track posture — hardware-bound authenticator with biometric user verification on a managed endpoint." Avoid bare "AAL3" without a control-mapping addendum.

---

## 4. "Federated everywhere via OIDC/SAML — no Microsoft lock-in"

| | Status | Backing |
|---|---|---|
| **Today** | ✅ True | Agent issues a Hawcx authorization code → demo's `exchangeCodeTolerant` swaps for an OIDC ID token via `@hawcx/oauth-client`. Source: [`demo-app/server.js::exchangeCodeTolerant`](../demo-app/server.js). The agent has zero dependency on Entra ID, AAD, or any Microsoft identity surface. |
| **GA** | ✅ True | Unchanged. |

**Safe phrasing:** "Windows Hello stays local; the federated credential is yours." (Inverted from the defensive "no Microsoft lock-in.")

---

## 5. "Token-bound at issuance (pairs with DPoP)"

| | Status | Backing |
|---|---|---|
| **Today** | 🔭 Not yet | The agent issues an authorization code, not a DPoP-bound token. The DPoP binding is a separate workstream on the Hawcx OAuth surface. |
| **GA** | ✅ Designed | Once the agent owns the UAK, the DPoP proof can be signed by the same TPM-bound key the IDP trusted at issuance — the desktop credential becomes the DPoP key. Closes the thick-client gap. |

**Safe phrasing today:** "Roadmap: agent-held key signs DPoP proofs, binding tokens to the desktop credential at issuance."
**Don't claim:** "DPoP today" — it isn't.

---

## 6. "Zero-touch enrollment via existing Windows Hello provisioning"

| | Status | Backing |
|---|---|---|
| **Today** | 🟡 Almost | First-time enrollment requires one email OTP from the Hawcx IDP (the SDK drives this). After that, picker + Hello, no further enrollment ceremony. No FIDO2 hardware key roll-out, no separate device provisioning. Source: [`demo-app/login.js`](../demo-app/login.js) form-submit handler. |
| **GA** | 🟡 Same | The OTP first-touch is a Hawcx IDP policy decision, not an agent limitation. If the buyer wants pure Windows-Hello-only enrollment (e.g. via Entra-attested device claims), that's an IDP-side conversation. |

**Safe phrasing:** "Single email-OTP first-touch, then biometric thereafter — no helpdesk ceremony, no hardware-key rollout."

---

## 7. "Multi-tenant on one human"

| | Status | Backing |
|---|---|---|
| **Today** | ✅ True | Agent's `KeyStore` is keyed on `(config_id, email)`. One Windows session can serve multiple Hawcx tenants in one picker — work, personal, contractor — all gated by the same Hello gesture. Source: [`agent/src-tauri/src/storage.rs::list_accounts`](../agent/src-tauri/src/storage.rs), [`demo-app/login.js::renderAccountPicker`](../demo-app/login.js). |
| **GA** | ✅ True | Unchanged. |

**Safe phrasing:** "One Hello gesture, every Hawcx tenant. Entra can't do this — identity-per-Windows-account is the wrong primitive for B2B contractor / agency / marketplace users."

This is a *strong* differentiator that the original brief understated.

---

## 8. "Per-Windows-user isolation (shared / family devices)"

| | Status | Backing |
|---|---|---|
| **Today** | ✅ True (free from OS) | Three primitives are all per-Windows-user scoped — Hello templates, DPAPI master key, TPM credentials. A different Windows user on the same hardware physically cannot decrypt or impersonate. No agent code required. Source: [`CLAUDE.md`](../CLAUDE.md) "Multi-user biometric isolation on a shared device." |
| **GA** | ✅ True | Same. |

**Safe phrasing:** "OS-enforced isolation: each Windows user gets their own credential set; physically not unlockable by another local user. No software policy required."

---

## 9. "Network surface: zero exposure"

| | Status | Backing |
|---|---|---|
| **Today** | ✅ True | Loopback-only bind (`127.0.0.1:4443`); single-origin CORS allow-list; rustls TLS via aws-lc-rs; no inbound network listener on any non-loopback interface. Source: [`agent/src-tauri/src/server.rs`](../agent/src-tauri/src/server.rs), [`docs/SECURITY-ARCHITECTURE.md §8`](SECURITY-ARCHITECTURE.md). |
| **GA** | ✅ True | Same; with A.3 the localhost endpoint also gains per-call PKCE-style nonces to defend against allow-listed-origin XSS. |

**Safe phrasing:** "Loopback-only — no firewall changes, no inbound listener, no zero-trust proxy reconfiguration."

---

## 10. "Extends OPA / Rego policy to the endpoint"

| | Status | Backing |
|---|---|---|
| **Today** | 🟡 Indirect | The agent itself has no policy engine; it produces a Hawcx authorization code that the IDP's OPA policies evaluate. The desktop session inherits whatever the IDP enforces. The agent does *not* run local Rego, and shouldn't — that would be a vector for tamper. |
| **GA** | 🟡 Indirect | Same. The framing should be "extends the IDP's OPA enforcement *to* the desktop session" — the agent is a credential delivery surface, not a policy point. |

**Safe phrasing:** "Desktop sessions are evaluated by the same OPA policies that gate every other Hawcx session — the agent is the credential pipe, not a separate trust domain."

---

## 11. "SOC 2 / ZKA audit story extension"

| | Status | Backing |
|---|---|---|
| **Today** | ✅ True | The agent's logging discipline mirrors the rest of the Hawcx stack: never log key material, decrypted bytes, signature bytes, or full challenges. Source: [`docs/SECURITY-ARCHITECTURE.md §9`](SECURITY-ARCHITECTURE.md), [`CLAUDE.md`](../CLAUDE.md) "Logging discipline." |
| **GA** | ✅ True | Same; A.3 adds key-operation audit log emit (sign / generate / delete) so SOC 2 evidence collection covers desktop sign events. |

**Safe phrasing:** "Same logging discipline as the rest of the Hawcx stack. Desktop sign events flow into the existing audit pipeline at GA."

---

## At-a-glance defensibility matrix

| Claim | Today | At GA |
|---|---|---|
| Hello-gated, TPM-wrapped device record | ✅ | ✅ |
| Hardware-bound credential the IDP trusts | 🟡 (parallel) | ✅ (canonical) |
| Phishing-resistant by construction | 🟡 | ✅ |
| AAL3-track posture | 🟡 | 🟡 (needs control map) |
| OIDC/SAML federation, no MS lock-in | ✅ | ✅ |
| DPoP token-binding at issuance | 🔭 | ✅ |
| Zero-touch enrollment (Hello-only) | 🟡 (1 OTP first-touch) | 🟡 (same) |
| Multi-tenant on one human | ✅ | ✅ |
| Per-Windows-user isolation | ✅ | ✅ |
| Loopback-only network surface | ✅ | ✅ |
| OPA / Rego enforcement on desktop | 🟡 (via IDP) | 🟡 (via IDP) |
| SOC 2 audit-log continuity | ✅ | ✅ |

Legend: ✅ defensible as written · 🟡 defensible with the framing in the corresponding section above · 🔭 roadmap, do not claim today.

---

## Recommended use of this sheet

- **Sales conversations:** lead with rows 1, 4, 7, 8, 9 — those are unambiguous wins today and read clean to a security reviewer.
- **Architect deep-dives:** be ready to walk through rows 2, 3, 5 with the "today vs. GA" framing — over-claiming on phishing-resistance or AAL3 will draw friction that the careful framing avoids.
- **Roadmap conversations:** rows 5 (DPoP) and 1/2 at GA scope are where the desktop story matures. Frame Phase A.3 as the unlock for the boldest claims, not a precondition for the value today.
