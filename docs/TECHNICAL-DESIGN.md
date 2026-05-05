# Hawcx Desktop Agent — Technical Design

**A Windows-only desktop agent that gates web authentication on Windows Hello and owns a non-extractable, TPM-resident credential.**

| | |
|---|---|
| **Version** | 0.1.0 (active development) |
| **Status** | Pre-GA — Phase A.4 enrollment is canonical; opt-in dashboard window in pilot |
| **Document date** | 2026-05-04 |
| **Author** | Selva Kumaraswamy, CTO |
| **Audience** | Security architects, CISOs, platform engineers evaluating Hawcx |
| **Companion docs** | [`README.md`](../README.md) (developer entry point), [`ARCHITECTURE.md`](ARCHITECTURE.md) (module-level detail), [`SECURITY-ARCHITECTURE.md`](SECURITY-ARCHITECTURE.md) (full threat model), [`Hawcx_v1_Windows_Agent_Profile.md`](Hawcx_v1_Windows_Agent_Profile.md) (wire-level cryptographic profile) |

> This document consolidates the architecture, threat model, cryptographic profile, and operational characteristics into a single technical reference suitable for review by a customer's security team. It is honest about the POC status of certain components — see [§13 Current limitations](#13-current-limitations).

---

## Table of contents

1. [Executive summary](#1-executive-summary)
2. [Central security claim](#2-central-security-claim)
3. [System architecture](#3-system-architecture)
4. [Authentication flows](#4-authentication-flows)
5. [Cryptographic primitives](#5-cryptographic-primitives)
6. [Key management](#6-key-management)
7. [Storage layout](#7-storage-layout)
8. [Threat model](#8-threat-model)
9. [Operational characteristics](#9-operational-characteristics)
10. [Logging, privacy, telemetry](#10-logging-privacy-telemetry)
11. [Deployment & integration](#11-deployment--integration)
12. [Comparison with alternatives](#12-comparison-with-alternatives)
13. [Current limitations](#13-current-limitations)
14. [Roadmap](#14-roadmap)
15. [Appendix — algorithm constants](#15-appendix--algorithm-constants)

---

## 1. Executive summary

The Hawcx Desktop Agent is a Windows-only background daemon (Tauri 2 / Rust) that:

- **Owns a device-bound cryptographic credential** stored in the TPM as a non-extractable P-256 NCrypt key under the Microsoft Platform Crypto Provider.
- **Gates every web sign-in on Windows Hello.** The TPM does not release signing capability without a fresh biometric or PIN gesture.
- **Replaces browser-side credential storage.** The Hawcx Web SDK's User Authentication Key (UAK) is no longer kept in browser IndexedDB; the agent is the canonical store. This makes sign-in survive Incognito mode, browser-profile resets, and IndexedDB wipes.
- **Talks to the browser over loopback HTTPS** (`127.0.0.1:4443`) with a CORS allow-list pinned to the demo's two origins. The agent is invisible to the network — the listening socket does not bind a routable address.

What this means in practice: a Chrome user on a Windows 11 machine with Hello configured signs into a Hawcx-protected web application in roughly two seconds, with one biometric gesture, and the credential that proves it is them never leaves the TPM. Replace Chrome with Edge or Firefox, or open the same URL in an Incognito tab — same identity, same sub-three-second latency, same credential.

The agent is one component of the broader Hawcx ZKA (zero-knowledge authentication) protocol. The protocol's wire-level details — including the 2-of-2 XOR split between the agent's TPM-wrapped record and the IDP's per-session contribution — are specified in [`Hawcx_v1_Windows_Agent_Profile.md`](Hawcx_v1_Windows_Agent_Profile.md). This document focuses on the agent itself.

---

## 2. Central security claim

The agent upholds one claim. Every other property in this document supports it:

> **A signing operation against a Hawcx-issued challenge is impossible without (a) the original Windows user account being unlocked, (b) the enrolled human passing Windows Hello, and (c) the TPM physically present on this machine. None of those three preconditions can be bypassed in software. Removing the laptop's disk doesn't help; running as a different Windows user doesn't help; phishing doesn't help.**

The three preconditions correspond to three independent OS primitives that the agent layers:

| Precondition | Mechanism | What it defeats |
|---|---|---|
| **(a) Windows user unlocked** | DPAPI master key + per-user file ACLs on `%APPDATA%\Hawcx\agent\`. The agent runs in the user's session; its on-disk record is decryptable only by that user. | A different Windows user (incl. administrator) on the same machine |
| **(b) Hello passed** | `KeyCredentialManager` per-account credential whose signature is the input to the AES wrap-key derivation; `UserConsentVerifier` for the explicit presence-gate. | A malicious local process attempting to use the credential without user interaction |
| **(c) TPM present** | NCrypt P-256 key created in `MS_PLATFORM_CRYPTO_PROVIDER` with `NCRYPT_EXPORT_POLICY_PROPERTY = 0`. The private scalar is fused to this physical TPM. | Any attack that involves moving the credential to another machine — including disk-image exfiltration |

Section [§8 Threat model](#8-threat-model) walks through five named attacker scenarios and identifies which precondition each one fails to satisfy.

---

## 3. System architecture

```mermaid
flowchart LR
    subgraph Browser["Browser tab — http://localhost:3000<br/>(or any RP that integrates Hawcx)"]
        Demo["Web app"]
        SDK["@hawcx/core 2.4.1<br/>(vendored fork)"]
        Wrapper["sdk-wrapper<br/>HawcxDesktopPresence"]
    end

    subgraph Tray["User-facing agent surfaces (Tauri 2)"]
        TrayMenu["Tray menu<br/>Accounts · Lock now ·<br/>Open log · Copy diagnostics"]
        Dashboard["Dashboard window<br/>(Hello-gated, opt-in)<br/>Status · Accounts · Activity ·<br/>Settings · Engineering"]
    end

    subgraph Agent["hawcx-desktop-agent.exe — 127.0.0.1:4443 (loopback HTTPS only)"]
        HTTP["axum router<br/>/v1/*"]
        IPC["Tauri IPC<br/>dashboard_*"]
        Bio["biometric.rs<br/>UserConsentVerifier<br/>per-account 60s cache"]
        WrapKey["tpm.rs<br/>KeyCredentialManager<br/>(Hello-bound AES wrap)"]
        Storage["storage.rs<br/>TpmKeyStore (default)<br/>+ DPAPI fallback"]
        ZKA["zka_a4.rs<br/>HKDF + AES-GCM +<br/>2-of-2 XOR"]
        TPM["ncrypt/real.rs<br/>P-256 UAK in<br/>MS_PLATFORM_CRYPTO_PROVIDER"]
    end

    subgraph IDP["Hawcx IDP — https://&lt;tenant&gt;.hawcx.com"]
        State["/v1/* state machine"]
        OAuth["/oauth2/token (PKCE)"]
        JWKS["/keys (RS256 JWKS)"]
    end

    Demo -->|"presence.gate(reason)"| Wrapper
    Wrapper -->|loopback HTTPS| HTTP
    TrayMenu -->|menu actions| IPC
    Dashboard -->|"dashboard_* (window-pinned ACL)"| IPC
    IPC --> Bio
    IPC --> Storage
    HTTP --> Bio
    HTTP --> ZKA
    ZKA --> TPM
    Storage --> WrapKey
    WrapKey --> Bio
    HTTP --> Storage
    SDK -->|"X-Config-Id"| State
    SDK -->|"OIDC<br/>(authorization code)"| OAuth
    OAuth -->|"signed by RS256"| JWKS
```

**Plane breakdown.**

- **The HTTP plane** (`axum` server bound to `127.0.0.1:4443`) is what the browser SDK talks to. CORS pinned to two origins. Self-signed cert, 10-year validity, persisted at `%APPDATA%\Hawcx\agent\certs\agent.{pem,key}` — production deployments will use a managed cert chain.
- **The IPC plane** (Tauri commands) is what the user-facing surfaces talk to. The optional Hello-gated dashboard window is the primary consumer; tray menu actions hit the same surface.
- **The credential layer** (`tpm.rs` + `ncrypt/real.rs` + `storage.rs`) is what both planes converge on for any operation that requires the UAK or the wrap key. Hello fires inside this layer — never in the browser, never in the IDP.

A single Rust binary owns all three. Spec §4.4.1 enforces the loopback bind at runtime; CI verifies it never regresses.

### Component inventory

| Component | File | Responsibility |
|---|---|---|
| Tray + main loop | `agent/src-tauri/src/main.rs` | Tray icon, menu, AppState wiring, exit guard |
| HTTPS server | `server.rs`, `tls.rs` | axum + axum-server + rustls (aws-lc-rs provider) |
| Biometric gate | `biometric.rs` | `UserConsentVerifier` wrapper; per-account presence cache (default 60s, operator-configurable) |
| TPM wrap key | `tpm.rs` | `KeyCredentialManager` deterministic-signature → HKDF → AES-256 |
| Hello-bound key store | `storage.rs::TpmKeyStore` | Wraps `DeviceRecord` JSON with the per-credential AES key |
| DPAPI fallback | `storage.rs::DpapiKeyStore` | `CryptProtectData` user-scope fallback for non-Hello hardware |
| NCrypt FFI | `ncrypt/real.rs` | Win32 NCrypt against `MS_PLATFORM_CRYPTO_PROVIDER`; returns opaque secret handles |
| ZKA (Phase A.4) | `zka_a4.rs` | Enrollment + challenge against the TPM-resident UAK per `Hawcx_v1_Windows_Agent_Profile.md` |
| Dashboard | `dashboard.rs`, `agent/ui/dashboard/` | Hello-gated window (opt-in). Five tabs: Status (plain-English health summary), Accounts (table with A.3.1/A.4 phase pills), Activity (log search + filter + tail), Settings (operator-tunable cache scope + TTL + idle-lock), Engineering (algorithm constants, §1 claim blockquote, "Try to break it" §7 probes, diagnostics bundle). Cryptographic-monograph aesthetic — Fraunces serif, JetBrains Mono, hairline rules, parchment background. |
| HTTP handlers | `handlers/{health, presence, list_accounts, uak, setup}.rs` | 10 routes; see [§4](#4-authentication-flows) |
| Configuration | `config.rs`, `settings.rs` | Boot config (env vars) + runtime settings (operator-configurable cache scope/TTL) |

---

## 4. Authentication flows

### 4.1 Sign-in (returning user)

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant B as Browser
    participant A as Agent
    participant H as Hello
    participant T as TPM
    participant I as Hawcx IDP

    U->>B: Click "Sign in"
    B->>A: POST /v1/presence_check
    A->>H: UserConsentVerifier.RequestVerificationAsync
    H-->>U: Hello prompt
    U-->>H: face / fingerprint / PIN
    H-->>A: Verified
    A->>A: presence cache: (config_id|email, now)
    A-->>B: {outcome:"verified"}

    B->>I: select_method, device_challenge
    Note over B,A: Phase A.3 — SDK's CryptoStorage<br/>round-trips through the agent
    B->>A: POST /v1/device_challenge_full {challenge, combinedsalt, ...}
    A->>T: open persistent UAK<br/>(NCrypt key handle)
    A->>T: NCryptSecretAgreement(UAK, peer_pub) → opaque SS handle
    A->>T: NCryptDeriveKey(TRUNCATE) → raw SS bytes (32)
    A->>A: HKDF-SHA256 in Rust → sk0, sk2, hds, ss_tag<br/>(SS bytes Zeroized after derivation)
    Note over A,T: SS leaves the TPM (TRUNCATE) because the<br/>Microsoft Platform Crypto Provider rejects KDF_HKDF;<br/>SS is held only in Rust heap for the HKDF expand and<br/>zeroized; it is not persisted and not returned to the SDK.<br/>The UAK private scalar still never leaves the TPM.
    A->>A: 2-of-2 XOR: d_seed = d_client ⊕ d_server
    A->>A: Ed25519 sign(challenge ‖ domain)<br/>(d_seed zeroized after use)
    A-->>B: {signature, mapp}
    B->>I: submit_signature
    I-->>B: {status:"completed", authCode}

    B->>I: /oauth2/token (PKCE)
    I-->>B: id_token (RS256)
    B-->>U: "Welcome, alice@example.com"
```

**Latency budget (warm cache, 2026-05-04 measurements).**

| Step | Typical |
|---|---|
| `/v1/health` probe | < 5 ms (loopback) |
| Hello prompt | 400–900 ms (cold sensor); ~100 ms (warm) |
| `/v1/device_challenge_full` end-to-end | 80–150 ms (TPM-side ECDH + HKDF + sign + write) |
| IDP round-trip | 200–600 ms (geographic latency-bound) |
| **End-to-end sign-in** | **~2 seconds typical, sub-3 second goal** |

### 4.2 First-time enrollment

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant B as Browser
    participant A as Agent
    participant T as TPM
    participant I as Hawcx IDP

    U->>B: enter email
    B->>A: POST /v1/presence_check
    A-->>B: verified

    B->>I: select_method
    I-->>B: enter_code (OTP email sent)
    U-->>B: enter OTP
    B->>I: verify OTP

    I-->>B: setup_device
    B->>A: POST /v1/setup_device_full {email, configId, domain, algorithm}
    A->>A: TPM check (502 TPM_REQUIRED if no NCrypt backend)
    A->>T: NCryptCreatePersistedKey<br/>(P-256, MS_PLATFORM_CRYPTO_PROVIDER,<br/>dwExportPolicy=0)
    T-->>A: TPM key handle
    A->>T: NCryptExportKey (public bytes)
    T-->>A: P-256 SEC1 public key
    A->>A: derive Ed25519 wrap_key, X25519 share, dfp,<br/>build keyset+hindex per Hawcx_v1 profile
    A->>A: persist DeviceRecord (TPM-wrapped)<br/>+ .meta sidecar (plaintext picker fields)
    A-->>B: {keyset, hindex, sk2}
    B->>I: /v1/setup_device
    I-->>B: trusted

    Note over U,T: From now on, every sign-in skips OTP<br/>because the IDP recognizes the TPM-bound public key.
```

**Wire payload.** All three components (`keyset`, `hindex`, `sk2`) travel over TLS to the IDP **once at registration**. The IDP stores `keyset` server-side, indexed by `(userid, H2(hindex))`. On every subsequent login, only `hindex` and `sk2` go on the wire — the IDP retrieves the stored `keyset` itself and decrypts it with the `sk2` the client just sent (per `Hawcx_v1_Windows_Agent_Profile.md §6` step 8 and `§7` step 2). The agent caches all three locally in `.meta` so the picker can render without firing Hello; the audit at [`SECURITY-ARCHITECTURE.md §11.5`](SECURITY-ARCHITECTURE.md) classifies each field and demonstrates that caching them locally adds no new attack surface.

### 4.3 UAK_LOST recovery

If the persistent NCrypt key disappears (image-restore, TPM reset, profile migration), the agent detects this on the next `/v1/device_challenge_full` and returns `412 UAK_LOST`. The SDK fork interprets this as "this device needs to re-bootstrap" and the user passes through enrollment again. No silent data loss; no ambiguous failure mode.

---

## 5. Cryptographic primitives

The agent's complete primitive surface. Every algorithm is on a FIPS-eligible track; the rustls crypto provider is `aws-lc-rs`, installed explicitly at startup so the binary stays on a single FIPS-pursuable stack.

| Primitive | Use | Implementation | Parameters |
|---|---|---|---|
| **P-256 ECDH (TPM-resident)** | Phase A.4 UAK ↔ peer shared secret. Private scalar never exits the TPM. | Win32 NCrypt → `MS_PLATFORM_CRYPTO_PROVIDER` | Persistent key with `NCRYPT_EXPORT_POLICY_PROPERTY = 0`; ECDH via `NCryptSecretAgreement` returns an opaque handle |
| HKDF-SHA256 | All derivations from the shared secret. **Currently runs in Rust** (`hkdf` crate) for both A.3.1 and A.4 — the Microsoft Platform Crypto Provider rejects `BCRYPT_KDF_HKDF`'s parameter list (`NTE_INVALID_PARAMETER`) on commodity Win11 boxes, so the A.4 path extracts SS via `NCryptDeriveKey(TRUNCATE)` and HKDFs it in software. SS is `Zeroize`d after the expand. See [Known deviation](#known-deviation--hkdf-runs-in-agent-memory) below. | `hkdf` crate; intent is NCrypt `KDF_HKDF` once the platform provider accepts it | salt = stage-specific; `info` = `Symmetrickey0` / `Symmetrickey1` / `Symmetrickey2` / `SS_tag` / `HDS`; output 256 bits |
| AES-GCM-256 | `combinedprs` wrap, `salt0` wrap, `keyset` wrap, TPM record wrap | `aes-gcm` crate | 12-byte nonce, 16-byte tag, no AAD |
| Ed25519 | Sign `challenge ‖ domain`. Seed reconstructed via 2-of-2 XOR (`d_client` from wrapped record + `d_server` from IDP per session) | `ed25519-dalek` crate | RFC 8032; 64-byte signature; reconstructed `d_seed` zeroized via `Zeroizing` on drop |
| SHA-256 | hindex transcript, file-name hashing, dfp `bui` (`@1`-suffixed) | `sha2` crate | — |
| RSA-2048 PKCS#1v1.5 | Hello-bound TPM credential signing for wrap-key derivation | Windows `KeyCredentialManager` | Deterministic signature over a fixed canonical string; HKDF-stretched into a 256-bit AES wrap key |
| TLS 1.2/1.3 | Loopback HTTPS server + outbound calls to the IDP | `rustls 0.23` + `aws-lc-rs` provider | Self-signed cert for loopback; managed CA chain for IDP |

**On the 2-of-2 XOR property.** The Ed25519 signing seed `d_seed` is split into `d_client` (held inside the wrapped `DeviceRecord` on the user's TPM-bound disk) and `d_server` (returned by the IDP at challenge time inside `combinedsalt`). Reconstruction requires both halves, and `d_server` is per-session. This means an offline disk-image attack — even one that defeats the TPM wrap somehow — yields only one half of the signing seed and cannot impersonate the user. It is also the property that makes "the IDP cannot impersonate users by itself" hold: the IDP holds neither the TPM key nor `d_client`.

---

## 6. Key management

| Key / secret | Lifetime | Where it lives | What gates use of it |
|---|---|---|---|
| **UAK** (P-256 private scalar) | Persistent, per `(config_id, email)` | TPM only; created with `NCRYPT_EXPORT_POLICY_PROPERTY = 0`. Cannot be exported. | `MS_PLATFORM_CRYPTO_PROVIDER` requires a Hello prompt before honoring `NCryptSecretAgreement` |
| **Shared secret** `SS` | Per sign-in | A.4 path: extracted into the agent's Rust heap via `NCryptDeriveKey(TRUNCATE)` for the duration of the HKDF expand, then `Zeroize`d (working around the Microsoft Platform Crypto Provider's broken `BCRYPT_KDF_HKDF`); not persisted; not returned over the loopback API. A.3.1 path (legacy): SS computed in Rust via `x25519_dalek::diffie_hellman` and **returned to the SDK** as `ss_bits` over loopback HTTP. | Inherits the UAK's gating |
| **Ed25519 signing seed** `d_seed` | ≤ 1 sign-op | Reconstructed in agent process memory for the duration of the signature; zeroized via `Zeroizing` on drop | Reconstruction requires `d_client` (in the wrapped DeviceRecord) AND `d_server` (from the IDP per session) |
| **TPM wrap key** | Per `(config_id, email)`, in-process | RAM only; 5-min cache in `tpm::wrap_cache`. Cleared on agent restart, "Lock now", and dashboard idle-lock. | Derived from a `KeyCredentialManager` deterministic-signature → HKDF |
| **DPAPI master key** (fallback machines) | Persistent, per Windows user | Owned by the OS | OS-level (user-account) password / credential |
| **TLS key** (loopback) | 10y POC validity | `%APPDATA%\Hawcx\agent\certs\agent.key`, file ACL: current user | Per-user file ACL |

**The single load-bearing claim.** No code path inside the agent ever observes the unwrapped **UAK private scalar**. The TPM creates the key with `NCRYPT_EXPORT_POLICY_PROPERTY = 0` and the only `NCryptExportKey` call site exports the **public** SEC1 point at enrollment time. The shared secret `SS`, by contrast, **does** transit agent memory in the A.4 path — see [Known deviation](#known-deviation--hkdf-runs-in-agent-memory) below — but it is `Zeroize`d after the HKDF expand and is not returned over the loopback API. The two claims are different and only the first ("UAK scalar never leaves the TPM") is currently absolute.

### Known deviation — HKDF runs in agent memory

`Hawcx_v1_Windows_Agent_Profile.md §3` specifies that all derivations from `SS` run inside the TPM via `NCryptDeriveKey(BCRYPT_KDF_HKDF)`, so SS need never appear in scalar form outside the chip. In practice, the Microsoft Platform Crypto Provider rejects our `BCryptBufferDesc` parameter list with `NTE_INVALID_PARAMETER` on commodity Win11 boxes when `BCRYPT_KDF_HKDF` is requested. The agent therefore drops down to:

1. `NCryptDeriveKey(TRUNCATE)` to read the raw 32-byte SS into Rust heap (`agent/src-tauri/src/ncrypt/real.rs::derive_hkdf`).
2. `hkdf::Hkdf::<Sha256>` to expand each `(salt, info)` into a 32-byte output (`sk0`, `sk2`, `hds`, `ss_tag`).
3. `Zeroize` the SS buffer.

**What we still hold:** the UAK private scalar is genuinely TPM-resident and non-extractable. Hello-gating still applies on every `NCryptSecretAgreement`. Only HKDF outputs cross the loopback boundary back to the SDK in the A.4 path.

**What weakens vs. the profile:** an attacker with code execution inside the agent process during a sign-in could read SS from the heap before `Zeroize` runs. This is strictly weaker than the in-TPM-HKDF design, where the same attacker would only see the 32-byte HKDF outputs.

**Deferred:** restore strict §3 compliance once a Windows build / NCrypt update is found that accepts `BCRYPT_KDF_HKDF` against `MS_PLATFORM_CRYPTO_PROVIDER`. The A.4 derivation path is already structured behind the `NCryptBackend::derive_hkdf` trait, so the swap is local: replace the TRUNCATE + Rust-HKDF body with `NCryptDeriveKey(BCRYPT_KDF_HKDF, ParameterList(salt, info))`. No callers change.

---

## 7. Storage layout

```
%APPDATA%\Hawcx\agent\
├── certs\
│   ├── agent.pem             Self-signed TLS cert (10y; per-user ACL)
│   └── agent.key             Private key  (per-user ACL)
├── settings.json             Operator-configurable runtime settings
└── keys\
    ├── {sha256(email)}.key   Phase 6 Ed25519, DPAPI-wrapped (legacy)
    └── sdk\
        ├── {sha256(email|config_id)}.dev    DeviceRecord — TPM-wrapped
        │                                    (or DPAPI-wrapped on fallback)
        └── {sha256(email|config_id)}.meta   PLAINTEXT picker + replay-tuple
                                              cache:
                                              · config_id, email, algorithm
                                              · enrolled_at_ms, expires_at_ms,
                                                last_used_at_ms
                                              · tpm_key_handle_name (A.4)
                                              · keyset_b64, hindex_b64, sk2_b64
                                              No private-key bytes.

%LOCALAPPDATA%\Hawcx\agent\
└── logs\
    └── agent.log             Structured tracing output (single non-rotating file)
```

**The plaintext `.meta` sidecar.** Holds two classes of fields:

1. **Picker hydration** (`config_id`, `email`, `algorithm`, `enrolled_at_ms`, `expires_at_ms`, `last_used_at_ms`, `tpm_key_handle_name`). None are secret — `email` is in the user's address book; `config_id` is a public Hawcx project identifier; `tpm_key_handle_name` is just an opaque handle name (the TPM still requires Hello to use the key, regardless of who knows the name).
2. **Replay tuple** (`keyset_b64`, `hindex_b64`, `sk2_b64`). All three are protocol-public. `keyset` is uploaded to the IDP **once at registration** (TLS plaintext) and stored server-side; `hindex` and `sk2` are re-transmitted on **every subsequent login** (also TLS plaintext) so the IDP can look up the stored `keyset` and decrypt it transiently per ceremony — see `Hawcx_v1_Windows_Agent_Profile.md §6` step 8 and `§7` step 2. Caching all three locally lets `/v1/uak_lookup` answer without firing Hello, which is what makes the picker render fast.

The audit at [`SECURITY-ARCHITECTURE.md §11.5`](SECURITY-ARCHITECTURE.md) classifies each field and demonstrates that the cache adds no new attack surface beyond what the protocol itself transmits in plaintext.

The `.dev` file holds **all** private material: the wrapped Ed25519 signing seed (`combinedprs`), the per-record AES wrap-key inputs, and the deterministic NCrypt key name. Loss of the `.meta` sidecar without the `.dev` blob does not enable any attack.

**Three independent layers of per-user binding** apply to the entire `%APPDATA%\Hawcx\agent\` tree: Windows ACLs (current user only) → DPAPI master key (encrypted under the user's password) → TPM (key bound to this user's `KeyCredentialManager` credential).

---

## 8. Threat model

The five attacker scenarios the design is built against, each mapped to which of the [§2 three preconditions](#2-central-security-claim) the attacker fails to satisfy.

### 8.1 Code execution as the same Windows user

**Capability.** Reads any file under `%APPDATA%\Hawcx\agent\`, calls DPAPI as the user, talks to `127.0.0.1:4443`, can prompt Hello.

**What they get.** Whatever the user explicitly authorizes during their session. They can trigger a Hello prompt themselves; if the user passes it (because the attacker phished a click), they get the wrap key.

**What they don't get.** The TPM-resident UAK. Anything signed by the UAK without user interaction.

**Mitigation.** This is the standard malicious-process-on-host threat. We do not claim defense against an actively-running attacker on the user's account; the claim is that the attacker cannot sign **without a user's biometric click**. The user is in the loop. Failed precondition: **(b) Hello passed without the human's intent.**

### 8.2 Disk image only (powered-off laptop)

**Capability.** Forensic copy of `%APPDATA%\Hawcx\agent\`.

**What they get.** TLS cert PEM (public). `.meta` sidecar plaintext fields including the IDP-replay tuple (`keyset_b64`, `hindex_b64`, `sk2_b64`). With `sk2_b64` and `keyset_b64` together they can locally decrypt to reveal `Pus` (Ed25519 *public* key) + `combinedsalt` + `d_server`. None of these alone enable signing.

**What they don't get.** The TPM-wrapped `.dev` blob (the AES wrap key is derived from a signature only the TPM can produce). The Ed25519 *signing* seed (the seed is XOR-split; `.meta` exposes only `d_server`, not `d_client`).

**Mitigation.** TPM binding makes disk-only attacks infeasible on Phase A.4 records. DPAPI fallback machines retain Windows-user-password-level protection. Failed precondition: **(c) TPM physically present.**

### 8.3 Physical access to unlocked machine

**Capability.** Can interact with the desktop, including triggering a sign-in flow and watching the user pass Hello.

**What they get.** Whatever the user explicitly authorizes during their session. Same threat as a stolen unlocked laptop with any other auth system.

**What they don't get (post-PR-#15).** Visibility of enrolled accounts via the dashboard. Pre-PR-#15 anyone could right-click the tray and read the full Accounts submenu; opening the dashboard window now requires a fresh Hello, and the dashboard auto-locks after 5 minutes of idle (with a 10-minute defense-in-depth backstop). Re-opening requires fresh Hello.

**Mitigation.** "Lock now" in the tray clears the presence cache and the wrap-key cache. The dashboard's own idle-lock provides a useful second floor for the case where the session is unlocked but the dashboard window has been left open. The Windows session lock (Win+L) remains the OS-level baseline.

### 8.4 Network attacker on the same LAN

**Capability.** ARP-spoofs, intercepts DNS, can talk to TCP/4443 on the victim's IP.

**What they get.** Nothing. The agent binds `127.0.0.1` only. The socket is loopback-enforced by the OS network stack; other machines on the LAN cannot reach it. IDP traffic is end-to-end TLS; LAN attackers have no ability to tamper without breaking the IDP's CA chain.

**Mitigation.** Loopback bind is verified at runtime via `netstat -an | findstr 4443` and at build time via integration test. Failed precondition: **architectural — there is no network-reachable surface to attack.**

### 8.5 Different Windows user account

**Capability.** Logged in as a different Windows user on the same physical machine, with administrator privileges.

**What they get.** Administrator can override file ACLs and read the raw `.dev` ciphertext.

**What they don't get.** DPAPI ciphertext is undecryptable from a different user's session — it is bound to the original user's master key (which is in turn protected by the OS user secret). TPM-wrapped records are equally unreadable: `KeyCredentialManager` credentials are scoped to the Windows user, so the wrap key cannot be derived from the attacker's session.

**Mitigation.** All three storage layers (Windows ACL · DPAPI · TPM/`KeyCredentialManager`) are scoped per Windows user. For a shared-device scenario (e.g. family PC), give each human their own Windows user account; no agent configuration is needed. Failed precondition: **(a) original user unlocked.**

---

For two additional scenarios — **compromised browser tab (XSS, malicious extension)** and **phishing / social engineering** — see [`SECURITY-ARCHITECTURE.md §7.6`](SECURITY-ARCHITECTURE.md) and [`§7.7`](SECURITY-ARCHITECTURE.md). Phishing resistance is a property of the Hawcx ZKA protocol itself, not just the agent: the protocol does not transmit a static credential the user could be tricked into typing or pasting.

---

## 9. Operational characteristics

### 9.1 Latency

End-to-end sign-in target is **sub-3 seconds** on a warm cache. See the latency budget in [§4.1](#41-sign-in-returning-user). The TPM operations are fast (typically <100 ms total per sign-in); Hello hardware and IDP geographic distance dominate.

### 9.2 Offline behavior

The agent itself does not require network reachability for a session that has already authenticated. However, completing a fresh sign-in requires the Hawcx IDP to be reachable (the `combinedsalt` containing `d_server` is per-session).

This is a deliberate design choice — it keeps the IDP in the trust path so that revocation is centralized — but it is a behavioral difference from offline-capable WebAuthn flows. See [§14 Roadmap](#14-roadmap) for the deferred-verify mode under consideration.

### 9.3 Multi-account, multi-tenant

A single Windows user can enroll multiple Hawcx accounts (different `(config_id, email)` pairs). Each gets its own TPM-resident UAK, its own `.dev` + `.meta` files, and its own row in the tray's Accounts submenu and the dashboard's Accounts tab. The presence cache is **per-account by default** — verifying as `alice@corp` does not satisfy a subsequent verification as `bob@corp` even within the cache TTL.

### 9.4 Multi-user device

For a shared-device scenario (family PC, hot-desk) the operating recommendation is **one Windows user account per human**. All three storage layers (DPAPI, `KeyCredentialManager`, NCrypt) are scoped per Windows user, so isolation is automatic. Two humans on the same Windows account will be treated as the same identity by Hello (the OS does not distinguish between enrolled biometric templates), so this configuration is not supported as a security boundary.

### 9.5 TPM availability

On hosts where `RealBackend::new()` succeeds (TPM 2.0 + Microsoft Platform Crypto Provider available), Phase A.4 enrollment is the only path. On hosts where it does not succeed, `/v1/setup_device_full` returns `502 TPM_REQUIRED` — operators see a clear failure rather than a silent downgrade. The legacy DPAPI-only fallback still exists for the tray's `KeyStore` selection but is not enrolled into via the live SDK flow.

`/v1/health` advertises TPM availability via `tpm_available` and `tpm.ready_to_sign`, allowing client applications to render preflight UX.

### 9.6 Operator-configurable settings

Three parameters are exposed via the dashboard's Settings tab. The first two are persisted server-side to `%APPDATA%\Hawcx\agent\settings.json` and surfaced in `/v1/health`; the third is a dashboard-window-only client preference.

| Setting | Default | Range | Surface | Purpose |
|---|---|---|---|---|
| `presence_scope` | `PerAccount` | `PerAccount` / `Universal` / `Disabled` | `settings.json` | Whether the cache is keyed by `(config_id, email)`, by a single shared key, or disabled entirely |
| `presence_ttl_secs` | 60 | 0 — 3600 (`0` = disabled) | `settings.json` | Age within which a cached Hello suppresses the next prompt |
| Dashboard idle-lock minutes | 5 | 1 / 5 / 10 / 15 / 30 | dashboard `localStorage` | Idle window after which the dashboard auto-locks via `dashboard_lock_and_hide`. The 10-minute Rust-side `Focused(false)` watchdog is unaffected and remains the defense-in-depth backstop. |

Tightening either server-side knob (e.g. dropping the TTL from 5 minutes to 30 seconds) clears both the presence cache and the wrap-key cache so the change takes effect immediately rather than letting old entries coast through their previous TTL. The diagnostics bundle includes both server-side values so support tickets reflect operator-tuned policy.

---

## 10. Logging, privacy, telemetry

The agent ships structured logging via `tracing` to two sinks:

- **stdout** — for `cargo tauri dev` and operator inspection.
- **`%LOCALAPPDATA%\Hawcx\agent\logs\agent.log`** — non-rotating file via `tracing-appender`. Operators can open it from the tray ("Open log file") or copy a redacted bundle ("Copy diagnostics to clipboard").

**Logging discipline (enforced by code review and a regression test).**

| Always safe to log | Never logged |
|---|---|
| Email addresses (operator usefulness > privacy at this layer) | Private key bytes, raw or DPAPI-decrypted |
| `config_id` | Signature bytes |
| Correlation IDs | Full challenge bytes |
| HTTP status codes | Project API keys |
| Error variant names (`HelloDeclined`, `TpmRequired`, etc.) | Decrypted `combinedprs` |
| IDP request URLs (path only, no auth headers) | NCrypt-derived material (`SS`, `SK0`, `SK2`, `HDS`, `SS_tag`) |

The "Copy diagnostics" support bundle further redacts emails to a 12-hex SHA-256 prefix and truncates `config_id` to 8 characters — an explicit privacy step beyond the logging-discipline rule for material that will be pasted into support tickets. The redaction invariant is covered by a regression test (`diagnostics_bundle_redacts_emails_and_does_not_leak_secrets`) so it cannot silently break.

The agent does **not** transmit telemetry to Hawcx or any other party. All logging is local. The IDP receives only the protocol traffic required for authentication.

---

## 11. Deployment & integration

### 11.1 Prerequisites

| Component | Requirement |
|---|---|
| OS | Windows 10 21H2+ or Windows 11 |
| TPM | TPM 2.0 with Microsoft Platform Crypto Provider available |
| Biometric | Windows Hello configured (face / fingerprint / PIN) |
| Browser | Any modern browser (Chrome / Edge / Firefox / Brave); Incognito works |
| Network | Outbound HTTPS to the configured Hawcx IDP |
| Privileges | User-scope install. No administrator privileges required for daily operation. (Cert-trust step is a one-time admin action.) |

### 11.2 Configuration

Three environment variables, read at startup:

| Variable | Required | Purpose |
|---|---|---|
| `HAWCX_CONFIG_ID` | yes | Hawcx project identifier (sent as `X-Config-Id` header on IDP calls) |
| `HAWCX_BASE_URL` | yes | Hawcx IDP base URL (e.g. `https://hx-dev-eks-api.hawcx.com/v1`) |
| `HAWCX_AGENT_PORT` | no | Override the default `4443` |
| `HAWCX_AGENT_DASHBOARD_ENABLED` | no | `1` to enable the opt-in dashboard window |
| `HAWCX_AGENT_LOG_LEVEL` | no | `tracing-subscriber` env-filter syntax (default `info`) |

### 11.3 Web application integration

A web application integrates by:

1. Including the `sdk-wrapper` (TypeScript) on the page.
2. Calling `presence.gate(reason)` before initiating sign-in. If the agent is unreachable, the gate returns `agent_unavailable` and the application can fall back to the SDK-only flow or show an install prompt.
3. Using the standard `@hawcx/core` SDK as before; the SDK's `CryptoStorage` will transparently round-trip through the agent over loopback HTTPS when present.

Phase A.3 makes this round-tripping the default. The web application does not need to be aware of the agent's presence beyond the optional `presence.gate` call.

### 11.4 Deployment

The current artifact is `cargo tauri dev` for engineering and a Tauri-bundled MSI for distribution. Production deployment will require:

- Code signing (EV cert) for the MSI and the binary.
- A managed TLS cert chain instead of the self-signed POC cert.
- Autostart at user logon (Tauri-managed Windows shortcut in `Startup`).
- Auto-update via Tauri's updater plugin.
- An MSI-deployable cert-trust step instead of the manual `Import-Certificate` admin command.

These are tracked under "Production hardening" in [`SECURITY-ARCHITECTURE.md §10`](SECURITY-ARCHITECTURE.md).

---

## 12. Comparison with alternatives

The realistic comparison set is Microsoft's family (Windows Hello + WebAuthn) and Okta's family (Okta Verify with FastPass + Okta Device Access). **Architecturally, Okta Verify with FastPass is the closest analog** — it uses the same loopback-HTTP pattern, stores keys in the same TPM with the same non-extractable property, and binds origin for phishing resistance the same way.

| | Hawcx Desktop Agent | Okta Verify + FastPass | Okta Device Access | Native WebAuthn (browser-issued) |
|---|---|---|---|---|
| **Where the key lives** | TPM, NCrypt, `dwExportPolicy=0` | TPM, non-extractable | TPM + optional FIDO2 hardware key | TPM (platform authenticator) |
| **Browser ↔ agent** | Loopback HTTPS at `127.0.0.1:4443` | Loopback HTTP inside Okta Verify (same pattern) | Windows credential provider; not browser-side | Direct WebAuthn JS API |
| **Wire protocol** | Hawcx ZKA: P-256 ECDH + HKDF + AES-GCM + Ed25519 + 2-of-2 XOR | Custom signed-nonce + origin + device context | Mix: Push (proprietary) + FIDO2 | W3C WebAuthn (CTAP2) |
| **Phishing resistance** | Cryptographic — origin and domain bound into the Ed25519 signature via `Mapp = challenge ‖ domain` (same property as FIDO2/WebAuthn). Plus: protocol transmits no static credential the user could be tricked into typing. | Cryptographic — origin in signed payload | FIDO2 origin binding (when YubiKey path used) | W3C standard — origin in client data hash |
| **Biometric gating** | Hello fires every sign-in (presence cache suppresses double-prompts within 60s default) | Policy-driven — admin chooses how often | Push approval + Hello / FIDO2 | Per-`navigator.credentials.get` policy |
| **OS coverage** | Windows | Windows + macOS + iOS + Android | Windows + macOS | Whatever the browser ships |
| **IdP coupling** | Hawcx | Okta | Okta | None (RP-direct) |
| **Server-side compromise resilience** | 2-of-2 XOR — IDP holds neither half of the signing seed. **Plus: even the Ed25519 public key `Pus` is sealed at rest** — it lives inside `keyset` (AES-GCM-256 under `SK2`, derived per-enrollment from the TPM-bound shared secret). A cold-storage dump of the IDP record store yields ciphertext, not `Pus`. | Public key only on Okta's side, in plaintext at rest | Same | Public key only on RP's side, in plaintext at rest |
| **Device posture / assurance** | None today | Yes — OS / EDR / MDM signals into adaptive auth | Inherits FastPass posture | Limited (browser provides minimal context) |
| **Compliance** | Pre-GA | FedRAMP High, AAL3 | Inherits Okta tenant | RP's choice |
| **Maturity** | POC / pre-GA | GA, deployed enterprise-wide | GA | W3C standard, broadly shipped |

### What's actually different about Hawcx

- **The 2-of-2 XOR property.** Even a hypothetical breach at the Hawcx IDP that exfiltrates the device record store cannot impersonate users — the IDP holds `d_server` (per-session) but never `d_client` (in the user's TPM-bound disk). FastPass's design does not make the equivalent server-side claim; their server holds public keys but not signing material, which is a similar but distinct property.
- **The Ed25519 public key is sealed at rest server-side.** `Pus` lives only inside `keyset`, AES-GCM-256-encrypted under `SK2 = HKDF(SS, salt1, "Symmetrickey2")`. The IDP receives `keyset` once at registration, stores the ciphertext, and decrypts it transiently per ceremony when the client supplies a fresh `sk2`. A static dump of the IDP record store does not yield `Pus`. FastPass and WebAuthn store the RP-side public key in plaintext at rest — fine for "can't sign without the private key" but a weaker posture for any analysis that wants to enumerate users' public keys offline.
- **Wire economy.** At every login the client sends only `hindex` and `sk2` (the IDP looks up the stored `keyset` itself). FastPass and WebAuthn similarly send only a signature + nonce; the comparison here is to remind that the agent does not retransmit the keyset on every login despite caching it locally.
- **Single-process credential layer.** The agent owns the key, fires Hello, and signs in one process boundary. FastPass spans Okta Verify + (optional) browser extension + (optional) MDM agent + Okta cloud. Fewer moving parts means fewer places for a misconfiguration to break the security claim. Counter-argument: those moving parts also do useful posture work that we don't.
- **No Okta in the bottleneck.** Both products force every sign-in through their respective IdP cloud; the difference is that Hawcx is a thinner offering (pure auth, no app catalog), so the vendor footprint is smaller for an organization that already has its own SSO platform.

### Where Hawcx is honestly behind

- **OS coverage.** Windows-only today.
- **Device posture / assurance signals.** No EDR / MDM integration, no compliance-state checks.
- **Compliance posture.** No FedRAMP or AAL3 attestation.
- **Windows logon replacement.** Okta Device Access can passwordless the desktop login itself; Hawcx does not touch Windows logon.
- **Offline capability.** No fall-back-to-AD-password story; Hawcx-protected sign-in requires the IDP to be reachable.

For a longer treatment with primary-source citations, see the "Comparison with alternatives" section in [`POSITIONING-CLAIMS.md`](POSITIONING-CLAIMS.md).

---

## 13. Current limitations

This section is more important than the previous one. We surface limitations up-front so security teams don't catch them during diligence.

| Limitation | Status | What it means in practice |
|---|---|---|
| **Self-signed TLS for loopback** | POC | Each customer's Windows machine must one-time trust the agent's self-signed cert via `Import-Certificate -CertStoreLocation Cert:\LocalMachine\Root`. Production will use a managed cert-trust path; the loopback bind is the actual security boundary, not the cert. |
| **No code signing on the binary today** | Pre-GA | Production MSI will be EV-signed. Today the agent runs as an unsigned binary in development. |
| **No formal compliance attestation** | Pre-GA | The agent is on an AAL3 / FIPS-eligible track but no formal certification has been pursued yet. The crypto stack (`aws-lc-rs`) is FIPS-pursuable; the protocol uses standard primitives. |
| **No device posture signals** | By design today | The agent does not collect or report OS patch level, antivirus state, MDM compliance, or similar. RPs that need adaptive auth based on posture will need to source those signals separately. |
| **Windows-only** | By design today | macOS and Linux are deferred. The trait abstractions in [`storage.rs::KeyStore`](../agent/src-tauri/src/storage.rs) and [`ncrypt/mod.rs::NCryptBackend`](../agent/src-tauri/src/ncrypt/mod.rs) leave the door open for a Secure-Enclave / TPM-Linux backend without changing call sites. |
| **No offline / cached-credential mode** | Roadmap | A `combinedsalt` requires the IDP per session. Continuous web-app sessions can run offline once authenticated; fresh sign-ins cannot. |
| **No Windows logon replacement** | Out of scope today | Hawcx is web auth gating, not desktop login. Use Windows Hello for desktop login as today. |
| **No FIDO2 hardware-key fallback** | Roadmap | If the user's TPM is unavailable but they have a YubiKey plugged in, the current agent does not transparently fail over. |
| **Dashboard window is opt-in, not GA** | Pilot | Behind `HAWCX_AGENT_DASHBOARD_ENABLED=1`. The default-on flip ships in PR-2 of the dashboard work. |
| **Single Hawcx tenant per machine today** | By design | Multi-tenant *human* (one user with multiple Hawcx accounts) is supported. Multi-tenant *Hawcx project install* on the same machine is not. |

A buyer's security team should expect these to be discussed openly during diligence — they are listed here for that reason.

---

## 14. Roadmap

The shipped work is captured in [`CHANGELOG.md`](../CHANGELOG.md). Forward-looking, the strategic bets are:

| Bet | Why it matters | Effort |
|---|---|---|
| **Per-transaction biometric signing** | Today's sign-in establishes a session token; every API call within the token's lifetime is implicitly trusted. A `/v1/sign_action` endpoint that takes a structured payload, fires Hello, and returns a JWS that binds *the human* to *that specific action* gives RPs a primitive that bearer tokens cannot. Differentiated against Okta. | ~2 weeks; primitives already in place |
| **Capability tokens for AI agents** | Local AI agents acting on the user's behalf have no good auth story. A `dashboard_grant_capability` endpoint that issues TPM-signed, time-boxed, scope-limited tokens after a Hello prompt — revocable from the tray — addresses this. | Q3 |
| **TPM attestation chain at enrollment** | Some buyers don't trust software claims that "the key is in the TPM." Including the TPM Endorsement Key cert + PCR quote in the enrollment payload, validated against Microsoft's published EK chain, hardens the claim. | Incremental on existing NCrypt work |
| **Self-hosted / air-gapped IDP** | Defense, intelligence, and certain regulated industries cannot adopt SaaS. A Helm chart / Docker Compose option for the entire Hawcx stack opens that segment. | IDP-side work, not agent-side |
| **Source-available agent + public audit** | Security-aware buyers want to read the code. Publishing the agent under a source-available license (e.g. PolyForm / FSL) and commissioning a public audit (e.g. NCC Group, Trail of Bits) materially shortens diligence cycles. | Small absolute effort; legal-review-bound |
| **Production hardening** | MSI, EV cert, auto-update, autostart, managed cert trust. The path from "POC" to "GA-deployable." | Ongoing |

We are intentionally **not** prioritizing feature parity with Okta on device-posture / MDM / Windows-logon. Those are years-long catch-up bets and not where Hawcx's differentiation lies.

---

## 15. Appendix — algorithm constants

Mirrors `/v1/health::preconditions.profile` so any deviation between this document and the running agent shows up in the dashboard's Status tab.

| Constant | Value |
|---|---|
| Agent profile | `Hawcx_v1_Windows_Agent_Profile` |
| Key derivation | `HKDF-SHA256` |
| Symmetric wrap | `AES-GCM-256` |
| Signature | `Ed25519` (RFC 8032) |
| Key exchange | `X25519` (legacy A.3.1) / `P-256 ECDH` (canonical A.4) |
| Device fingerprint version | `v@1` |
| Signing-seed split | `2-of-2 XOR` (`d_seed = d_client ⊕ d_server`) |
| TPM key storage provider | `MS_PLATFORM_CRYPTO_PROVIDER` |
| TPM key export policy | `0` (non-extractable) |
| TPM HKDF | **Currently:** `NCryptDeriveKey(TRUNCATE)` → `hkdf` crate in agent memory (Microsoft Platform Crypto Provider rejects `BCRYPT_KDF_HKDF`'s parameter list — see [Known deviation](#known-deviation--hkdf-runs-in-agent-memory)). **Intended:** `NCryptKeyDerivation(BCRYPT_KDF_HKDF)` once the platform provider accepts it. |
| TLS provider | `aws-lc-rs` (rustls 0.23) |
| Loopback bind | `127.0.0.1:4443` (default) |
| Demo origin allow-list | `http://localhost:3000`, `http://127.0.0.1:3000` |

---

**Document feedback.** This is a living document. Open an issue or contact the Hawcx engineering team with corrections, gaps, or scenarios you want covered. The doc-discipline rule in [`CLAUDE.md`](../CLAUDE.md) requires this file to be updated alongside any code change that alters the surfaces it describes — silent drift is treated as a correctness bug.
