# Hawcx Desktop Agent — Security & Architecture

**Author:** Selva Kumaraswamy, CTO
**Audience:** engineers integrating with the agent, security reviewers, and
future contributors. Pairs with [ARCHITECTURE.md](ARCHITECTURE.md) (one-page
system map) and [hawcx-desktop-agent-poc-spec.md](../hawcx-desktop-agent-poc-spec.md)
(original POC contract).

---

## 1. Executive summary

The Hawcx Desktop Agent is a Windows-only, tray-resident background process
written in Rust (Tauri 2). It bridges a browser running the Hawcx Web SDK to
**Windows Hello as a presence gate**, and — when the full integration is in
place — owns a **device-bound cryptographic credential** that sits in the
TPM, is released only after a fresh Hello verification, and never leaves
the agent's process memory in a usable form.

The single security claim the design upholds is:

> A signing operation against a Hawcx-issued challenge is impossible
> without (a) the original Windows user account being unlocked, (b) the
> enrolled human passing Windows Hello, and (c) the TPM physically
> present on this machine. None of those three preconditions can be
> bypassed in software. Removing the laptop's disk doesn't help; running
> as a different Windows user doesn't help; phishing doesn't help.

Sections 7–8 walk through how each of those three preconditions is
enforced and what fails when an attacker tries to break one.

---

## 2. Components and trust scope

```
┌──────────────────────────────────────┐    ┌───────────────────────────┐
│ Browser tab (Chrome on Windows)      │    │ Demo backend (Express)    │
│  - @hawcx/core (Web SDK, vendored)   │◄──►│  - HawcxOAuth code exch.  │
│  - HawcxDesktopPresence wrapper      │    │  - claims passthrough     │
│  - login.js (state machine driver)   │    └────────┬──────────────────┘
└─────────────────────┬────────────────┘             │
        │ /v1/*                                      │ /oauth2/token
        │ HTTPS @ 127.0.0.1:4443                     │ /keys
        ▼                                            ▼
┌──────────────────────────────────────────────────────────┐
│ Hawcx Desktop Agent (Rust / Tauri 2, no main window)     │
│  axum HTTPS listener   biometric.rs   tpm.rs             │
│  └─ rustls (aws-lc-rs) UserConsent     KeyCredentialMgr  │
│                        Verifier        + AES-GCM-256     │
│  storage.rs                            wrap-key cache    │
│  └─ TpmKeyStore   ─┐                                     │
│  └─ DpapiKeyStore ─┴──► %APPDATA%\Hawcx\agent\keys\sdk\  │
│  zka.rs            X25519 + HKDF-SHA256 + Ed25519        │
│  idp_client.rs     reqwest + rustls → api.hawcx.com      │
└────────────────────────┬─────────────────────────────────┘
                         │ HTTPS (system trust)
                         ▼
                ┌────────────────────────┐
                │ Hawcx IDP (managed)    │
                │  /v1/auth state machine│
                │  /oauth2/token  /keys  │
                │  Kong key-auth gateway │
                └────────────────────────┘
```

### Trust scope per process

| Process | Owns | Trusts | Does NOT trust |
|---|---|---|---|
| Browser tab | UI state, ID token (in memory) | Loopback HTTPS to agent, HTTPS to IDP, page same-origin | Other tabs (CORS), extensions, page JS injected via XSS |
| Demo backend | Server config_id, OAuth client | TLS to IDP via rustls + system trust | Browser-supplied authCode + codeVerifier (only validates via IDP) |
| Hawcx Desktop Agent | TLS material, device records, TPM creds, DPAPI blobs | Windows OS (DPAPI master, Hello hw, TPM), Hawcx IDP (signed JWTs over HTTPS) | Other Windows users on the same machine, network attackers, disk forensics on powered-off device |
| Hawcx IDP | Authoritative device-public-key registry, OAuth issuance | mTLS handshake, configId, JWKS issuer | Replays of one-shot codes, malformed assertions |

---

## 3. Authentication flows

### 3.1 First-time enrollment (signup or new device)

```
1. Browser: createHawcxAuth({configId, apiBase}).start(email)
2. SDK → IDP: action=start
3. IDP → SDK: step=enter_code (OTP emailed)
4. User types OTP in the demo UI; SDK submits.
5. IDP → SDK: step=setup_device (algorithm, version, domain)
6. SDK runs handleSetupDevice in-browser:
     - generates X25519 UAK keypair (extractable=false)
     - generates ephemeral peer keypair, derives ss = ECDH
     - generates Ed25519 signing key
     - sk0 = HKDF(ss, salt0, "Symmetrickey0")
     - combinedprs = AES-GCM-256(sk0, iv0, JWK(ed25519_priv))
     - sk1 = HKDF(ss, SHA256(combinedprs), "Symmetrickey1")
     - combinedsalt = iv1 || AES-GCM(sk1, iv1, salt0)
     - sk2 = HKDF(ss, salt1, "Symmetrickey2")
     - keyset = iv2 || AES-GCM(sk2, iv2, pus_raw || combinedsalt)
     - hindex = SHA-256(salt1 || salt2 || sk2 || combinedprs ||
                        JSON.stringify(peerJWK) || ss || lower(email) ||
                        domain || dfp)
     - Persists DeviceRecord {peerJWK, combinedprs, iv0, ...} to IndexedDB.
     - Persists UAK keypair to IndexedDB.
7. SDK → IDP: action=request_challenge {keyset, hindex, sk2}
8. IDP → SDK: step=device_challenge {challenge, combinedsalt, keyId, domain}
9. SDK runs handleDeviceChallenge: re-derives ss, decrypts to recover the
   Ed25519 secret, signs (challenge || domain) with it.
10. SDK → IDP: action=submit_signature {keyId, signature, mapp}
11. IDP verifies → step=completed {authCode, expiresAt}
12. Browser: PKCE auth code + verifier → /api/exchange
13. Backend: POST /oauth2/token with X-Config-Id header → idToken + claims.
```

### 3.2 Returning user, bootstrapped (MFA-skip)

```
1. Browser: auth.start(email)
2. SDK → IDP: action=start
3. IDP recognizes the device (identifier matches a registered keyId)
4. IDP → SDK: step=device_challenge {challenge, ...}
5. (handleDeviceChallenge as above; no OTP)
6. → submit_signature → completed
7. PKCE exchange → claims.
```

This is the **passwordless happy path** — zero typed credentials. Today
it requires that the SDK's IndexedDB still holds the UAK + DeviceRecord
from a prior enrollment on the same browser profile. Phase A.3 plans to
move that storage into the agent so the trust survives across browser
profiles / private windows on the same Windows user.

### 3.3 Hello as the user-presence gate

The agent layers a Windows Hello prompt on top of any authentication
attempt. Two distinct Hello surfaces:

1. **Presence check** (`/v1/presence_check`). The browser-side wrapper
   calls this before the SDK starts. Hello fires; on success the agent's
   in-memory presence cache is stamped (5-min TTL). Subsequent presence
   calls within the TTL resolve immediately without an OS prompt.
2. **TPM-bound key release** (in `tpm.rs`). When a `TpmKeyStore`
   operation needs to wrap or unwrap the device record, it asks the
   `KeyCredentialManager` to sign a canonical message with the
   per-account RSA credential. That request *requires* a fresh
   biometric verification at the OS level — the OS will not release
   the signing capability without it. The signature is HKDF-stretched
   into a 256-bit AES key used to wrap the on-disk record.

The first surface is a presence assertion. The second is a cryptographic
gate — failing Hello means the wrap key literally cannot be derived,
period. Phase A.6 made the agent's storage layer use the second.

---

## 4. Cryptographic primitives

| Primitive | Use | Crate / API | Parameters |
|---|---|---|---|
| **P-256 ECDH (TPM-resident)** | **Phase A.4 UAK ↔ peer shared secret. UAK private scalar never leaves the TPM.** SS handle returned by `NCryptSecretAgreement` is opaque, but the agent extracts the 32-byte SS via `NCryptDeriveKey(TRUNCATE)` to perform HKDF in Rust (see "Known deviation" below) — SS is `Zeroize`d after the expand and is not returned to the SDK. | Win32 NCrypt via `ncrypt::real::RealBackend` (`MS_PLATFORM_CRYPTO_PROVIDER`) | Persistent key created with `NCRYPT_EXPORT_POLICY_PROPERTY = 0`; ECDH via `NCryptSecretAgreement` returning an opaque handle |
| X25519 ECDH | Phase A.3.1 (legacy) UAK ↔ peer shared secret | `x25519-dalek` | 32-byte secret, raw 32-byte derived ss. Records pre-PR-#10 still verify via this path until they age out / users re-enroll. |
| HKDF-SHA256 | All key derivations from `SS`. **Currently runs in Rust** (`hkdf` crate) for both A.3.1 and A.4 — Microsoft Platform Crypto Provider rejects `BCRYPT_KDF_HKDF`'s parameter list (`NTE_INVALID_PARAMETER`) on commodity Win11 boxes, so the A.4 path extracts SS via `NCryptDeriveKey(TRUNCATE)` and HKDFs it in software. SS is `Zeroize`d after the expand. See [Known deviation](#known-deviation--hkdf-runs-in-agent-memory). | `hkdf` crate; intended NCrypt `KDF_HKDF` once the platform provider accepts it | salt = stage-specific, info = `Symmetrickey0` / `Symmetrickey1` / `Symmetrickey2` / `SS_tag` / `HDS`, L = 256 bits |
| AES-GCM-256 | `combinedprs` wrap, salt0 wrap, keyset wrap, TPM wrap-key | `aes-gcm` | 12-byte nonce, 16-byte tag, no AAD |
| Ed25519 | Sign `challenge ‖ domain`. Seed reconstructed via 2-of-2 XOR (`d_client` from wrapped `combinedprs`, `d_server` from IDP) | `ed25519-dalek` | RFC 8032; 64-byte signature; reconstructed `d_seed` zeroized via `Zeroizing` |
| SHA-256 | hindex transcript, file-name hashes, `combinedprs` hash for `sk1` derivation, dfp `bui` (`@1`-suffixed) | `sha2` | — |
| RSA-2048 PKCS#1v1.5 | Hello-bound TPM credential signing (`TpmKeyStore` wrap-key derivation) | Windows `KeyCredentialManager` | Deterministic signature over a fixed canonical message — HKDF-stretched into 256-bit AES wrap key |

All primitives are FIPS-friendly choices. The `aws-lc-rs` rustls provider
is installed at startup, replacing the default `ring` to keep the agent
on a single FIPS-pursuable stack.

---

## 5. Key management — what lives where

### 5.1 The UAK (User Application Key)

The device's stable DH identity. Two generations live in the codebase; new enrollments only ever produce A.4.

**Phase A.4 — TPM-resident P-256 (canonical, default).** A persistent NCrypt P-256 keypair created in `MS_PLATFORM_CRYPTO_PROVIDER` with `NCRYPT_EXPORT_POLICY_PROPERTY = 0`. The private scalar is non-extractable; it cannot leave the TPM. ECDH (`NCryptSecretAgreement`) returns an opaque secret handle. HKDF *should* run inside the TPM via `NCryptKeyDerivation(BCRYPT_KDF_HKDF)` — the profile (`Hawcx_v1_Windows_Agent_Profile.md §3`) requires it — but the Microsoft Platform Crypto Provider rejects that KDF's parameter list in practice, so the agent extracts the 32-byte SS via `NCryptDeriveKey(TRUNCATE)` and runs HKDF in the `hkdf` crate, then `Zeroize`s the SS buffer. The `SS` bytes therefore *do* transit Rust heap during the expand, but are not persisted and not returned over the loopback API; only the 32-byte derived outputs (`SK0`, `SK2`, `HDS`, `SS_tag`) cross the boundary back to the SDK. See [Known deviation](#known-deviation--hkdf-runs-in-agent-memory) for the full story and the deferred fix. The on-disk `DeviceRecord` carries only `tpm_key_handle_name` (a deterministic 64-hex string) — losing the file does not lose the key, and finding the file does not yield the key.

#### Known deviation — HKDF runs in agent memory

The profile (`Hawcx_v1_Windows_Agent_Profile.md §3`) specifies that all derivations from `SS` happen inside the TPM via `NCryptDeriveKey(BCRYPT_KDF_HKDF)`, so SS itself never appears in scalar form outside the chip. The Microsoft Platform Crypto Provider on commodity Win11 boxes rejects our `BCryptBufferDesc` parameter list with `NTE_INVALID_PARAMETER` when `BCRYPT_KDF_HKDF` is requested. The agent's `ncrypt::real::RealBackend::derive_hkdf` therefore:

1. Calls `NCryptDeriveKey(TRUNCATE)` to read the raw 32-byte SS into a Rust `Vec<u8>`.
2. Runs `hkdf::Hkdf::<Sha256>::new(Some(salt), &ss).expand(info, &mut out)` for each of `SK0`, `SK1`, `SK2`, `HDS`, `SS_tag`.
3. `Zeroize`s the SS buffer.

**What still holds:**

- The UAK private scalar is genuinely TPM-resident and non-extractable. It cannot be exported.
- Hello-gating still applies on every `NCryptSecretAgreement`.
- Only the 32-byte HKDF outputs cross the loopback boundary back to the SDK (in the A.4 path).

**What weakens vs. the profile:**

- An attacker with code execution inside the agent process during a sign-in can read SS from the heap before `Zeroize` runs. Strictly weaker than the in-TPM-HKDF design, where the same attacker would only see HKDF outputs.

**Deferred:** restore strict §3 compliance once a Windows / NCrypt build is found that accepts `BCRYPT_KDF_HKDF` against `MS_PLATFORM_CRYPTO_PROVIDER`. The fix is local to `derive_hkdf` — no caller signatures change.

**Phase A.3.1 — X25519 (legacy).** Records enrolled before PR-#10 store a 32-byte X25519 secret inside the wrapped `DeviceRecord` (`uak_secret`). These continue to verify via the legacy in-memory path until they age out or users re-enroll. The `path` field in `challenge_handler`'s log line distinguishes `tpm_a4` from `legacy_a3_1`; once the legacy count hits zero we can delete `zka::handle_device_challenge`.

The Phase A.2 framing where "the SDK generates and persists [the UAK]" no longer applies — the SDK fork's `RemoteCryptoStorage` round-trips through the agent for both legacy A.3.1 and current A.4 records.

### 5.2 The signing key

A 32-byte Ed25519 secret. Used to sign each device challenge. Wrapped
with AES-GCM-256 under `sk0` (derived per-enrollment from `(ss, salt0,
"Symmetrickey0")`). The wrapped form (`combinedprs`) is what's
persisted; the unwrapped secret only exists in memory during the brief
window between Hello returning Verified and the signature operation
completing.

### 5.3 The TPM-bound wrapping credential

Per `(config_id, email)` we create a `KeyCredentialManager` credential
named `Hawcx:<sha256(email|config_id)>`. The OS stores this as an
RSA-2048 keypair in the TPM (or in the Microsoft Software Key Storage
Provider on machines without a TPM, automatically). The OS will not
release the signing capability without a fresh Windows Hello
verification. We ask the credential to sign a fixed canonical message
(`hawcx-desktop-agent: wrap-key-derivation v1`); the resulting
deterministic RSA-PKCS1v1.5 signature is HKDF-stretched into a 256-bit
AES key (`info = "hawcx-tpm-wrap-aes256-v1"`) used to wrap the
serialized `DeviceRecord` JSON before it hits disk.

### 5.4 DPAPI fallback wrap

For machines without `KeyCredentialManager` support (e.g. very old
Windows 10 builds, no Hello hardware), the agent falls back to
`DpapiKeyStore` which uses `CryptProtectData` (user scope, no entropy)
to encrypt the same JSON. DPAPI ciphertext is decryptable only when
logged in as the same Windows user. Hello does *not* gate the DPAPI
fallback — it's a graceful-degradation mode, not an equivalent
security posture. The agent logs which mode it's running in at startup.

### 5.5 Wrap-key cache

`tpm.rs` keeps an in-process `Mutex<HashMap<credential_name, (Instant,
[u8; 32])>>` mapping each credential to its derived AES key. A 5-minute
TTL governs how long the cache survives without re-prompting Hello. The
cache is cleared on agent restart and on the tray's "Lock now" action.
This is the user-facing *"don't make me Hello-prompt for every web
login"* affordance; it doesn't weaken the gate (the credential is still
TPM-resident; cache is in-process volatile memory) but it does mean a
local malicious process running as the same Windows user could read the
key during the cache window. Such a process could already trigger the
Hello prompt itself, so this isn't a new attack vector.

### 5.6 Presence cache

Separately, `biometric.rs` keeps a `HashMap<String, Instant>` of the last-successful Hello. **Default scope is per-account** — keyed on `(config_id, email)` so verifying as alice does not satisfy a subsequent verification as bob. **Default TTL is 60 seconds**, short enough that walk-away-and-back forces a fresh gate but long enough that picker-click → Hello → retry-click flows don't re-prompt. Both scope and TTL are operator-configurable via the dashboard's Settings tab (persisted to `settings.json`); `Universal` collapses every key to a single shared timestamp, `Disabled` (or TTL=0) skips the cache entirely.

The cache is also written by `note_presence_for(config_id, email)`, called from `setup_handler`, `challenge_handler`, and `uak::derive_handler` after a successful keystore op when `is_hello_gated()` is true — this is the implicit-Hello path where Hello fires inside `TpmKeyStore`'s wrap-key derivation rather than via an explicit `verify_user_presence_for` call. Without `note_presence_for`, the cache (and `/v1/health::last_hello_age_seconds`) would only reflect explicit-gate paths and stay null after every successful sign-in.

Cleared on agent restart, on the tray's "Lock now" action, and on `dashboard_lock_and_hide` (the dashboard's idle auto-lock). See [CLAUDE.md "Per-user biometric isolation"](../CLAUDE.md) for the cross-account rationale.

### 5.7 TLS material

`tls.rs` generates a self-signed certificate with `rcgen` on first
launch (10-year validity for POC convenience), stored at
`%APPDATA%\Hawcx\agent\certs\agent.{pem,key}`. The browser must trust
this cert; the demo's installation guide includes the
`Import-Certificate -CertStoreLocation Cert:\LocalMachine\Root`
command. Production deployments would use a managed cert with proper
CA chain.

---

## 6. Storage layout

```
%APPDATA%\Hawcx\agent\
├── certs\
│   ├── agent.pem    # Self-signed TLS cert (10y)
│   └── agent.key    # Private key (file ACL: current user only)
└── keys\
    ├── {sha256(email)}.key             # Phase 6 Ed25519, DPAPI-wrapped
    └── sdk\
        ├── {sha256(email|cfg)}.dev     # DeviceRecord JSON,
        │                               # TPM-wrapped (TpmKeyStore) or
        │                               # DPAPI-wrapped (DpapiKeyStore fallback)
        └── {sha256(email|cfg)}.meta    # PLAINTEXT picker + replay-tuple
                                         # cache (schema_version,    ← A.6
                                         #  config_id, email,
                                         #  algorithm, enrolled_at_ms,
                                         #  expires_at_ms, last_used_at_ms,
                                         #  tpm_key_handle_name,   ← A.4
                                         #  keyset_b64, hindex_b64,
                                         #  sk2_b64)
                                         # No private-key bytes.
```

The `schema_version` field (added in Phase A.6 PR-1) is a non-secret integer mirroring `DeviceRecord::schema_version`. The **enforcement** lives at challenge time: `zka::handle_device_challenge` and `zka_a4::handle_device_challenge` both refuse records whose version exceeds `DeviceRecord::SUPPORTED_SCHEMA_VERSION`, returning `ZkaError::UakLost` — which the SDK already handles as a re-enroll prompt. The picker (`list_accounts`) propagates `schema_version` through `AccountSummary` so a future UI layer can decorate forward-incompat rows ("written by a newer agent — re-enroll required"), but currently surfaces the row unchanged because the challenge-layer gate is the actual security boundary; an attacker who could insert a forward-incompat record on disk has same-Windows-user write access, in which case the picker enumeration is the least of the concerns. Pre-A.6 sidecars surface as version 1 via `#[serde(default)]`.

The `tpm_key_handle_name` field (added with the dashboard work, PR #15) is a deterministic 64-hex name that the agent uses to re-open the persistent NCrypt key on each sign-in. It is *not* a secret — anyone with the name and access to this Windows user's TPM can open the key, but doing that already requires running as this user, and `MS_PLATFORM_CRYPTO_PROVIDER` will fire Hello before it releases any signing capability. Surfacing the field in the plaintext sidecar lets the dashboard render the A.3.1-vs-A.4 phase pill without unwrapping the encrypted `.dev` blob.

The plaintext `.meta` sidecar serves two purposes:

1. **Picker hydration without Hello.** Identifiers (`config_id`, `email`,
   `algorithm`, `enrolled_at_ms`, `expires_at_ms`, `last_used_at_ms`)
   drive the tray picker on the first page load. None are secret —
   `email` lives in the user's address book and `config_id` is a public
   Hawcx project identifier. `last_used_at_ms` is updated by
   `KeyStore::touch_last_used` at every successful sign-in to power the
   "X ago" suffix in the tray submenu.

2. **Replay-tuple cache (Phase A.3.1+).** `keyset_b64`, `hindex_b64`, and
   `sk2_b64` are the IDP-replay tuple. Wire behavior is split: `keyset`
   is uploaded to the IDP **once at registration** (TLS plaintext) and
   stored server-side; `hindex` and `sk2` are re-transmitted on **every
   subsequent login** so the IDP can retrieve the stored `keyset` and
   decrypt it transiently per ceremony. See `Hawcx_v1_Windows_Agent_Profile.md §6`
   step 8 and `§7` step 2. All three are protocol-public — the IDP
   receives them in plaintext over TLS at the points described. Caching
   all three locally lets the agent answer `uak_lookup` without firing
   Hello (the wrap-key derivation is deferred to challenge time when
   the Ed25519 secret is actually needed). See
   [`storage.rs::DeviceRecordMeta`](../agent/src-tauri/src/storage.rs)
   and the audit summary in §11.5 below.

The `.dev` file holds all the **private** material: the wrapped
Ed25519 signing seed (`combinedprs`), the per-record AES wrap-key inputs,
and (for A.4 records) the deterministic NCrypt key name. Loss of the
`.meta` cache without the `.dev` blob does not enable any attack — the
attacker cannot sign challenges without `combinedprs`, which only
unwraps via DPAPI (legacy) or TPM (A.4).

Windows ACLs restrict the entire `%APPDATA%\Hawcx\agent\` tree to the
current user. DPAPI further encrypts the contents under the user's
master key. TPM further binds the wrap key to the user's Hello
credential. Three independent layers of per-user binding.

---

## 7. Threat model and mitigations

### 7.1 Attacker with code execution as the same Windows user

**Capability:** can read all files in `%APPDATA%\Hawcx\agent\`, can call
DPAPI as the user, can talk to `127.0.0.1:4443`, can prompt Hello.

**What they get:**
- DPAPI-wrapped device records → trivially decrypted (DPAPI doesn't gate
  on Hello).
- TPM-wrapped device records → can request a Hello prompt themselves.
  If the user passes Hello (because the attacker phished a click), they
  get the wrap key. If the user refuses, the credential never releases.

**What they don't get:**
- Anything signed by Hello-gated credentials *without* user interaction.
- The `KeyCredentialManager` signing key itself (TPM-resident).

**Mitigation:** match — this is the standard malicious-process-on-host
threat. We don't claim defense against an actively-running attacker on
the user's account; the security claim is that the attacker can't sign
without **a user's biometric click**. The user is in the loop.

### 7.2 Attacker with disk image only (powered-off laptop)

**Capability:** offline forensic copy of `%APPDATA%\Hawcx\agent\`.

**What they get:**
- TLS cert PEM (public).
- Plaintext `.meta` sidecars including the IDP-replay tuple
  (`keyset_b64`, `hindex_b64`, `sk2_b64`). Per the protocol design,
  `keyset` was uploaded to the IDP at registration (TLS plaintext) and
  is held server-side; `hindex` and `sk2` are re-transmitted to the IDP
  on every subsequent login (also TLS plaintext). None are
  session-secret. With `sk2_b64` and `keyset_b64` together an attacker
  with disk access can locally decrypt to reveal `Pus` (Ed25519 *public*
  key) + `combinedsalt` + `d_server`. None of these alone enable
  signing. Note that the local `.meta` cache exposes more than the
  IDP's at-rest record store does: server-side, `Pus` is sealed inside
  `keyset` and is not unwrapped except transiently per ceremony when a
  fresh `sk2` arrives. The local cache trades that posture for picker
  performance — see §11.5.

**What they don't get:**
- DPAPI-wrapped blobs without the user's Windows password / domain
  master key (DPAPI is bound to the OS-level user secret).
- TPM-wrapped blobs at all — the AES wrap key is derived from a
  signature only the TPM can produce, and the TPM is fused to the
  motherboard.
- The Ed25519 *signing* key. The seed is XOR-split into `d_client`
  (held inside the wrapped `combinedprs` in the `.dev` file) and
  `d_server` (returned by the IDP at challenge time inside
  `combinedsalt`). Reconstruction requires both halves; `.meta` only
  exposes one half (`d_server`).

**Mitigation:** match — TPM binding makes disk-only attacks infeasible
on A.4 records. DPAPI fallback machines retain Windows-user-password-
level protection. The `.meta` replay-tuple cache adds **no new attack
surface** beyond what the protocol itself transmits in plaintext on
every login. See §11.5 audit.

### 7.3 Attacker with physical access to unlocked machine

**Capability:** can interact with the desktop, including triggering a
sign-in flow and watching the user pass Hello.

**What they get:**
- Whatever the user explicitly authorizes during their session. Same
  threat as a stolen unlocked laptop with any other auth system.

**What they don't get (post-PR-#15):**
- Visibility of enrolled accounts via the dashboard. Pre-PR-#15 anyone
  could right-click the tray and read the full Accounts submenu;
  opening the dashboard window now requires a fresh Hello, and the
  dashboard auto-locks after 5 minutes of idle (JS-side timer on
  keydown/pointer/wheel) with a 10-minute Rust-side `Focused(false)`
  watchdog as a defense-in-depth backstop. Re-opening requires fresh
  Hello.

**Mitigation:** **Lock now** in the tray clears the presence cache and
the TPM wrap-key cache so a returning user has to re-Hello.
`dashboard_lock_and_hide` (the auto-lock target) does the same and
hides the dashboard window. Otherwise we rely on the Windows session
lock (Win+L). Auto-lock policy is the OS's responsibility, but the
dashboard's own idle-lock provides a useful second floor specifically
for the case where the user's session is unlocked but the dashboard
window has been left open and unattended.

**Phase A.6 PR-5 — Fast User Switching / RDP-disconnect.** The
`session_monitor` task (in `agent/src-tauri/src/session_monitor.rs`)
polls `WTSQuerySessionInformationW` every 60 seconds; on a detected
`WTSActive → WTSDisconnected` transition (FUS away, RDP idle
disconnect, screen lock with session disconnect), the monitor eagerly
calls `tpm::clear_wrap_cache()` + `biometric::clear_presence_cache()`
so the original user reconnecting always re-prompts Hello. This
defends the second-human-at-the-same-keyboard scenario where the
first user's wrap+presence caches would otherwise still be warm in
memory for the duration of the cache TTLs (60s default presence,
5min default wrap). The monitor runs under a supervisor that
respawns on panic with a 60s backoff and emits Event Log critical ID
1000 on any panic — silent watchdog death is itself observable.

### 7.4 Network attacker on the same LAN

**Capability:** can ARP-spoof, intercept DNS, talk to the agent's bound
loopback port (`127.0.0.1:HAWCX_AGENT_PORT`, default 4443; ephemeral
fallback if 4443 is taken on the local machine — see Phase A.6 PR-4
and `port_json.rs`) on the victim's IP.

**What they get:**
- Nothing — the agent binds to `127.0.0.1` only, never `0.0.0.0`. The
  socket is loopback-only enforced by the OS network stack. Other
  machines on the LAN cannot reach it.
- The IDP traffic is end-to-end TLS via rustls; LAN attackers have no
  ability to tamper without breaking the IDP's cert chain.

**Mitigation:** match — loopback bind is verified in spec §8.2 and
runtime via `netstat -an | findstr 127.0.0.1:` (the port number itself
is operator-configurable via `HAWCX_AGENT_PORT` and falls back to
ephemeral if taken; the loopback address is the invariant, not the
port). The actual bound port is also recorded in
`%APPDATA%\Hawcx\agent\port.json`.

### 7.5 Attacker on a different Windows user account

**Capability:** logged into the same physical machine as a different
Windows user with administrator privileges.

**What they get:**
- File ACLs on `%APPDATA%\Hawcx\agent\` resist trivial reads, but
  administrator can override file ACLs.
- DPAPI ciphertext from the other user's session is *cryptographically*
  inaccessible — DPAPI's master key is per-user, derived from that
  user's Windows password. Administrator file access doesn't recover it.
- TPM-bound credentials are scoped per Windows user; no other user's
  Hello (or absence thereof) can release them.

**Mitigation:** match — this is the per-Windows-user isolation note in
[CLAUDE.md](../CLAUDE.md). Two humans wanting biometric isolation MUST
use separate Windows accounts.

### 7.6 Compromised browser tab (XSS, malicious extension)

**Capability:** can issue any HTTP request the page can issue, including
to `127.0.0.1:4443`.

**What they get:**
- Can call `/v1/presence_check`, `/v1/sdk_setup_device`,
  `/v1/sdk_device_challenge` — but each of those triggers a visible
  Windows Hello prompt the user must approve.
- Can read picker metadata via `/v1/list_accounts`.
- Cannot bypass Hello (the OS is the gate).

**Mitigation:** the Hello prompt is the user-visible deceleration. CORS
allow-list pins the agent to `http://localhost:3000` and
`http://127.0.0.1:3000` so a random page on a different origin cannot
even reach the endpoints. For higher-trust scenarios, the agent could
require the requesting origin to embed an `X-Hawcx-Project-Key` (config
ID) and reject unknown projects.

### 7.7 Phishing / social engineering

**Capability:** a fake page or email tricks the user into approving a
sign-in.

**What they get:**
- The user might pass Hello on a fake "Sign in to Hawcx" page that
  embeds the agent's localhost URL — but the page can only sign for the
  user's own account against the user's actual IDP. The phisher cannot
  intercept the auth code unless they also control DNS or the user's
  browser.

**Mitigation:** the auth flow is bound to the demo's domain via PKCE
and the IDP's redirect/origin checks. End-to-end the phisher has no way
to receive the resulting ID token.

---

## 8. Network and CORS controls

| Control | Value |
|---|---|
| Bind address | `127.0.0.1:4443` only (loopback enforced) |
| TLS | rustls + `aws-lc-rs` provider; self-signed cert, 10-year validity |
| CORS allow-origin | `http://localhost:3000` and `http://127.0.0.1:3000` exactly — never `*` |
| CORS methods | `GET, POST, OPTIONS` |
| CORS headers | `Content-Type`, `X-Hawcx-Project-Key` |
| Outbound to IDP | rustls + system trust store; `X-Config-Id` header carries the project identifier |
| Health endpoint auth | None — public probe so SDK can detect the agent without burning a Hello prompt |

---

## 9. Logging, privacy, telemetry

`tracing` + `tracing-subscriber` to stderr only. No telemetry collection,
no remote logging. The discipline (enforced by code review):

- **Safe to log:** email addresses, config IDs (truncated for shoulder-
  surfing), correlation IDs, HTTP status codes, error variant names,
  outbound URLs (path only — no auth headers).
- **NEVER log:** private key bytes (raw or wrapped), decrypted material,
  signature bytes, full challenges, project API keys.

The tray's **Show status** action surfaces status to the user via a
Windows toast — no secret material, just version, port, keystore mode,
config_id prefix, account count, Hello availability, and last-presence
age.

---

## 10. Phase status

| Phase | Status | Notes |
|---|---|---|
| 1 — Tray scaffold | ✅ Shipped | Tauri 2 tray; multi-account submenu; "Lock now"; "Open log file"; "Copy diagnostics"; per-row "X ago" suffix |
| 2 — Localhost HTTPS | ✅ Shipped | Loopback bind verified, CORS allow-list, `/v1/health` includes `bind` + `preconditions` block |
| 3 — Cert trust documentation | ✅ Doc | `Import-Certificate` one-liner in DEMO.md (admin step) |
| 4 — Hello + DPAPI fallback | ✅ Shipped | `UserConsentVerifier` wrapper, Ed25519, DPAPI key store |
| 5 — IDP client trait | ✅ Shipped | reqwest+rustls; `X-Config-Id` header |
| 6 — Enroll + authenticate handlers | ✅ Shipped (legacy) | Kept for back-compat tests; not on the live A.4 sign-in path |
| 7 — SDK wrapper module | ✅ Shipped | TypeScript `HawcxDesktopPresence` (`presence.gate`, `listAccounts`); `AgentCryptoStorage` (Phase A.3 proxy) |
| 8 — Demo app | ✅ Shipped | Editorial dark UI; three-preconditions panel mirrors §1; `/v1/health::preconditions` strip mirrors §12 |
| A.2 — SDK fork hooks | 🪦 Retired | `globalThis.__HAWCX_DEVICE_HANDLERS__` deleted in PR #3; superseded by A.3 |
| A.3 — Agent as canonical UAK store | ✅ Shipped (default on, PRs #1–#3) | `RemoteCryptoStorage` round-trips browser SDK reads/writes through the agent over loopback |
| A.3.1 — Full byte-exact device challenge | ✅ Shipped (default on, PRs #4–#6) | Agent computes `keyset` + `hindex` byte-for-byte against `@hawcx/core` so the IDP marks the device trusted |
| A.4 — TPM-resident UAK | ✅ Shipped (default on; sole enrollment path post-PR-#10) | P-256 NCrypt key in `MS_PLATFORM_CRYPTO_PROVIDER`, `dwExportPolicy=0`. NCrypt `KDF_HKDF` + `SS_tag` + 2-of-2 XOR per `Hawcx_v1_Windows_Agent_Profile`. `502 TPM_REQUIRED` on TPM-less hosts. UAK_LOST recovery on image-restore (PR #11). |
| A.5 — Multi-account picker | ✅ Shipped | Hold-to-confirm rows, last-used sort |
| A.6 — TpmKeyStore (Hello-bound wrap) | ✅ Shipped | `KeyCredentialManager` deterministic-signature → HKDF → AES-256; `.meta` sidecar avoids burning Hello on picker render |
| Tray UX (PR #12) | ✅ Shipped | Red-dot TPM-unavailable badge; per-account "X ago"; tooltip; menu refresh on enroll/forget/sign-in |
| Tray ops (PR #13) | ✅ Shipped | "Open log file" + "Copy diagnostics to clipboard"; redacted bundle (SHA-256-truncated emails, truncated `config_id`); regression-tested invariant |
| Hello-gated dashboard (PR #15) | ✅ Shipped (opt-in via `HAWCX_AGENT_DASHBOARD_ENABLED=1`) | Tabs: Status / Accounts / Logs / Diagnostics. Two-layer IPC auth (capability ACL + per-call window-label guard). Idle auto-lock 5min JS / 10min Rust. Closes the §7.3 unattended posture. |
| Dashboard exit guard (PR #16) | ✅ Shipped | `RunEvent::ExitRequested` distinguishes window-cascade close (prevented) from explicit Quit (`app.exit(0)` sets a non-`None` code that bypasses the guard). |
| Plan: "Try to break it" §7 panel | ✅ Shipped | Lives in dashboard's Diagnostics tab. Was originally planned as an env-flag-gated HTTP route; reshaped into IPC commands when the dashboard landed. |
| Future: agent-issued per-transaction signing | 🔭 Planned | High-stakes-action signing endpoint that binds biometric to specific structured payloads. See repo docs / brainstorming notes. |
| Future: AI-agent capability tokens | 🔭 Planned | `dashboard_grant_capability` issuing TPM-signed, time-boxed, scope-limited tokens for local AI agents. |
| Future: TPM attestation chain at enrollment | 🔭 Planned | EK cert + PCR quote in the enrollment payload for high-assurance buyers. |
| Future: self-hosted / air-gapped IDP | 🔭 Planned | Helm chart / Docker Compose so the entire stack runs in-VPC. |
| Production hardening | 🔭 Planned | MSI installer, code signing, EV cert, auto-update, autostart at logon, managed cert trust |

---

## 11. Phase A.3 design — agent as canonical UAK store

> **Historical — shipped 2026-05-01 across PRs #1–#3.** Retained here because the section explains the design rationale that the live code embodies. For the current state of UAK ownership see §5.1.

**One-line:** before Phase A.3, the agent ran *alongside* the SDK's WebCrypto+IndexedDB keystore (parallel enrollments). Phase A.3 made the agent's keystore the single source of truth — the SDK's UAK lives only inside the agent, gated by Windows Hello, surviving Incognito and IndexedDB wipes.

### Where the UAK lives today

```
@hawcx/core ──► WebCrypto.generateKey()          ──► IndexedDB         (the UAK — IDP trusts this)
agent       ──► ed25519-dalek + x25519-dalek     ──► DPAPI/TPM blob    (DeviceRecord — parallel keys, IDP doesn't accept these)
```

The IDP-trusted private key (UAK) is browser-resident. Hello on the agent currently gates *user presence*, not *the actual signature* — the signature is performed by WebCrypto in the browser using IndexedDB-backed key material. That's why Incognito or DevTools → Clear IndexedDB forces a fresh OTP: the SDK has lost the UAK, even though the agent's `DeviceRecord` is intact.

### Where Phase A.3 moves it

Fork (or upstream) `@hawcx/core` to expose a small pluggable interface for the four UAK operations the SDK performs. Strawman:

```ts
interface CryptoStorage {
  generateAndStoreUAK(userid): Promise<PublicKey>;
  loadUAKPublicKey(userid): Promise<PublicKey | null>;
  signWithUAK(userid, message): Promise<Signature>;
  deleteUAK(userid): Promise<void>;
}
```

Default implementation: today's WebCrypto + IndexedDB. New implementation: an `AgentCryptoStorage` that turns each call into an HTTPS POST to `https://127.0.0.1:4443`. The agent does keygen, persists under `(config_id, email)` in TPM-wrapped storage, and returns only public bytes. On `signWithUAK`, the agent fires Hello (gated by the per-account presence cache), unwraps the UAK, signs, returns the signature.

```
@hawcx/core ──► AgentCryptoStorage RPC ──► https://127.0.0.1:4443
                                            │
                                            ▼
                                       agent → TPM-wrapped UAK (Hello-gated)
```

### What changes after Phase A.3

| Property | Before A.3 | After A.3 |
|---|---|---|
| Where the UAK is stored | Browser IndexedDB (WebCrypto-managed) | Agent's TPM-wrapped storage (or DPAPI fallback) |
| Signature operation | WebCrypto in-browser | RPC to agent → Hello → TPM/DPAPI unwrap → ed25519 sign |
| Incognito sees the UAK? | No (fresh IndexedDB) | Yes (agent is shared) |
| DevTools → Clear IndexedDB wipes the UAK? | Yes | No |
| "Forget device" wipes the UAK? | No (IDP + IndexedDB still hold it) | Yes (the only copy is in the agent) |
| Different Windows user can sign? | Possible (their browser, their UAK) | No (Windows-user-scoped TPM credential) |

### What it costs

1. **Fork or hook into `@hawcx/core`.** Cleanest path is upstream (a `cryptoStorage` config option on `createHawcxAuth({...})`). Otherwise we maintain a vendored fork. Patch surface is small — `CryptoStorage` is a thin abstraction inside `@hawcx/core/internal/`.
2. **Byte-exact crypto in Rust.** The agent must produce keysets, hindexes, and signatures bit-identical to WebCrypto, because the IDP verifies them server-side. Today's stub doesn't (raw 32-byte X25519 vs JWK-encoded JSON; missing `dfp` device fingerprint). This is the bulk of the engineering. See [CLAUDE.md](../CLAUDE.md) "Why the agent's crypto hooks are currently disabled."
3. **Latency.** Every UAK operation becomes an HTTP round-trip + Hello-cache lookup instead of an in-process WebCrypto call. Sub-100ms locally with the cache warm, but it's a real round-trip and Hello on cache miss.
4. **Wider blast radius if the agent is compromised.** Today an attacker who gets the agent's `DeviceRecord` ciphertext gets *parallel* keys the IDP doesn't accept. Post-A.3, they get *the* UAK — same key the IDP trusts. Mitigations already in place: TPM non-exportable RSA wrap (`tpm.rs`), Hello-gated unwrap, single-origin CORS lock, loopback-only bind.

### Why we haven't shipped it

The byte-exact crypto + IDP integration work is real engineering, gated on whether the desktop story has demand beyond the demo. The current arrangement — agent enrollment runs *alongside* SDK enrollment, both bootstrapped from the same OTP — gets us 80 % of the UX (multi-account picker, Hello pre-gate, TPM binding) for 20 % of the risk and effort. A.3 is the right next investment when desktop volume justifies it.

### Open questions to resolve before starting

- Will Hawcx accept an upstream `cryptoStorage` injection point in `@hawcx/core`, or do we maintain a fork? (Affects long-term maintenance cost.)
- Exact JWK shape the SDK serializes for `peerPublicKeyJWK` — needed for byte-exact `hindex` reproduction in Rust.
- How `dfp` (device fingerprint) is generated browser-side, and whether the agent should mirror that or supply its own via a new IDP field.
- Authorization model on the localhost endpoint — today CORS gates the *origin*; for sign operations we may want a per-call PKCE-style nonce so a malicious page on the allow-listed origin can't silently sign-bomb.

---

## 11.5 Audit — replay-tuple cache (`.meta` sidecar, A.3.1+)

This section is referenced from §6 (storage layout) and §7.2 (offline
disk attack). Audit cadence: re-review whenever a new field is added to
the `DeviceRecordMeta` struct, or when the protocol changes what's
considered protocol-public vs session-secret.

### Cached fields and their classification

| Field | Class | Why it is in the cache |
|---|---|---|
| `config_id` | public | Hawcx project identifier; needed for picker grouping. |
| `email` | identifying | User-typed; used as the picker label. |
| `algorithm` | public | Currently always `"Ed25519"`. Picker telemetry. |
| `enrolled_at_ms` / `expires_at_ms` | metadata | UI-only; expiry check happens server-side. |
| `last_used_at_ms` | metadata | Wall-clock millis of the last successful sign-in. Bumped by `touch_last_used`. UI-only ("X ago" picker rendering). Reveals login activity but no key material. |
| `keyset_b64` | protocol-public | AES-GCM(SK2, iv2, Pus ‖ combinedsalt ‖ d_server). Sent to IDP plaintext at every login. |
| `hindex_b64` | protocol-public | SHA-256 transcript hash. Sent to IDP plaintext at every login. |
| `sk2_b64` | protocol-public | HKDF-derived wrap key for `keyset`. Sent to IDP plaintext so IDP can decrypt `keyset`. |

"Protocol-public" means the IDP receives the bytes in plaintext over
TLS as part of the legitimate sign-in flow. Caching them locally does
not exfiltrate anything the IDP isn't already routinely seeing.

### Adversary analysis

**Attacker with read-only access to `.meta` only (no `.dev`, no DPAPI/
TPM unwrap capability):**
- Can decrypt `keyset_b64` using `sk2_b64` to recover
  `Pus ‖ combinedsalt ‖ d_server`.
- `Pus` is the Ed25519 *public* verifying key — non-secret by definition.
- `combinedsalt` is protocol-public (IDP returns it at challenge time).
- `d_server` is one half of the XOR-split Ed25519 signing seed. Cannot
  reconstruct the seed without `d_client`, which lives encrypted inside
  `combinedprs` in the `.dev` blob.
- **Net:** attacker cannot sign challenges. Cache exposure is bounded
  by the protocol's own plaintext-on-the-wire surface.

**Attacker with read-only access to both `.meta` and `.dev`:**
- A.4 records: still need TPM-resident NCrypt UAK (machine-bound) to
  derive the AES wrap key for `combinedprs`. Disk image alone fails.
- A.3.1 records on DPAPI: need the user's Windows password / domain
  master key to invoke DPAPI as that user. Equivalent threat to
  stealing the user's Windows credentials directly.

**Active attacker as same Windows user (CLAUDE.md §"Three independent
enrollment stores"):** can call the agent's own `/v1/uak_lookup` and
get the same tuple, so disk vs. API access is moot. The threat model
already concedes this case (§7.1).

### Invariants this audit relies on

If any of these are violated, re-run the audit:

1. Wire transmission of the replay tuple, broken into two sub-claims:
   (1a) `keyset` is uploaded to the IDP plaintext **once at
   registration** and stored server-side (per `Hawcx_v1_Windows_Agent_Profile.md §5`
   step 20, which returns `keyset` to the SDK; the SDK then forwards it
   in `setup_device`). (1b) `hindex` and `sk2` are sent to the IDP
   plaintext on **every subsequent login** during `request_challenge`
   so the IDP can retrieve and unwrap the stored `keyset` per ceremony
   (per `§6` step 8 + `§7` step 2). As of Phase A.3.1 / A.4: yes to
   both.
2. `combinedprs` (the wrapped Ed25519 signing seed) is **never** in
   `.meta`. (Confirmed by `DeviceRecordMeta` struct definition.)
3. `keyset` decrypts to a structure that contains only `Pus`,
   `combinedsalt`, `d_server` — not `d_client` and not the unwrapped
   signing seed. (Confirmed by `zka_a4::setup_device` recipe step 17.)
4. The `.meta` sidecar carries an `expires_at_ms` field that is
   populated at enrollment but **not currently checked by
   `read_replay_tuple`** — both the `DpapiKeyStore` and `TpmKeyStore`
   impls return the cached tuple regardless of expiry. This audit's
   conclusions do not depend on TTL enforcement (because the cached
   bytes are protocol-public anyway), but the field's presence without
   enforcement is worth noting. Wiring `read_replay_tuple` to honor
   `expires_at_ms` would tighten the attack window for stale-credential
   replay against an IDP that hasn't yet revoked the device row; doing
   so would not weaken any of the conclusions above.

If a future cache change adds a session-secret (Hello-derived wrap
key, signing key bytes, anything that decrypts to private material
without an additional credential), the cache must move to the `.dev`
side or be removed.

---

## 12. Appendix — algorithm constants

```
HKDF info strings:
  "Symmetrickey0"   — sk0 (wraps Ed25519 secret)
  "Symmetrickey1"   — sk1 (wraps salt0 in combinedsalt)
  "Symmetrickey2"   — sk2 (wraps pus || combinedsalt in keyset)
  "HDS"             — hardware-derived seed (browser-side dfp input)
  "hawcx-tpm-wrap-aes256-v1"  — agent's TPM wrap-key HKDF info

AES-GCM:
  Key length:   256 bits
  Nonce length: 96 bits (12 bytes)
  Tag length:   128 bits (16 bytes), appended to ciphertext

Ed25519:
  Signature input: challenge_bytes || domain_bytes  (raw concat)
  Output: 64-byte signature, base64-encoded for the wire

X25519:
  Public key: 32 bytes raw on the wire (hindex transcript) /
              JWK-encoded for the SDK's transcript (interop gap)
  Shared secret: 32 bytes (raw output, used as HKDF IKM)

KeyCredentialManager (per-account TPM credential):
  Algorithm: RSA-2048 with PKCS#1v1.5 SHA-256
  Credential name: "Hawcx:" + sha256_hex(email + "|" + config_id)
  Canonical sign message: b"hawcx-desktop-agent: wrap-key-derivation v1"
  Determinism: required — same input + same key → same signature

DPAPI (fallback):
  CryptProtectData / CryptUnprotectData
  Scope: user (CRYPTPROTECT_LOCAL_MACHINE flag NOT set)
  Entropy: None
  Description: None

Filename hashes:
  Phase 6 keys:    sha256_hex(email)
  Phase A device:  sha256_hex(email + "|" + config_id)
  TPM cred name:   "Hawcx:" + same hash as Phase A device
```
