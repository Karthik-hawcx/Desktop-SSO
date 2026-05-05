# Phase A.3 — `CryptoStorage` proxy: agent as canonical UAK store

**Date:** 2026-05-01
**Status:** Draft for review
**Owner:** Hawcx Desktop Agent team
**Author:** Selva Kumaraswamy, CTO
**Predecessor docs:** [`docs/SECURITY-ARCHITECTURE.md §11`](../../SECURITY-ARCHITECTURE.md), [`docs/POSITIONING-CLAIMS.md`](../../POSITIONING-CLAIMS.md), [`CLAUDE.md`](../../../CLAUDE.md)

---

## 1. Problem

Today the Hawcx Desktop Agent runs *alongside* the SDK's WebCrypto+IndexedDB keystore (parallel enrollments). The IDP-trusted UAK lives only in the browser's IndexedDB. The agent's `DeviceRecord` is a parallel record the IDP doesn't know about, so the agent today acts as a **presence gate** rather than a **credential store**.

Concrete consequences:

- Incognito tab on the same Windows user → SDK has no UAK in this profile → IDP demands a fresh OTP, even though the agent's record is intact.
- DevTools → Clear IndexedDB → same OTP-on-next-login result.
- "Forget device" from the tray only removes the parallel record — the IDP-trusted UAK lives on.
- The threat-model claims in `docs/POSITIONING-CLAIMS.md` rows 1, 2 (TPM-bound credential, phishing-resistant by construction) are aspirational rather than defensible at the current build.

Phase A.3 collapses these two stores into one: the agent becomes the canonical UAK store.

## 2. Goals & non-goals

**Goals:**

1. The IDP-trusted UAK private key **at rest** only exists in the agent's TPM-wrapped storage (DPAPI fallback for non-TPM machines). No IndexedDB copy when the agent is present. Note: the X25519 shared-secret output (`ss_bits`, 32 bytes) crosses the loopback boundary into browser memory for the duration of a single `setup_device` or `device_challenge` call — the SDK needs those bits to feed `generateHashIndex` and to derive `sk1`. This is the same transient browser-side exposure window as the pre-A.3 IndexedDB path; A.3 does not widen it.
2. Every UAK derivation operation requires a live Windows Hello gesture (gated by the existing per-account 60-second presence cache).
3. Incognito tabs and cross-browser-profile sessions on the same Windows user inherit the agent's UAK and do not require a fresh OTP.
4. Graceful degradation: if the agent isn't available (Mac, Linux, agent crashed, fresh install), the SDK falls back to its original IndexedDB `CryptoStorage` and the browser-only flow continues to work.
5. No new byte-exact-crypto burden on the Rust agent. The SDK keeps doing JWK serialization, hindex transcript building, and AES-GCM seal/open of the keyset. The IDP-verified hindex algorithm is unchanged — we are only relocating who computed `ss_bits`.

**Non-goals:**

1. Cross-platform agent (macOS/Linux). Phase A.3 stays Windows-only; non-Windows clients use the fallback.
2. UAK migration from existing IndexedDB. Existing users re-OTP once after A.3 ships. Documented in `docs/DEMO.md`.
3. DPoP / token-binding at issuance. Out of scope for A.3; it becomes possible once the UAK lives in the agent, but the wiring is a follow-up phase.
4. Step-up authentication / fresh-Hello-per-sign policy. The current 60-second presence cache continues to govern; per-operation step-up is a future feature flag.
5. Tenant-controlled fallback policy (admin-console "require agent" toggle). Out of scope for A.3; the SDK behavior is graceful fallback for everyone in v1.

## 3. Decisions locked during brainstorming

| | Decision |
|---|---|
| **Q1 — Where signing happens** | **Sign-through-agent.** The UAK private key never leaves the agent. Every UAK derivation is an HTTPS round-trip to the agent + Hello-cache lookup. |
| **Q2 — Fork vs. upstream** | **Fork now, upstream later.** Patch the vendored `demo-app/vendor/hawcx-core/` fork to validate the design end-to-end. Once stable, send a hardened `cryptoStorage?:` constructor option PR upstream. |
| **Q3 — Byte-exact strategy** | **Hybrid.** The SDK keeps doing JWK serialization, hindex transcript building, and AES-GCM seal/open. The agent only owns the UAK private bytes and one composite operation: derive shared secret + HKDF → return `sk0`+`sk2` raw bytes. |
| **Q4 — Agent-unavailable fallback** | **Graceful fallback.** Missing/unreachable agent → SDK uses original IndexedDB `CryptoStorage`. Mirrors today's `presence.gate()` agent-availability pattern. |
| **Migration** | **None.** Existing IndexedDB UAKs are dev-only at this stage. First post-A.3 login re-OTPs. Documented in `docs/DEMO.md`. |
| **Agent record ↔ UAK** | **Collapse.** The agent's existing `(config_id, email)` X25519+Ed25519 keypair (today called `DeviceRecord` in `agent/src-tauri/src/storage.rs`) **becomes** the UAK. One canonical X25519 key per account; the Ed25519 signing key derivation chain stays SDK-side, unwrapped on demand from the SDK-held keyset blob. |
| **Rollout flag** | Keep `ENABLE_AGENT_CRYPTO_HOOKS` toggle. Default `false` at PR merge; flip to `true` once live-staging end-to-end test is green. |

## 4. Architecture

### 4.1 Before (parallel enrollments)

```
SDK   ──► WebCrypto.generateKey()  ──► IndexedDB        (the IDP-trusted UAK)
agent ──► zka.rs primitives        ──► TPM/DPAPI blob   (parallel DeviceRecord, IDP doesn't know it)
```

### 4.2 After (canonical store)

```
SDK ──► CryptoStorage (patched) ──► HTTPS loopback (127.0.0.1:4443) ──► agent
                                                                          │
                                                                          ▼
                                                       TPM-wrapped UAK (Hello-gated, per-Windows-user)
```

The SDK's `CryptoStorage` becomes a thin proxy. All persistence and all UAK private-key operations live in the agent. The browser holds zero secret bytes at rest.

### 4.3 Trust scope

- **Agent → IDP:** unchanged. The IDP trusts the UAK public key registered during `setup_device`. Whether the underlying 32 public bytes were generated by WebCrypto's X25519 or by the agent's `x25519-dalek`-based keygen is invisible to the IDP — the public bytes are the same shape and the JWK shape carries them identically once the SDK normalizes via WebCrypto re-import (see risk register §12).
- **SDK → agent:** new trust edge. The SDK trusts that the agent will fire Hello before performing UAK operations and will not leak the private key. Threat-model coverage: agent runs on the same Windows user as the SDK's browser, no privilege boundary between them; loopback HTTPS prevents network attackers; single-origin CORS prevents browser-side cross-origin abuse.
- **SDK → SDK fork:** the patched `CryptoStorage` is in-process; same trust as the rest of the SDK.

## 5. Wire protocol — four new endpoints

All endpoints are loopback HTTPS POST `application/json` to `127.0.0.1:4443`, single-origin CORS allow-listed (existing config). All requests carry `{ config_id, email }` for the per-account presence-cache scoping the agent already implements.

### 5.1 `POST /v1/uak_create`

Generates a fresh X25519 keypair under `(config_id, email)` and persists in TPM-wrapped storage.

**Request:**
```json
{ "config_id": "...", "email": "alice@example.com", "domain": "example.com" }
```

**Response:**
```json
{ "public_jwk": { "kty": "OKP", "crv": "X25519", "x": "...base64url..." } }
```

Fires Hello (per-account cache miss on first call). Emits `device-enrolled` Tauri event so the tray's Accounts submenu rebuilds.

### 5.2 `POST /v1/uak_lookup`

Reports whether a UAK exists for the given account, without revealing private bytes.

**Request:**
```json
{ "config_id": "...", "email": "alice@example.com" }
```

**Response:**
```json
{ "exists": true, "public_jwk": {...} }
// or
{ "exists": false }
```

No Hello prompt — read-only metadata, mirrors `list_accounts` privacy posture.

### 5.3 `POST /v1/uak_derive`

The composite shared-secret derivation that powers SDK `setup_device` and `device_challenge`. SDK posts the peer X25519 public JWK; agent fires Hello, performs X25519 ECDH, runs HKDF-SHA256, returns the 64 bytes the SDK needs (32 bytes `sk0`, 32 bytes `sk2`).

**Request:**
```json
{
  "config_id": "...",
  "email": "alice@example.com",
  "peer_public_jwk": { "kty": "OKP", "crv": "X25519", "x": "..." },
  "salt0": "base64url",
  "salt1": "base64url"
}
```

**Response:**
```json
{
  "sk0": "base64url-32-bytes",
  "sk2": "base64url-32-bytes",
  "ss_bits": "base64url-32-bytes"
}
```

`ss_bits` = the raw X25519 ECDH output (`crypto.subtle.deriveBits` equivalent, 32 bytes). The SDK feeds this directly as the `ssBits` input to `generateHashIndex` (see [`zkp.js:119`](../../../demo-app/vendor/hawcx-core/crypto/zkp.js#L119)) and uses it to derive `sk1` from the `combinedprs` hash. Returning the raw bits — not a hash of them — preserves the existing IDP-recognized hindex algorithm; we are *not* changing what the IDP verifies, only relocating the computer of those bits from in-browser WebCrypto to the agent.

Hello fires on cache miss. The 60-second per-account TTL applies.

### 5.4 `POST /v1/uak_delete`

Removes the agent's UAK record. Used by the SDK when it explicitly wants to wipe (e.g., user-initiated "forget device" via SDK API). The tray's "Forget device" path is unchanged — both end up calling `KeyStore::delete_device_record`.

**Request:**
```json
{ "config_id": "...", "email": "alice@example.com" }
```

**Response:**
```json
{ "deleted": true }
// or
{ "deleted": false, "reason": "not_found" }
```

No Hello — deletion is destructive but limited to records the user already owns; requiring Hello here would create UX deadlocks if the wrap key derivation fails.

## 6. SDK fork — patches to `demo-app/vendor/hawcx-core/`

### 6.1 `crypto/crypto-storage.js`

Add `RemoteCryptoStorage` class implementing the same shape as the existing `CryptoStorage`:

```js
export class RemoteCryptoStorage {
  constructor({ agentBaseUrl, configId }) { ... }
  async init() { /* probe agent /v1/health */ }
  async saveDeviceRecord(record) { /* SDK-side DeviceRecord (encrypted keyset) — stays in IDB */ }
  async getDeviceRecord(key)    { /* SDK-side DeviceRecord — stays in IDB */ }
  async saveUakKeyPair(key, keyPair) {
    throw new Error('RemoteCryptoStorage: keypair lifecycle owned by agent');
  }
  async getUakKeyPair(key) {
    // Returns a *handle* (config_id, email), not a CryptoKey. The SDK code
    // path that consumed the WebCrypto CryptoKey gets refactored (§6.3).
    return { remote: true, configId, email };
  }
  async deleteUakKeyPair(key) {
    return fetch(`${agentBaseUrl}/v1/uak_delete`, { ... });
  }
  async createAndPersistUak(key) {
    return fetch(`${agentBaseUrl}/v1/uak_create`, { ... });
  }
  async deriveSk0Sk2(key, peerPublicJwk, salt0, salt1) {
    return fetch(`${agentBaseUrl}/v1/uak_derive`, { ... });
  }
}
```

**Terminology guard:** the SDK's "DeviceRecord" (encrypted keyset blob + hindex returned by the IDP) is a different object from the agent's "DeviceRecord" (the wrapper around the X25519+Ed25519 keypair, defined in `agent/src-tauri/src/storage.rs`). The SDK's DeviceRecord continues to live in IndexedDB and is read/written exactly as today. Only the UAK private key moves to the agent. After A.3 lands, we'll likely want to rename the agent-side struct to `UakRecord` to remove the collision; that's a follow-up cleanup, not blocking.

Default export becomes a factory:

```js
export async function createCryptoStorage(opts) {
  if (opts.agentBaseUrl) {
    const remote = new RemoteCryptoStorage(opts);
    if (await remote.isReachable()) return remote;
  }
  return new CryptoStorage(); // original IndexedDB-backed
}
```

### 6.2 `infrastructure/crypto/native-web-crypto-service.js`

Today `generateUAK` calls `crypto.subtle.generateKey({ name: "X25519" })` and the result is handed to `saveUakKeyPair`. Patch path:

- If `cryptoStorage instanceof RemoteCryptoStorage` → call `cryptoStorage.createAndPersistUak(key)` and treat the returned handle as opaque.
- Otherwise → unchanged WebCrypto path.

### 6.3 `crypto/zkp.js`

Today `setup_device` runs:
```js
const ss = await deriveBits(uakPair.privateKey, peerPublicJwk);
const sk0 = await deriveHKDFKey(ss, salt0, "Symmetrickey0", 256);
const sk2 = await deriveHKDFKey(ss, salt1, "Symmetrickey2", 256);
```

Patched path when `cryptoStorage instanceof RemoteCryptoStorage`:
```js
const { sk0, sk2, ss_bits } = await cryptoStorage.deriveSk0Sk2(
  key, peerPublicJwk, salt0, salt1
);
// sk0 / sk2 are imported back into WebCrypto for the AES-GCM seal/open
// that follows. ss_bits feeds generateHashIndex unchanged — the agent
// produced exactly the bytes the original deriveBits call would have.
```

The hindex transcript receives the same byte input it would have today (raw 32 bytes); the only change is that those bytes were computed by the agent instead of WebCrypto. Verify byte-exactness against the existing IndexedDB path before flipping the toggle (a hindex equality assertion is the gate).

### 6.4 Patch surface estimate

- `crypto/crypto-storage.js` — ~150 lines added (new class, factory, fetch helpers)
- `infrastructure/crypto/native-web-crypto-service.js` — ~30 lines patched (UAK generation branch)
- `crypto/zkp.js` — ~20 lines patched (derive branch)
- `internal/device-handler.js` — ~40 lines patched. `handleSetupDevice` ([line 346](../../../demo-app/vendor/hawcx-core/internal/device-handler.js#L346)) currently calls `cryptoStorage.saveUakKeyPair(uakKey, materials.uakKeyPair)` after `generateZkpMaterials` returns the keypair. With `RemoteCryptoStorage` the agent has already persisted the UAK during `uak_create`, so the SDK must (a) skip this call when the storage is remote, and (b) skip the corresponding atomicity-cleanup branch (lines 388–417) that wipes a partial UAK on `saveDeviceRecord` failure — there's no SDK-side UAK to wipe. A simple `if (!cryptoStorage.isRemote)` gate on both branches.

Total ~240 lines net add across **4** files.

## 7. Agent endpoint changes — `agent/src-tauri/`

### 7.1 New module `handlers/uak.rs`

Single file, ~250 lines, hosts the four handlers:

- `create_handler` — generates a fresh X25519 keypair using the same `x25519-dalek` ops `zka.rs::setup_device` already calls, persists via `KeyStore::save_device_record`, fires `app.emit("device-enrolled", ())`. Constructs the response JWK on the fly from the stored 32-byte public-key bytes (the existing `DeviceRecord` stores raw bytes, not JWK form).
- `lookup_handler` — calls `KeyStore::list_accounts` (already non-Hello-gated), filters to `(config_id, email)`, returns metadata. Constructs the JWK at lookup time, same as `create_handler`.
- `derive_handler` — fires `verify_user_presence_for(config_id, email, ...)`, loads via `KeyStore::load_device_record`, decodes the SDK-supplied peer JWK's `x` field to 32 bytes, calls the new `zka::derive_sk0_sk2` helper (§7.2), returns `sk0` + `sk2` + `ss_bits`.
- `delete_handler` — calls `KeyStore::delete_device_record`, fires the `device-enrolled` event (renaming it to `device-changed` is open question §13.2).

### 7.2 `zka.rs` extensions

Add a public `zka::derive_sk0_sk2(uak_private: &[u8; 32], peer_public: &[u8; 32], salt0: &[u8], salt1: &[u8]) -> (Sk0, Sk2, SsBits)` helper. The X25519 ECDH and HKDF-SHA256 blocks currently live inline inside `zka.rs::setup_device` and `zka.rs::handle_device_challenge` — this is a refactor-and-reuse, **not new crypto**. The SDK's HKDF info strings (`"Symmetrickey0"` for sk0, `"Symmetrickey2"` for sk2) must be preserved exactly to keep byte-equality with WebCrypto's output.

### 7.3 Server route registration

Add four routes to `server.rs`:
```rust
.route("/v1/uak_create", post(handlers::uak::create_handler))
.route("/v1/uak_lookup", post(handlers::uak::lookup_handler))
.route("/v1/uak_derive", post(handlers::uak::derive_handler))
.route("/v1/uak_delete", post(handlers::uak::delete_handler))
```

The existing `/v1/sdk_setup_device` and `/v1/sdk_device_challenge` endpoints stay in place but become deprecated — they remain for the legacy A.2 hook path which Phase A.3 supersedes. Remove in a follow-up cleanup once A.3 is the default.

### 7.4 Patch surface estimate

- New `handlers/uak.rs` — ~250 lines
- `zka.rs` helper extraction — ~30 lines
- `server.rs` routes — ~5 lines
- `handlers/mod.rs` — 1 line
- `handlers/health.rs` `supported_methods` list — 4 lines

## 8. Browser-side wrapper — `sdk-wrapper/`

Add `AgentCryptoStorage` class in a new file `sdk-wrapper/src/crypto-storage.ts`. Same shape as `RemoteCryptoStorage` from §6.1 but lives in the wrapper package so the demo can `import { AgentCryptoStorage } from '@hawcx/desktop-agent'` without reaching into the vendored fork.

Export from `sdk-wrapper/src/index.ts` alongside the existing `HawcxDesktopPresence`.

## 9. Demo wiring — `demo-app/login.js`

```js
import { AgentCryptoStorage } from '/sdk/index.js';
const cryptoStorage = await AgentCryptoStorage.createOrFallback({
  agentBaseUrl: 'https://127.0.0.1:4443',
  configId: window.__HAWCX_CONFIG_ID__,
});
const auth = createHawcxAuth({
  configId: window.__HAWCX_CONFIG_ID__,
  apiBase: window.__HAWCX_BASE_URL__,
  cryptoStorage,
});
```

`ENABLE_AGENT_CRYPTO_HOOKS` toggle is replaced by the presence/absence of the agent (the factory does the right thing in either case). The `presence.gate()` call upfront becomes redundant — Hello fires inside `uak_derive` — and is removed.

**UX shift to flag (not a regression):** today the picker click fires `presence.gate()` immediately, so the Hello dialog appears right after the click. After A.3, Hello fires later — inside `uak_derive` during the device-challenge handshake — so the user briefly sees a "verifying" spinner before Hello appears. If we want to preserve the click-then-immediate-Hello UX, keep `presence.gate()` upfront as a cosmetic warm-up call; the per-account presence cache will satisfy the `uak_derive` Hello arriving 50–100ms later silently. Recommendation: keep the upfront call for v1 to minimize surprise; remove it in a follow-up once users are acclimated.

## 10. Test plan

### 10.1 Rust unit tests

- `uak::tests::create_then_lookup_round_trip` — generate, persist, look up, public JWK matches.
- `uak::tests::derive_against_known_peer` — given a fixed UAK secret and a fixed peer X25519 public, agent's sk0/sk2 match a Node-side WebCrypto reference run captured in a test fixture file.
- `uak::tests::derive_fires_hello_on_cache_miss` — first call gates, second call within TTL skips (mocked Hello).
- `uak::tests::delete_removes_record` — post-delete `lookup` returns `exists: false`.

### 10.2 Integration tests (mock IDP)

Existing `MockIdpClient` pattern — drive a full SDK setup_device + device_challenge round-trip through the four endpoints, verify the IDP receives a valid signed assertion. Run in CI on every PR.

### 10.3 End-to-end (live staging IDP)

Manual smoke test before flipping `ENABLE_AGENT_CRYPTO_HOOKS = true`:

1. Fresh Windows VM, agent installed and running.
2. New email enrollment → OTP → completion.
3. Sign out → sign back in (same browser, same email): no OTP, immediate Hello-then-cleared.
4. **Open Incognito tab on the same Windows user** → sign in same email: no OTP, Hello fires, immediate cleared. *(This is the canonical proof of A.3 — fails before A.3, passes after.)*
5. Open Edge on the same Windows session → sign in same email: same outcome as Incognito.
6. Forget device from tray → re-add: see canonical OTP-on-server-revoke vs. no-OTP-on-local-forget behavior documented in CLAUDE.md.

Test #4 is the explicit acceptance gate.

### 10.4 Failure-mode tests

- **Agent never started → factory falls back to IndexedDB.** SDK-side unit test in `sdk-wrapper/`: mock `fetch('/v1/health')` to reject, assert `createCryptoStorage(...)` returns the original `CryptoStorage` (IndexedDB-backed), not `RemoteCryptoStorage`. Browser-only flow continues to work.
- Agent stopped mid-flow → SDK reports a clean error, falls back to email re-OTP path on retry.
- Hello declined → SDK surfaces the cancellation cleanly; no partial state in either side.
- Network blip on a `uak_derive` call → idempotent retry from SDK side.
- **Hindex byte-equality gate.** Run the same `setup_device` flow twice on the same test fixture — once via the original IndexedDB `CryptoStorage`, once via `RemoteCryptoStorage` against the agent — and assert the resulting hindex bytes are identical. This is the implementation-level equivalent of §10.3 step #4 and the gate for flipping the toggle.

## 11. Rollout

1. **PR 1 (this work):** vendored fork patches + agent endpoints + wrapper + new tests. `ENABLE_AGENT_CRYPTO_HOOKS = false` initially. PR merges dark.
2. **Live test (toggle flipped manually on the test VM):** PR 1 ships with the toggle off, so by default the SDK uses the IndexedDB fallback. To exercise A.3, manually flip the toggle on the test VM (either by editing `demo-app/login.js` locally or via a build-time env var added in PR 1). Run the §10.3 acceptance flow against staging IDP. The scheduled remote agent due 14 days post-init coordinates this run and reports back. The merged `main` toggle stays `false` until PR 2.
3. **PR 2 (toggle flip):** if live test green, flip default to `true`. Document the IndexedDB-wipe one-time migration in `docs/DEMO.md`.
4. **PR 3 (cleanup):** remove the deprecated `/v1/sdk_setup_device` and `/v1/sdk_device_challenge` endpoints and the dead `agentHooks` branch in `login.js`. Update `docs/POSITIONING-CLAIMS.md` to flip rows 1, 2 from 🟡 to ✅ (today).
5. **Phase A.3.1 (follow-up, separate spec):** upstream `cryptoStorage?:` constructor option to `@hawcx/core`. Remove vendored fork once upstream lands.

## 12. Risk register

| Risk | Likelihood | Mitigation |
|---|---|---|
| Byte-exact gap on the SDK side (e.g., `ss_bits` from the agent differs by even one bit from what WebCrypto would have produced) | Low — both sides use standard X25519 + HKDF-SHA256 with identical info strings | Compare hindex output against existing IndexedDB-path hindex on every test run (§10.4 hindex byte-equality gate); flip toggle only when assertion is green |
| Agent-emitted JWK serialization differs from WebCrypto's emission (member order, encoding edge cases) | Medium — JSON libraries vary in member order (alphabetical vs. insertion); `serde_json` does not guarantee a specific order | SDK MUST round-trip the agent's returned JWK through `crypto.subtle.importKey('jwk', ...)` then `exportKey('jwk', ...)` before any IDP-bound use that hashes the JSON. The agent is **not** the source of truth for canonical JWK strings; it is only the source of truth for the public-key bytes inside. Document this guard in `RemoteCryptoStorage`. |
| Hello fatigue from per-derive prompts | Medium | 60-second per-account presence cache mitigates back-to-back retries; per-account scoping mitigates account switches; v2 step-up policy is a known follow-up |
| `uak_derive` becomes the demo's hot path → noticeable latency on every login | Low — sub-100ms locally with cache warm | Measure round-trip in §10.3; if >300ms p99, batch sk0+sk2 (already done) and consider an in-process cache for derived bits within a single session |
| Agent crashes mid-session, SDK partway through `setup_device` | Low | SDK's existing retry semantics apply; `setup_device` is idempotent server-side (`uak_create` overwrites if a record already exists for `(config_id, email)`) |
| TPM unavailable on the test VM → DPAPI fallback path used | Certain on most CI runners | Existing `is_hello_gated()` branch in `KeyStore` handles this; tests should cover both code paths |

## 13. Open questions for spec review

1. Should `uak_derive` accept a list of `(salt, info)` pairs and return all derived bytes in one call, future-proofing for additional HKDF outputs the SDK might add? Current spec: hard-coded to sk0+sk2.
2. Should we rename the Tauri event from `device-enrolled` to `device-changed` to cover both create and delete? Mostly cosmetic; doesn't affect external API.
3. Should the legacy `/v1/sdk_setup_device` endpoint be removed in PR 1 or PR 3? Removing earlier reduces surface, but keeping it through the rollout window simplifies bisecting if A.3 misbehaves.
