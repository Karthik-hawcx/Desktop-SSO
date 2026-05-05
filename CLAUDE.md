# Hawcx Desktop Agent — Engineering Notes

_Author: Selva Kumaraswamy, CTO_

A running journal of design decisions, gotchas, and architectural learnings
for this project. Future sessions should consult this before re-deriving
anything that's already been settled.

---

## Documentation discipline (READ FIRST)

**Before every `git push` (or before opening / updating a PR), update both
`README.md` and `CHANGELOG.md` to reflect the change.** This is non-negotiable
for any commit that lands on `main` or is heading there.

- `README.md` is the public-facing entry point. If a change alters the HTTP
  surface, the security model, the build steps, the phase status, the
  on-disk layout, or any of the mermaid diagrams' truth, edit the README in
  the same commit (or, at the latest, the same branch before merge).
- `CHANGELOG.md` is the per-push history. New work goes under
  `[Unreleased]`. On merge, rename `[Unreleased]` to a dated phase heading
  (`## Phase X — short description — YYYY-MM-DD`) and start a fresh empty
  `[Unreleased]` block. Keep entries grouped by `Added` / `Changed` /
  `Fixed` / `Documentation` / `Cleanup` / `Merged via`. Reference commit
  short SHAs and PR numbers.
- If a change is purely internal (refactor, formatting, comment-only) and
  *neither* file would gain anything from an entry, say so explicitly in
  the commit body so future-you doesn't wonder why the docs were skipped.

This rule exists because the agent's threat model, UAK story, and demo
flow all live in the README's diagrams — silent drift between code and
diagram is a real correctness bug, not a doc-ergonomics issue.

---

## Multi-user biometric isolation on a shared device

**Question that came up:** "Can two physical humans (e.g. spouses sharing a
laptop) each have their own biometric login on the same machine?"

**Answer:** Yes — **but only if each human has their own Windows user
account.** Windows Hello, DPAPI, and `KeyCredentialManager` (the TPM-backed
key credential API we use in `TpmKeyStore`) are *all* scoped per Windows
user, not per biometric template.

### Why same-Windows-account-shared-by-two-humans does NOT work

- Windows Hello stores the biometric template against the signed-in Windows
  user. If two humans both enroll fingerprints into the same Windows
  account, Hello accepts either fingerprint as "this user" — the OS doesn't
  distinguish between the two humans. They map to the same identity.
- `UserConsentVerifier::RequestVerificationAsync` returns
  `Verified` / `Canceled` / etc., never *which* enrolled credential was
  used. There's no API to say "fingerprint A means Selva, fingerprint B
  means Spouse."
- Our agent (DPAPI + TpmKeyStore + tray icon + autostart) is one process
  per Windows session. Both humans would see and act on the same
  `%APPDATA%\Hawcx\agent\` keys, the same picker entries, the same TPM
  credentials.

### Why separate-Windows-accounts DOES work, automatically

The isolation falls out of OS primitives we already use — **no extra agent
code is needed.** Three guarantees:

| Primitive | Per-Windows-user scoped? |
|---|---|
| Windows Hello (`UserConsentVerifier`) | yes — biometric templates registered against the account |
| DPAPI (`CryptProtectData`, user scope) | yes — different Windows user → can't decrypt |
| `KeyCredentialManager` (TPM credentials) | yes — TPM key blobs stored per-user |

The agent runs once per logged-in Windows session (autostart-per-session is
the right pattern). Switch from Selva → Spouse via Fast User Switching, and
a fresh agent instance starts in Spouse's session with only Spouse's
enrolled accounts visible. Selva's DPAPI ciphertext on disk literally
cannot be decrypted from Spouse's session, even with administrator
privileges — Windows ACLs + DPAPI master key separation enforce it.

### Implication for product / docs

The mainstream guidance for a shared family device is: **each person
creates their own Windows user account.** No demo or product changes
needed; the agent inherits the OS guarantees.

### What it would take to support two-humans-on-one-Windows-account

Not currently built and would be a meaningful feature addition. Sketch:

1. The agent's own UI prompts the user for a per-human PIN / passphrase
   *before* unwrapping account-X-keys-only.
2. Per-account records on disk are wrapped with a key derived from
   `(KeyCredentialManager signature || user-typed PIN)`, so Hello alone
   isn't enough — you also need the account's PIN.
3. The picker shows both humans' accounts but unlocks separately on
   selection.

This is essentially user-space step-up auth on top of Hello. It's
defensible but adds friction; for personal devices it's overkill.

---

## Presence cache: 60-second TTL, per-account scoping

`biometric.rs` keeps a `HashMap<String, Instant>` keyed on
`"{config_id}|{email}"`, with a sentinel `__universal__` key for callers
that have no account context yet (e.g. the very first email-entry step,
or `verify_user_presence(reason)` callers).

**Current values (hard-coded):**

- `PRESENCE_TTL = 60s`
- Scoping: per-account (`(config_id, email)` pair)

**Why per-account:** even with per-Windows-user OS isolation, the agent
serves *multiple Hawcx accounts* under one Windows user (work + personal,
or one human signing into different tenants). Caching universally meant
that authenticating as alice would silently satisfy a follow-up
authentication as bob within the TTL — a real cross-account gap, not a
theoretical one. Per-account scoping makes Hello fire on any account
switch while still skipping the reprompt when the *same* account hits
back-to-back operations (picker click → fail → picker click again).

**Why 60s, not 5 minutes:** 5 minutes was generous enough that
"walk-away-and-back" no longer triggered Hello, which weakens the
presence guarantee. 60s covers the practical retry window (user clicks,
gets prompted, clicks again or hits a transient error) without letting
an unattended desktop coast on a stale assertion.

### Future configurability (not yet implemented)

Both the TTL and the scoping mode should become operator-configurable
when this graduates from POC to product:

| Knob | Source | Values |
|---|---|---|
| `presence_ttl_seconds` | env var or config file | integer; `0` = always prompt; default 60 |
| `presence_scope` | env var or config file | `per-account` (default), `per-device` (universal), `disabled` (every call prompts) |

Sketch of the change:

- Replace the `const PRESENCE_TTL` with a `OnceLock<Duration>` populated
  from `HAWCX_PRESENCE_TTL_SECONDS` (or config) at startup.
- `cache_key()` already takes `Option<(&str, &str)>`; route the choice
  through a `PresenceScope` enum read once at startup. `per-device` mode
  forces every call to use `__universal__` regardless of what the caller
  passed.
- Surface the resolved values via `/v1/health` so the SDK wrapper can log
  them and the demo's telemetry chip can show them.

This is purely additive — no caller signature changes — so it's deferred
until a real deployment asks for it. Until then the values above are the
defaults.

---

## Three independent enrollment stores ("forget" semantics)

A single Hawcx account on a single browser+device combo has its
enrollment state spread across **three independent stores**, each owned
by a different layer. Forgetting from one does not clear the others —
this is by design (each store has different durability / privacy
guarantees), but it produces user-visible quirks the team should
understand.

| Store | Owner | What lives there | Survives `Forget from tray`? | Survives DevTools → Clear IndexedDB? | Survives `auth.reset()` in the SDK? |
|---|---|---|:---:|:---:|:---:|
| `DeviceRecord` (DPAPI- or TPM-wrapped) | Agent | X25519 + Ed25519 keypair, picker metadata | **No** — that's what Forget deletes | yes | yes |
| UAK (User Authentication Key) | `@hawcx/core` SDK in the browser's IndexedDB | The SDK's WebCrypto-generated keypair | yes | **No** | yes |
| Device record server-side | Hawcx IDP | Trusted-device row keyed on `(config_id, userid, device_fingerprint)` | yes | yes | yes (only revoked via admin console) |

### Implication: forget-then-re-add does NOT re-trigger OTP

The SDK's `auth.start(email)` flow picks up the IndexedDB UAK and submits
a `device_challenge`; the IDP recognizes the device and skips MFA; the
demo never sees the OTP step. Then the user clicks "Remember this
device" → agent's `DeviceRecord` is recreated locally — but no fresh
email verification was needed because the *trust* is encoded
server-side, not in the agent's DPAPI blob.

This is the right outcome — there's no security gap, since the SDK +
IDP both still recognize the original bootstrapped device. The agent's
record is purely a local convenience (picker visibility, TPM wrap key
binding). Re-creating it does not require re-proving identity.

### How to actually "factory reset" an account

If you genuinely want OTP to fire again (e.g. you sold the device, you
suspect it's compromised, you want to force re-bootstrap during a
demo):

1. **Server-side wipe** — revoke the device in the Hawcx admin console.
   Forces the SDK to redo `setup_device`, which the IDP gates with a
   fresh OTP. This is the only path that works against a malicious actor.
2. **Browser-side wipe** — DevTools → Application → IndexedDB → delete
   the Hawcx database (or use Incognito). Forces the SDK to issue a new
   UAK; the IDP sees an unknown public key + same `userid` and demands
   OTP. Doesn't help if the attacker already exfiltrated the UAK.
3. **Agent-side forget** alone — only removes the picker entry and the
   TPM-bound key. Future sign-ins still skip MFA on this browser. Use
   when the user wants the email out of the picker but doesn't want to
   sign out everywhere.

### Picker scope vs. UAK scope (why Incognito asks for OTP)

The three stores are scoped at three different levels, which produces
the surprising "Incognito tab sees the picker but still needs OTP"
result:

| Store | Scope |
|---|---|
| Agent `DeviceRecord` | Per Windows user (one DPAPI master key, one TPM cred set per Windows account) |
| SDK UAK in IndexedDB | Per browser profile + per origin (Incognito gets a fresh profile) |
| IDP server-side device | Per `(config_id, userid, device_fingerprint)` |

Concretely: open an Incognito tab on the same Windows session, hit the
demo, see the agent's picker populated as expected (the agent's
`list_accounts` is a localhost HTTP call that doesn't care about cookies
or browser profiles). Click a row → presence.gate fires Hello → SDK's
`auth.start(email)` runs → SDK has no UAK in this profile's IndexedDB →
IDP sees an unknown public key for a known `userid` and demands a fresh
OTP to re-bootstrap. Same effect as DevTools → Clear IndexedDB. This is
the SDK's design — UAK is profile-bound on purpose so a stolen
agent-side `DeviceRecord` alone can't impersonate the user from a
different browser.

This goes away once Phase A.3 ships (CryptoStorage proxy fork): the
agent becomes the canonical UAK store and the SDK reads/writes it via
the agent over localhost. At that point Incognito would inherit the
agent's UAK and skip OTP just like the persistent profile does — at the
cost of one more "this Windows user owns the agent" assumption to
defend in the threat model.

### Implication for product / UX

The "Forget device" tray action is best read as **"remove this account
from the agent's picker"**, not "log this device out everywhere." If
the latter is what the user wants, we'd need to also call the IDP's
device-revoke endpoint (Phase A.4-ish — not built yet). The label could
be sharpened to "Forget from this picker" once we have the IDP-revoke
counterpart, to make the distinction explicit.

---

## Phase A.3 — agent as canonical UAK store

`demo-app/login.js` calls `createCryptoStorage({ agentBaseUrl, configId })`
on every load. The vendored `@hawcx/core/crypto/crypto-storage.js` hosts a
`RemoteCryptoStorage` class that proxies UAK keygen, lookup, derive, and
delete to the agent over loopback (`/v1/uak_create`, `/v1/uak_lookup`,
`/v1/uak_derive`, `/v1/uak_delete`). When the agent is unreachable the
factory returns the original IndexedDB-backed `CryptoStorage` — graceful
degradation for browsers without a running agent (macOS/Linux, fresh
Windows boxes, agent-offline windows).

**Hybrid byte-exact split:** the SDK keeps doing JWK serialization, hindex
transcript building, and AES-GCM seal/open of the keyset blob. The agent
owns the X25519 UAK private bytes and one composite operation: ECDH +
HKDF-SHA256 → return `(sk0, sk2, ss_bits)` raw bytes. We never reproduced
WebCrypto's exact JWK shape or the browser-side `dfp` in Rust — we
sidestepped that by leaving JWK formatting where it already worked
(WebCrypto, in-browser).

**The legacy Phase A.2 hook path is gone.** `globalThis.__HAWCX_DEVICE_HANDLERS__`
no longer exists; the agent's `/v1/sdk_setup_device` and
`/v1/sdk_device_challenge` endpoints were deleted in Phase A.3 PR 3. Any
"the agent's crypto hooks are disabled" guidance you see in older
references is stale — A.3 superseded that whole approach.

**Migration note:** users who enrolled before A.3 had their UAK in
IndexedDB wrapped under a WebCrypto-generated keypair. After upgrading,
the agent serves a fresh UAK and the SDK's stale `DeviceRecord` can't be
unwrapped. They need a one-time wipe (tray Forget + DevTools Clear IDB) —
documented in `docs/DEMO.md` "One-time migration when upgrading to Phase A.3".

---

## Why we replaced `oauth.exchangeCode` with our own tolerant exchange

`@hawcx/oauth-client@4.0.1`'s `verifyToken` calls `jose.jwtVerify(token, jwks)`
with no `clockTolerance`. Even ~1s of clock skew between the demo machine
and the IDP triggers `TokenVerificationError: Token not yet valid`. The
auth code is burned on `/oauth2/token` *before* the verify step fails, so
retrying the whole `exchangeCode` call hits "code already used."

Workaround in `demo-app/server.js::exchangeCodeTolerant`: do the
`/oauth2/token` POST ourselves with `X-Config-Id` header, then base64url-
decode the JWT payload directly. Bypass strict verification. Fine for a
demo over HTTPS to a known-good IDP; production should re-verify the
signature with `clockTolerance` once the SDK exposes the option.

---

## Hawcx integration constants (verified live)

| Aspect | Value |
|---|---|
| Auth header convention | `X-Config-Id: <configId>` (both `@hawcx/core` and `@hawcx/oauth-client`) |
| `@hawcx/core` `apiBase` | `<host>/v1` (e.g. `https://hx-dev-eks-api.hawcx.com/v1`) |
| `@hawcx/oauth-client` `baseUrl` | `<host>` — *no* `/v1`. The OAuth endpoints `/oauth2/token` and `/keys` live at the root. |
| Demo's `HAWCX_BASE_URL` | The protocol apiBase (with `/v1`); the OAuth client gets it stripped automatically in `server.js`. |
| Backend SDK | `@hawcx/oauth-client@4.0.1` (CommonJS) |
| Web SDK | `@hawcx/core@2.4.1` (ESM) |
| Vendored fork | `demo-app/vendor/hawcx-core/` — patched device-handler.js + extension-resolved imports + inlined `sdkPackage` constant (was `import from "../package.json"`) |
| CDN mappings (vendor relies on these) | `ky@1` and `neverthrow@8` via importmap |

---

## Frontend assets are embedded — restart-only is NOT enough

**Editing files under `agent/ui/dashboard/` (HTML / CSS / JS / images)
requires `cargo build`, not just an agent restart.** Tauri 2's
`tauri::generate_context!()` macro at `main.rs::tauri::Builder::default().build(generate_context!())`
enumerates `frontendDist` (set to `../ui` in `tauri.conf.json`) at compile
time and embeds the file contents into the binary as `EmbeddedAssets`. The
running agent serves the embedded snapshot from the binary, NOT the
on-disk files.

Symptom that catches you: edit `dashboard.css`, kill + start the agent,
reopen the dashboard — you still see the old styles. This is the macro
working as designed; `tauri::Builder` was given a context object, not a
filesystem reference.

The fix is one of:

1. `cargo build` then restart the agent (the path everything else here
   uses).
2. Run `cargo tauri dev` from `agent/`, which sets `devUrl` to a
   filesystem-watching dev server — at the cost of a second toolchain
   that has to find the right Cargo + Node versions and isn't how the
   tray-icon end-to-end is normally smoked.

When the dashboard looks stale, check `Get-Item target\debug\hawcx-desktop-agent.exe`
mtime against `Get-Item agent\ui\dashboard\dashboard.css` mtime. If the
binary is older than the CSS, that's the whole story — rebuild.

---

## Tauri / Windows build environment gotchas

- **MSVC linker required for the `windows` crate.** The bash shell's PATH
  has GNU `link` from Git's coreutils, which shadows MSVC's `link.exe` and
  produces "extra operand" errors. Run `cargo` from PowerShell with
  `vcvarsall.bat x64` env loaded (`scripts\dev-env.ps1`), or use a VS
  Developer PowerShell prompt.
- **rustls 0.23 requires an explicit CryptoProvider.** Both `aws-lc-rs`
  and `ring` are pulled in by tauri/reqwest transitively; rustls refuses
  to pick one automatically. `main.rs` calls
  `rustls::crypto::aws_lc_rs::default_provider().install_default()` before
  any TLS code runs. Do not move that call.
- **Static `.ico` size cap = 256×256.** Larger entries (multi-resolution
  PNG-encoded) exist in our `tray.ico` but Windows tray itself only
  renders 16/24/32 depending on display scale. Bigger sizes are used by
  Task Manager, Alt+Tab, Settings, etc.
- **Tauri 2 menu API** uses `MenuBuilder` + `SubmenuBuilder` and
  `tray.set_menu(Some(menu))` to swap at runtime. The `app.tray_by_id(id)`
  lookup returns `Option<TrayIcon>`; we use it after `forget_account` to
  rebuild the Accounts submenu.
- **Static template literals must escape backticks.** The demo's `server.js`
  embeds a multi-line HTML template string; CSS comments inside that string
  cannot use markdown-style backtick code spans without breaking the
  template literal. Use plain quoting in CSS comments inside the template.

---

## Where to look first

| Symptom | Look at |
|---|---|
| Hello fires more than expected | `biometric.rs::verify_user_presence` (presence cache) and `tpm.rs::wrap_blocking` (per-credential AES wrap-key cache) |
| Picker shows wrong/stale accounts | `storage.rs::TpmKeyStore::list_accounts` reads `*.meta` sidecars only; if those drift from `.dev` blobs, the picker can show entries that fail to load |
| OTP fires every login despite "Remember this device" | The IDP doesn't trust the device because the agent's enrollment isn't byte-exact with the SDK's. See "Why crypto hooks are disabled" above. |
| Demo shows `Token not yet valid` 502 | Clock skew vs IDP. `exchangeCodeTolerant` now bypasses strict verify. |
| Tray menu misses an account | The menu is rebuilt on every enroll, forget, and successful sign-in (the `device-enrolled` Tauri event is overloaded as a generic "tray needs to refresh" signal — see PR #12). Restart the agent or trigger a forget+re-enroll if it ever drifts. |

---

## Conventions

- **Spec source of truth:** `hawcx-desktop-agent-poc-spec.md` at the repo
  root for the original POC requirements; `demo-app/DESIGN.md` and
  `demo-app/design-tokens.md` for the design system.
- **Default model:** Model C — "Hello on every sign-in", with a 5-min
  presence cache. Picker rows use hold-to-confirm (350ms hold + tap-tolerant).
- **Header convention for IDP requests:** always `X-Config-Id` (case
  matters per Kong's key-auth plugin config).
- **Test discipline:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  and `cargo test` must all be clean before any commit.
- **Logging discipline (spec §4.10):** never log private key bytes,
  decrypted material, signature bytes, or full challenges. Email,
  correlation_id, status codes, and error variant names are safe.
