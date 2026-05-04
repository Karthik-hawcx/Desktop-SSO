# Changelog

All notable changes to the Hawcx Desktop Agent are recorded here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project predates a tagged release so entries are grouped by phase and merge-PR instead of semver.

> **Maintenance rule:** every push to `main` (or to a feature branch heading for `main`) MUST update this file. See [CLAUDE.md → Documentation discipline](CLAUDE.md). New work goes under `[Unreleased]`; on merge, rename it to a dated phase heading.

---

## [Unreleased]

### Added
- **Hello-gated dashboard window.** Behind `HAWCX_AGENT_DASHBOARD_ENABLED=1` (PR-1 dark merge — default off; PR-2 will flip the default). Tray gains an "Open dashboard… (requires Hello)" entry; clicking it fires `biometric::verify_user_presence`, then opens a Tauri webview window with four tabs: **Status** (live `/v1/health` poll, three preconditions cards mirroring the demo, §1 verbatim quote, §12 algorithm-constants strip, recent-events tail), **Accounts** (full table with phase pills A.3.1/A.4 derived from the new `tpm_key_handle_name` field, per-row Forget + Probe Meta), **Logs** (search + level filter + auto-scroll + reveal-in-Explorer), **Diagnostics** (rebuild + copy bundle, plus a "Try to break it" table mapping each `SECURITY-ARCHITECTURE.md §7` attacker scenario to a probe button with live ✓/✗ result). Closes the §7.3 unattended-laptop posture: yesterday anyone could right-click → see accounts; now they need a biometric click first.
  - **Two-layer IPC auth.** `capabilities/dashboard.json` pins commands to the `"dashboard"` window label at the Tauri runtime layer; per-call `window.label() == "dashboard"` guard inside each command is the second layer (belt-and-suspenders against ACL misconfiguration).
  - **Idle auto-lock.** JS-side 5-minute timer reset on every `keydown`/`pointerdown`/`pointermove`/`wheel` calls `dashboard_lock_and_hide` which clears the universal presence cache and hides the window; next open requires fresh Hello. Rust-side `Focused(false)` watchdog is the defense-in-depth backstop at 10 minutes (the JS path is primary; Rust covers the JS-stalled / devtools-paused case). Escape key counts as both an input event AND a close trigger.
  - **Schema bump.** `DeviceRecordMeta` and `AccountSummary` gain `tpm_key_handle_name: String` (additive, `#[serde(default)]`). Phase derivation in the dashboard's Accounts table is now Hello-free; legacy records read fine via the default empty string.
  - **Wire-shape.** 11 new Tauri commands: `dashboard_health`, `dashboard_list_accounts`, `dashboard_log_tail`, `dashboard_diagnostics_bundle`, `dashboard_copy_to_clipboard`, `dashboard_open_path`, `dashboard_forget_account`, `dashboard_lock_now`, `dashboard_lock_and_hide`, `dashboard_probe_lan_reach`, `dashboard_probe_meta_sidecar`. None expose key bytes or signature material.
  - **Frontend.** `agent/ui/dashboard/{index.html,dashboard.css,dashboard.js}` — vanilla, no framework, ARIA tablist semantics, `prefers-reduced-motion` + `forced-colors: active` (Windows high-contrast) honored. System fonts; bundling Geist + Radio Canada Big locally is a follow-up.
  - **Helper extractions.** `main.rs::agent_log_path`, `read_log_tail`, `redact_email`, `build_diagnostics_bundle` promoted to `pub(crate)` so `dashboard.rs` can reuse the support-ticket-bundle code path. `handlers::health::build_response` extracted from the axum handler so the IPC and HTTP paths share construction.
- **Implicit-Hello presence-cache update.** New `biometric::note_presence_for(config_id, email)` records a presence-cache entry when Hello fired implicitly via `TpmKeyStore`'s wrap-key derivation (which previously didn't update the cache). Called from `setup_handler`, `challenge_handler`, and `uak::derive_handler` after a successful keystore op when `is_hello_gated()` was true. Makes `/v1/health::last_hello_age_seconds` reflect Hello fires across all paths, not just explicit `verify_user_presence_for`.
- Tray gains two operator-facing menu entries — `Open log file` and `Copy diagnostics to clipboard` — to close the support-ticket loop without round-tripping through the dev box.
  - `Open log file` opens `%LOCALAPPDATA%\Hawcx\agent\logs\agent.log` in the system's default text editor. The agent now tees `tracing` output to that file via `tracing-appender` (single non-rotating file; rotation is a follow-up if logs ever get noisy).
  - `Copy diagnostics to clipboard` assembles a redacted text bundle (agent version, base URL, port, TPM availability, NCrypt backend status, Hello presence age, account count + per-row `email_hash` + truncated `config_id` + `last_used` age, and the last 50 log lines) and dumps it to the clipboard via `arboard`. Notification confirms what was and wasn't included. Paste-into-issue surface for ops without exposing emails or key material — emails are SHA-256-truncated to 12 hex chars; `config_id` is truncated to the first 8.
- New `agent_log_path()` helper returning `Option<PathBuf>` so callers (the file appender, the tray entry, and the diagnostics builder) share one canonical location.
- New unit test `diagnostics_bundle_redacts_emails_and_does_not_leak_secrets` in `main.rs` asserting the bundle never contains raw emails or full `config_id`s — the privacy invariant is now load-bearing for the tray's "Copy diagnostics" surface, so it's covered by a regression test.

### Changed
- `init_tracing` now layers a stdout subscriber and a file subscriber via `tracing_subscriber::registry`. Existing stdout output is unchanged; the new file appender is purely additive. The non-blocking file appender's `WorkerGuard` is parked in a static `OnceLock<WorkerGuard>` so writes survive process exit.

### Code-review fixes (post-PR-#15 self-review)
- **`%LOCALAPPDATA%` literal in dashboard.js's "Reveal in Explorer" handler not expanded.** New `dashboard_log_dir` IPC command returns the server-resolved directory (parent of `agent_log_path()`); JS calls it instead of passing an env-var-syntax path that `OpenerExt::open_path` can't expand. PR #13's "resolve paths server-side" pattern now applies to the dashboard too.
- **`sdk-wrapper/src/types.ts::AccountSummary` missing `tpm_key_handle_name`.** Added to the TS interface; `dist/types.d.ts` regenerated. Same wire-format / consumer-type drift PR #12 caught for `last_used_at_ms`.
- **`dashboard.js` hardcoded `127.0.0.1:4443` for top-bar bind.** `/v1/health::HealthResponse` gains a `bind: String` field (always loopback, port from `Config::agent_port`); JS reads `h.bind` instead of a literal. Operators on a non-default `HAWCX_AGENT_PORT` now see the right value.
- **Pre-PR-15 A.4 records mis-classified as A.3.1.** `KeyStore::touch_last_used` gains a `tpm_key_handle_name: Option<&str>` parameter; `challenge_handler` passes the wrapped record's value; `TpmKeyStore` opportunistically backfills empty `.meta` sidecars on the next sign-in. Records sign in once after upgrade and the phase pill renders correctly afterward.
- **`dashboard_lock_and_hide` now clears the wrap-key cache.** Previously only cleared the presence cache (60s TTL), leaving the 5-minute `tpm::wrap_cache` entries live. After idle-hide a Forget op could skip its Hello prompt because the wrap key was still cached — full reset now matches `lock_now` and the tray's Lock-now action.
- **Idle blur watchdog re-arms on focus regain + window destroy.** Previous version only handled `Focused(false)`; the comment claimed "Re-arm on any `Focused(true)` event" but no `else` branch existed. Stale 10-min timers were stacking up across blur/focus cycles, periodically nuking the presence cache mid-session. Both `Focused(true)` and `Destroyed` now bump the generation counter, invalidating any pending watchdog task.

---

## Phase A.4 hardening — tray UX + preconditions panel — 2026-05-04

PR #12 merge content (rolled out of `[Unreleased]` per the doc-discipline rule). Tray gets visual TPM-state, per-account last-used timestamps, and the demo gains a §1-aligned attestation panel.

### Added
- Tray icon now renders a red-dot badge variant when no TPM is available, so the user gets a state signal before clicking. New `tray_icon.rs` module embeds the base `tray-256.png` at compile time and composites the badge at startup via the `image` crate.
- Tray submenu rows now show a "X ago" suffix per account, sourced from a new `last_used_at_ms` field on `DeviceRecordMeta` / `AccountSummary`. Bumped on every successful `challenge_handler` via the new `KeyStore::touch_last_used` method (TpmKeyStore rewrites the plaintext `.meta` sidecar; DpapiKeyStore is a no-op fallback). Records enrolled before this field landed render their `enrolled_at_ms` instead of "57 years ago".
- `format_relative_time` helper in `main.rs` for the "just now / Nm / Nh / Nd / YYYY-MM-DD" rendering, with unit tests covering the cutoffs.
- Demo: **Three-preconditions attestation panel** in the left brief column. Mirrors `SECURITY-ARCHITECTURE.md §1` — three cards (I Windows user unlocked / II Hello passed / III TPM present, key non-extractable) flip status independently from a single `/v1/health` document, plus a §12 algorithm-constants strip (`profile · kdf · wrap · sig · kex · ksp · dfp · split`). Quotes the §1 claim verbatim underneath. Refreshes on init, on the agent-banner Re-check button, and on every successful sign-in.
- `/v1/health` now returns a `preconditions` block with `last_hello_age_seconds`, the static `profile` constants (`Hawcx_v1_Windows_Agent_Profile`, `HKDF-SHA256`, `AES-GCM-256`, `Ed25519`, `X25519`, `v@1`, `2-of-2 XOR`), and a `tpm` block (`available`, `provider`, `export_policy`, `ready_to_sign`). All static or derived from the existing presence cache — no new TPM round-trips, no key bytes exposed.
- Plan: `docs/superpowers/plans/2026-05-04-try-to-break-it-panel.md` — implementation plan for the §7-aligned attacker-scenario panel (4 PRs, env-flag-gated `_debug` router on the agent, side-by-side scenario rows in the demo).

### Changed
- Tray tooltip now appends `TPM ready` or `TPM unavailable` so screen-readers and hover-only users get the same signal as the visual badge.
- Tray Accounts submenu sort is now most-recently-USED first (was: most-recently-enrolled). The row a user is most likely to click bubbles to the top.
- `challenge_handler` emits the existing `device-enrolled` Tauri event on every successful sign-in (overloaded as a generic "tray needs to refresh") so timestamps stay current.

### Code-review fixes (post-PR-#12 self-review)
- `tray_icon.rs::decode_base` and the `relative_time_short_windows` test reformatted per CI's stable rustfmt (local rustfmt accepted a different wrapping; CI was red on `cargo fmt --check` until reflowed).
- `CLAUDE.md` "Where to look first" row updated: the menu is rebuilt on every enroll/forget AND every successful sign-in (`device-enrolled` is overloaded as a generic refresh signal — was: "only on enroll/forget").
- `README.md` troubleshooting row corrected: legacy records DO get an "X ago" via the `enrolled_at_ms` fallback, so the dash is rare in practice. Reworded to describe the actual fallback.
- `sdk-wrapper/src/types.ts::AccountSummary` interface declares `last_used_at_ms: number` so the consumer-side TS type matches the Rust wire format. Regenerated `sdk-wrapper/dist/types.d.ts`.
- `handlers::uak::tests::derive_matches_webcrypto_reference` now `#[ignore]`'d on CI (calls `verify_user_presence_for` which needs Hello hardware GitHub Actions runners don't have). Run locally with `cargo test -- --ignored derive_matches_webcrypto_reference`.

### Merged via
- PR #12 (`1e96631`) — `chore/tray-ux-batch-1`

---

## Phase A.4 hardening — 2026-05-03

CI, telemetry, and drift-detection scaffolding around the now-default Phase A.4 enrollment path.

### Added
- `47b6c82` — CI: extend `agent-ci.yml` to run demo contract tests.
- `a81ac03` — Demo contract tests for `/oauth2/token` wire shape (clock-skew tolerant exchange).
- `e0f4aa5` — `scripts/check-hawcx-core-drift.*` — vendored `@hawcx/core` drift detector.
- `0199975` — Structured telemetry on every NCrypt failure (NTSTATUS surfaced via `ncrypt_error` log tag).
- `20efb5a` — UAK_LOST recovery path when the TPM-resident key disappears (post-image-restore, etc.).
- `a7c5a2b` — Rust agent CI workflow: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`.

### Changed
- `e492f00` — Make Phase A.4 NCrypt path actually work on commodity Win11. Previous code path required keys the MS Platform CSP doesn't expose; rewrote against the documented surface.
- `9087cfc` (PR #10) — Phase A.4 PR 3: drop the `HAWCX_TPM_RESIDENT_UAK` env toggle. A.4 is now the only enrollment path.
- `542311b` (PR #9) — Flip `HAWCX_TPM_RESIDENT_UAK` default to `on` (Phase A.4 PR 2).
- `2801a80` — Demo: single-Hello sign-in plus a TPM telemetry row in the UI.
- `67978a0` — Demo: restore biometric telemetry, `tcFail`-on-cancel, and picker recovery on errors.
- `3fbc667` — Tray label: clarify "Forget" is local-only picker removal (the IDP-side trust survives; see CLAUDE.md "Three independent enrollment stores").

### Documentation
- `1dc8e2a` — Security audit of the replay-tuple `.meta` sidecar (spec §11.5).
- `6044129` — Demo: surface the single-Windows-user assumption to end users.
- `0670a77` — Mark Phase A.3 / A.3.1 / A.4 plans complete.
- `718ce79` — Record Phase A.4 §15 open-question resolutions in the spec.
- `e68cd31` — Scrub stale `HAWCX_TPM_RESIDENT_UAK` references from docs (post-toggle-removal).
- `9334a24` — Adopt documentation discipline; add initial `README.md` + `CHANGELOG.md`.

### Code-review fixes (post-PR-#11 self-review)
- `setup.rs::map_zka_setup` docstring: correct the arm count ("Three typed cases plus a stringly-typed fallback" → one truly typed, two stringly-typed via `msg.contains()`, plus a wildcard).
- `setup.rs::challenge_handler`: emit `device-enrolled` after auto-cleanup on `UAK_LOST` so the tray's Accounts submenu refreshes (matches the contract used by `forget_account_by_hash` and `delete_handler`).
- `ncrypt::real::map_err`: skip `tracing::warn!` for `NTE_USER_CANCELLED` and `NTE_BAD_KEYSET` (route them to `tracing::debug!` instead). Both are *expected* outcomes — user-cancel is normal flow, NTE_BAD_KEYSET is the load-bearing UAK_LOST signal handled at the challenge level.
- `main.rs` tray comment: clarify Forget DOES wipe the agent's wrapped DeviceRecord and TPM key (post-A.3 the agent is the canonical UAK store); the prior comment claimed "the SDK's IndexedDB UAK are NOT touched" which under-described the destruction.
- `SECURITY-ARCHITECTURE.md §11.5` invariant 4: state explicitly that `expires_at_ms` is populated but not currently checked by `read_replay_tuple`; the audit's conclusions don't depend on TTL enforcement, but the field's presence-without-enforcement deserves to be acknowledged.

---

## Phase A.4 — TPM-resident UAK via NCrypt P-256 — 2026-05-02

Move the User Authentication Key off browser IndexedDB and into the TPM as a non-extractable P-256 NCrypt key (Microsoft Platform Crypto Provider). Hello-gates every signing operation. Aligns the agent with `Hawcx_v1_Windows_Agent_Profile.md`.

### Added
- `af76387` — Design spec: Phase A.4 — TPM-resident UAK via NCrypt P-256.
- `ad84b9d` — Phase A.4 implementation plan (14 tasks).
- `98f77ae` — Task 1: `p256` dep + `AgentError::TpmRequired` + `HAWCX_TPM_RESIDENT_UAK` flag.
- `5d26148` — Tasks 2+3: `NCryptBackend` trait + `MockBackend` (in-memory P-256 for tests).
- `27835d7` — Task 4: Win32 NCrypt FFI for TPM-resident P-256 UAK (`ncrypt/real.rs`).
- `677ec4a` — Tasks 5+6: install `RealBackend` at startup; ZKA helpers for A.4.
- `caf945c` — Tasks 7+8+9: recipe-faithful enrollment + challenge with TPM-resident UAK.
- `20734aa` — Tasks 10+11: `ZkaError::Tpm` + `DeviceRecord` A.4 schema.
- `f2dcc86` — Tasks 12+13: flag dispatch + delete TPM cleanup + health capability advertisement.
- `f1fc4c6` — Task 14: Phase A.4 migration note in `DEMO.md`.

### Changed
- `ed3975f` — Align with `Hawcx_v1_Windows_Agent_Profile`: NCrypt `KDF_HKDF`, `SS_tag`, 2-of-2 XOR split.
- `2b43d61` — TPM-less Windows now returns `502 TPM_REQUIRED` at the right boundary instead of crashing later.

### Merged via
- PR #7 (`da3e52e`) — `feat/phase-a4-tpm-resident-uak`.

---

## Phase A.3.1 — full byte-exact device challenge — 2026-05-02

Get the Hawcx IDP to mark the agent's enrollment as a *trusted device* (skipping OTP on subsequent logins). Required reaching byte-for-byte agreement with `@hawcx/core`'s WebCrypto implementation: same JWK-encoded peer keys, same `combinedprs` shape, same lowercase-userid policy, same `dfp` derivation.

### Added
- `11e98ea` — Phase A.3.1 PR 1 (dark merge) implementation plan.
- `c7a585a` — `compute_dfp` helper with `@1` version-suffixed `bui`.
- `8ce8563` — Extend `DeviceRecord` with A.3.1 fields (additive).
- `e7c4359` — Implement A.3.1 `setup_device` with `dfp` + Ed25519 wrap.
- `55b4ce7` — Implement A.3.1 `handle_device_challenge`.
- `a550970` — `read_replay_tuple` + extend `.meta` sidecar with A.3.1 fields.
- `b984e0a` — Extend `lookup_handler` with the A.3.1 meta fast path (no Hello).
- `fad95f8`, `77ddcbe`, `63760d5` — Scaffold and implement `setup_handler` and `challenge_handler` routes.
- `8efa6eb` — `RemoteCryptoStorage` + `createCryptoStorage` factory in the SDK fork.
- `050c26f`, `edb8924`, `6800829` — Add A.3.1 methods to `RemoteCryptoStorage`; early-return branches in `device-handler`; short-circuit in `client.loadDeviceCredentials`.
- `0f61e4d` — Demo: `ENABLE_AGENT_FULL_BYTEEXACT` toggle (off by default, then flipped on).

### Fixed
- `a77f7fc` — Hello gate on `setup_handler` + canonicalize email (lowercase) in the SDK fork. (Previously the IDP rejected enrollment due to userid-case mismatch.)
- `1ca8793` — Repair the dark-merge toggle + accept the IDP's wire-level algorithm name (PR #5).

### Changed
- `fbb2dc1` — Flip `ENABLE_AGENT_FULL_BYTEEXACT` default to `on` (Phase A.3.1 PR 2, merged via PR #6).

### Cleanup
- `46547bb` — `cargo fmt` + remove unused `AES_GCM_NONCE_LEN`.

### Merged via
- PR #4 (`8ddf259`) — `feat/phase-a3-1-full-byteexact`
- PR #5 (`3797cd3`) — `fix/a3-1-toggle-and-wire-algorithm`
- PR #6 (`2b44aab`) — `feat/phase-a3-1-enable-default`

---

## Phase A.3 — agent as canonical UAK store — 2026-05-01

Patch `@hawcx/core` so `CryptoStorage` reads/writes round-trip through the agent over loopback HTTPS. Browser IndexedDB ceases to be the source of truth for the UAK.

### Added
- `50ce05f` — Design spec: Phase A.3 — agent as canonical UAK store.
- `f8f0ba6` — Phase A.3 implementation plan (17 bite-sized tasks).
- `cd01fde` — Extract `derive_sk0_sk2` helper for Phase A.3 reuse.
- `ca196c8` — `zka.rs`: X25519 JWK encode/decode helpers.
- `decf2fa` — Scaffold Phase A.3 handlers and routes (stubs return 500).
- `61d111b` — `uak_create` handler.
- `51e2888` — `uak_lookup` handler.
- `df88ab4` — `uak_derive` handler with WebCrypto byte-equality fixture.
- `75f4592` — `uak_delete` handler.
- `8efa6eb` — SDK fork: `RemoteCryptoStorage` + `createCryptoStorage` factory.
- `52c67ee` — Gate `saveUakKeyPair` and cleanup on `cryptoStorage.isRemote`.
- `2694ca5` — Accept injected `cryptoStorage` in `createHawcxAuth` config.
- `b3d1b0f` — Propagate `cryptoStorage` through to `generateZkpMaterials`.
- `50032a9` — `sdk-wrapper`: `AgentCryptoStorage` class.
- `50c2465` — Demo: wire `ENABLE_AGENT_CRYPTOSTORAGE` toggle (off by default, then flipped on).
- `24c5908` — Test: `sdk-wrapper` falls back when the agent is unreachable.

### Fixed
- `08718e4` — Address PR #1 code-review findings.
- `0d37c74` — Cover the remaining derive sites for remote storage.
- `219b112` — `_emailFromKey` leaves bare emails alone (no double-canonicalization).

### Changed
- `285f8d5` (PR #2) — Demo: enable Phase A.3 by default; migration note in `DEMO.md`.

### Cleanup (Phase A.3 cleanup, PR #3)
- `0cfa700` — Drop legacy `sdk_setup_device` / `sdk_device_challenge` routes.
- `6364015` — Retire Phase A.2 hooks; refresh stale guidance in demo + docs.

### Cleanup (engineering)
- `2ce8559` — Clippy fix: type alias for `derive_sk0_sk2` return.

### Merged via
- PR #1 (`4c09099`) — `feat/phase-a3-cryptostorage-proxy`
- PR #2 (`8a654f5`) — `feat/phase-a3-enable-default`
- PR #3 (`b0af21d`) — `feat/phase-a3-cleanup`

---

## POC scaffold — 2026-05-01

Initial POC: Tauri 2 tray app, loopback HTTPS at `127.0.0.1:4443`, Windows Hello pre-gate, DPAPI-wrapped Ed25519 keys, `IdpClient` + `KeyStore` traits, demo app with PKCE exchange.

### Added
- `d0c6f1d` — Initial commit: Hawcx Windows Desktop Agent POC.
  - Tauri 2 scaffold with tray-only UX (no main window).
  - axum + axum-server + rustls localhost HTTPS server.
  - rcgen self-signed cert (10-year POC validity).
  - `biometric.rs`: `UserConsentVerifier` wrapper for Windows Hello.
  - `crypto.rs`: Ed25519 keygen + signing + base64url helpers.
  - `storage.rs`: `KeyStore` trait + DPAPI-backed `DpapiKeyStore`.
  - `idp_client.rs`: `IdpClient` trait + `HawcxIdpClient` (`X-Config-Id` header) + `MockIdpClient`.
  - Handlers: `/v1/health`, `/v1/presence_check`, `/v1/enroll`, `/v1/authenticate`.
  - `sdk-wrapper`: `HawcxDesktopPresence` (presence gate detection + Hello prompt).
  - `demo-app`: Express + `@hawcx/oauth-client@4.0.1` + `@hawcx/core@2.4.1` (vendored fork) with PKCE exchange.
  - `exchangeCodeTolerant` in `demo-app/server.js`: bypasses strict JWT verification because `@hawcx/oauth-client@4.0.1`'s `verifyToken` calls `jose.jwtVerify` without `clockTolerance` and a few seconds of clock skew burns the auth code.
  - `scripts/dev-env.ps1`: load MSVC env (LIB/INCLUDE) for cargo on Windows.
  - Docs: `hawcx-desktop-agent-poc-spec.md`, `docs/README.md`, `docs/ARCHITECTURE.md`, `docs/DEMO.md`.

---

## Conventions

- **Ticketing.** Phase plans live under `docs/superpowers/plans/`; design specs under `docs/superpowers/specs/`. PR titles reference the phase (`feat(zka): Phase A.3 ...`).
- **PR numbers.** PRs #1–#10 are the merges that landed Phase A.3, A.3.1, and A.4. The repo started life on `master` and ships through `main` (see `git config init.defaultBranch`); branches are named `feat/phase-aX-...` or `fix/aX-...`.
- **Commit prefixes.** `feat(scope):`, `fix(scope):`, `chore(scope):`, `docs(scope):`, `test(scope):`, `refactor(scope):`, `ci:`, `scripts:`. Scope is one of `agent`, `sdk-fork`, `sdk-wrapper`, `demo`, `zka`, `zka_a4`, `setup`, `uak`, `ncrypt`, `tray`, `handlers`, `storage`, `spec`, `plans`, `security`.
- **Test discipline.** No commit lands without `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` clean. Demo + sdk-wrapper have their own `npm test`.
- **Logging discipline.** Spec §4.10. Email, correlation_id, status codes, and error variant names are safe; key bytes, decrypted material, signature bytes, and full challenges are not.
