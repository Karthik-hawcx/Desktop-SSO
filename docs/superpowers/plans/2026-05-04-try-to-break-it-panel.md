---
plan: Try-to-break-it panel
phase: A.7-evaluator (out-of-band; not a protocol phase)
created: 2026-05-04
status: proposed
owner: demo-app
author: Selva Kumaraswamy, CTO
---

# Try-to-break-it panel — implementation plan

## Goal

Give an evaluator a single artifact in the demo that maps each row of
`docs/SECURITY-ARCHITECTURE.md §7` to a button they can press, with a
visible expected outcome and a live observation of what actually happens.
Replaces ad-hoc "what about X" Q&A with a screenshot-able panel.

## Non-goals

- Not a fuzzer. Each "attack" is a single deterministic injection.
- Not a regression test rig. The agent's existing `cargo test` covers
  invariants; this panel exists to *show* them, not enforce them.
- No real privilege escalation. Scenarios that require a different
  Windows user (§7.5) are *narrated* not executed; the panel renders
  the explanation + a `netstat`-style proof from a static snapshot.

## Mapping — §7 row → demo action → expected outcome

| § | Row | Button | What we do | Expected wire-visible |
|---|---|---|---|---|
| 7.1 | Code-execution as same Windows user | "Cancel Hello" | Trigger `presence_check`, instruct user to dismiss the prompt | `presence_check` returns `cancelled`; `tcFail('hello')` flips card II to `bad`; sign-in aborts |
| 7.1 | (variant) "Drop the agent process" | Add a `POST /v1/_debug/exit` (dev-build only, gated by env flag) | Demo polls `/v1/health` afterwards | Banner flips to "agent unavailable"; card I → `bad`; sign-in falls back to SDK-only path with explicit notice |
| 7.2 | Disk-image-only attacker | "Open .meta sidecar" | Read the `.meta` JSON for the active picker row over an existing handler | Show plaintext fields and label them: `keyset_b64`, `hindex_b64`, `sk2_b64` are protocol-public; `Pus`/`d_server` would only emerge by combining with the `.dev` blob, which requires the TPM |
| 7.2 | (variant) "Try to read .dev blob" | Read raw `*.dev` bytes via the existing handler | Render the magic header + length | Caller sees opaque ciphertext; explanatory text quotes §7.2 |
| 7.2 | Image-restore (UAK_LOST) | "Simulate UAK_LOST" | New `POST /v1/_debug/forget_tpm_key/:hash` (dev-only) deletes the NCrypt key without touching `.dev`/`.meta` | Next sign-in fires `UAK_LOST` recovery → re-enroll prompt; matches commit `20efb5a` behaviour |
| 7.3 | Physical access to unlocked machine | "Lock now" | Existing tray action; demo polls health + presence cache afterwards | `last_hello_age_seconds` drops to `null`; card II flips to `WAITING` |
| 7.4 | Network attacker on LAN | "Show LAN reach proof" | Static read-only — no button action; render a code block with `netstat -an | findstr 4443` expected output and a `curl https://<lan-ip>:4443` failure | Trust by transparency; no agent change needed |
| 7.5 | Different Windows user | "Show isolation proof" | Static — render a side-by-side: "this Windows user sees N accounts in the picker" vs "another Windows user sees 0 (DPAPI/TPM/KeyCredentialManager are per-user)" | Quotes CLAUDE.md "Multi-user biometric isolation" |

## Agent-side surface (new code)

Add a `_debug` router mounted under `/v1/_debug/*` and bound only when an
env flag is set, so it can never reach a shipping build:

```rust
// agent/src-tauri/src/handlers/debug.rs (new)
//
// Mounted iff std::env::var("HAWCX_AGENT_DEBUG_PANEL").as_deref() == Ok("1").
// Spec compliance: each route must be a no-op outside that flag and
// must NEVER expose key bytes, decrypted material, or signatures
// (spec §4.10). Operations are limited to "delete a TPM key by hash"
// and "exit the process" — both reproducible by the user via the tray
// or by `taskkill`, so we are not adding privilege.
pub async fn forget_tpm_key(...) -> Result<...>;   // §7.2 image-restore sim
pub async fn exit_process(...) -> Result<...>;     // §7.1 agent-killed sim
```

Routes:
- `POST /v1/_debug/forget_tpm_key` `{ "config_id_email_hash": "..." }`
  → calls `ncrypt::default_backend().delete_uak(&name)` and returns 200.
- `POST /v1/_debug/exit` → spawns a 250ms task that calls
  `std::process::exit(0)` and returns 202 first so the demo can render
  "agent stopping…" before connection drops.
- `GET  /v1/_debug/meta/:hash` → returns the `.meta` JSON verbatim
  *with `keyset_b64` / `hindex_b64` / `sk2_b64` truncated to 16 chars*
  so the panel can demonstrate "this is what's plaintext on disk"
  without literally exfiltrating the full replay tuple over the local
  HTTP boundary.

CORS: extend the allow-list to include the same demo origin only.
The endpoints must inherit the existing `127.0.0.1`-only bind.

Tests:
- Each handler returns 404 when `HAWCX_AGENT_DEBUG_PANEL` is unset.
- `forget_tpm_key` followed by `device_challenge_full` returns
  `UAK_LOST` (already covered by `zka_a4::tests::
  handle_challenge_returns_uak_lost_when_persistent_key_wiped` —
  reuse that fixture).

## Demo-side surface (new code)

Add a fourth section in `demo-app/server.js`'s left brief column,
beneath the three-preconditions panel and above "Sharing this device?".
Header: "Try to break it." Subtitle: "Each button maps to an attacker
scenario in SECURITY-ARCHITECTURE §7."

Per row:
```
┌─────────────────────────────────────────────────────┐
│ §7.1  Cancel Hello mid-flow              [ RUN ]    │
│       Sign-in aborts; card II → BAD; wire 401      │
│       └ last run: cancelled ✓ as expected          │
└─────────────────────────────────────────────────────┘
```

Component contract:
- `data-scenario="7.1"` on the row
- Button click invokes a handler in a new `login.js::scenarios.js`
  module
- Each handler: (a) makes the dev-only call, (b) re-fetches
  `/v1/health` to update the three-preconditions panel, (c) writes a
  one-line outcome string with `✓` (matched expected) or `✗` (did not).
- A "reset all" button at the bottom resets the agent state best-effort
  (re-enroll, clear local outcome strings).

Visibility: the whole "Try to break it" panel only renders when
`window.__HAWCX_AGENT_DEBUG_PANEL__ === true`, set server-side by
`demo-app/server.js` from a matching env var. Production demo build
never ships the panel.

## Build sequence (4 PRs, each independently mergeable)

1. **PR 1 — `_debug` router scaffolding (agent).**
   Add the module, gate on env, return stub `200` for all three routes,
   add tests for the env gate and CORS scope. No demo changes.
2. **PR 2 — `_debug` route bodies (agent).**
   Wire `forget_tpm_key` + `exit` + `meta` to their real implementations.
   Reuse `zka_a4` fixture in tests. Verify on a real Win11 box that
   `forget_tpm_key` then sign-in returns `UAK_LOST`.
3. **PR 3 — Demo panel scaffolding.**
   Render the panel (scaffold rows, no logic). Land the env-flag
   visibility plumbing. Style review against `demo-app/DESIGN.md`.
4. **PR 4 — Wire scenario buttons.**
   Hook each row's button to the corresponding `_debug` route or
   static-explainer card. Add a "Last run:" outcome line per row.

## Risks and how we manage them

- **Misuse of `_debug/exit` as a DoS vector.** Mitigation: env-flag-gated;
  loopback-only; the same user could already `taskkill` the process,
  so this adds no privilege.
- **`_debug/forget_tpm_key` looking like a per-key wipe utility.**
  Mitigation: only deletes one named NCrypt key matching the hash sent;
  matches what `delete_handler` already does as a normal-path side
  effect.
- **Drift between SECURITY-ARCHITECTURE §7 and the panel.** Mitigation:
  the panel renders the §-number per row; CHANGELOG.md must be updated
  whenever the §7 rows change (per the documentation-discipline rule).
  CI: add a small grep-test that checks every `data-scenario` value in
  `server.js` has a matching `### 7.x` heading in
  `docs/SECURITY-ARCHITECTURE.md`.

## Acceptance criteria

A new operator can, with the demo running and `HAWCX_AGENT_DEBUG_PANEL=1`:

1. Click §7.1 "Cancel Hello", dismiss the prompt, see card II flip to
   `BAD`, see sign-in abort with a clear outcome string.
2. Click §7.1 "Drop the agent", watch the dateline `AGENT` flip to
   `OFFLINE`, see card I flip to `BAD`, see the agent banner appear.
3. Click §7.2 "Open .meta sidecar", see the plaintext replay-tuple
   fields (truncated) with the §7.2 explanatory text.
4. Click §7.2 "Simulate UAK_LOST", attempt sign-in, observe re-enroll
   prompt without OTP being required (because the IDP-side trust
   survives — matches CLAUDE.md "three independent stores").
5. Click §7.3 "Lock now", observe card II flip to `WAITING`.
6. See §7.4 and §7.5 rendered as static explainers with no
   button — the proof for those is by inspection, not action.

Each row's outcome string matches the row's "Expected wire-visible"
column from the table above.

## Open questions

- Should the `_debug` panel be available *only* in `cargo tauri dev`
  (debug builds), independent of the env flag? Trade-off: more
  defensive, but harder for a Hawcx field engineer to demo from a
  release build.
- Is `meta` truncation at 16 chars the right cutoff? §7.2's audit
  classifies the full tuple as protocol-public, so we could show it
  in full — but truncation is a visible "we redact even what's
  technically OK to show" signal of logging discipline.
