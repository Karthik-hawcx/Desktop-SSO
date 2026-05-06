# Phase A.6 — Enterprise MDM Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** ship a signed, MDM-deployable MSI for the Hawcx Desktop Agent that supports per-machine install, autostart-per-session via Active Setup, schema-versioned upgrade-in-place, opt-in fleet observability, and a kill-switch for compromised releases — meeting the bar in `docs/superpowers/specs/2026-05-05-phase-a6-mdm-deployment-design.md`.

**Architecture:** ten sequential PRs. The first six (PR-1 through PR-6) are pure agent-code changes with no infrastructure dependency — they can ship in parallel with EV cert procurement. PR-7 onwards needs the cert + WiX build infrastructure + cloud HSM in place. Each PR is independently mergeable; each leaves the agent in a shipping state (no half-finished features behind toggles).

**Tech Stack:** Rust 1.77+, Tauri 2, WiX Toolset v6 (replacing Tauri's bundled v3), Windows API (`KeyCredentialManager`, `UserConsentVerifier`, `WTSQuerySessionInformation`, Event Log, `NCrypt`, `WinTrust`/`Crypt32` for self-integrity), GitHub Actions self-hosted runners, AWS CloudHSM (or Azure Key Vault Premium), `signtool`, CycloneDX SBOM, `actions/attest-build-provenance`.

---

## PR sequence + dependencies

```
                    ┌──────────────────────────┐
                    │  EV cert procurement      │
                    │  (6-8 weeks, external)    │
                    └──────────────┬────────────┘
                                   │
                                   ▼
PR-1 schema_version ──┐  PR-7 WiX MSI + firstrun ──► PR-8 build pipeline + sign
PR-2 self-integrity ──┤                                    │
PR-3 kill-switch    ──┤                                    ▼
PR-4 port HMAC      ──┼────► (mergeable in parallel)  PR-9 verification matrix
PR-5 FUS monitor    ──┤                                    │
PR-6 heartbeat+regkey─┘                                    ▼
                                                       PR-10 docs + release
```

Dependencies:
- PR-1 must merge before PR-7 (WiX needs the schema_version in the agent for its detection rule).
- PR-7 needs WiX v6 toolchain installed in the build env.
- PR-8 is blocked on EV cert + cloud HSM contract.
- PR-9 verification scenarios partially blocked on signed MSI (some can run with self-signed cert in lab).
- PR-10 lands last, consolidates all customer-facing docs.

---

## PR-1: Schema versioning on DeviceRecord (3 days)

**Why:** A.6 promises clean major upgrades. Today's `DeviceRecord` has no version field — a v2.0 agent reading a v1.x record can't tell. Add the field now (additive, `#[serde(default = "schema_v1")]`) so v2.0 has something to switch on.

**Files:**
- Modify: `agent/src-tauri/src/zka.rs` — add `schema_version: u32` to `DeviceRecord`
- Modify: `agent/src-tauri/src/storage.rs` — same field on `DeviceRecordMeta`
- Modify: `sdk-wrapper/src/types.ts` — add to `AccountSummary` (TS drift protection)
- Modify: `agent/src-tauri/src/handlers/setup.rs` — set `schema_version: 1` on new enrollments
- Test: new test in `agent/src-tauri/src/zka.rs::tests` for backward-compat parsing
- Test: new test for forward-incompat refusal (read a `schema_version: 99` record → emit `UakLost`)
- Update: `CHANGELOG.md`, `README.md`, `docs/SECURITY-ARCHITECTURE.md` (record schema section)

### Steps

- [ ] **Step 1: Read the existing DeviceRecord struct.** Run `Grep -n "struct DeviceRecord" agent/src-tauri/src/zka.rs` and read the surrounding 50 lines. Confirm there's no existing version field.

- [ ] **Step 2: Add schema_version field to DeviceRecord.**

```rust
// In agent/src-tauri/src/zka.rs:
fn schema_v1() -> u32 { 1 }

#[derive(Clone, Debug, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct DeviceRecord {
    /// On-disk schema version. Bump on any breaking format change.
    /// Records with `schema_version > Self::SUPPORTED` are treated as
    /// `UakLost` (re-enroll required). `#[serde(default)]` so pre-A.6
    /// records (which lack the field) parse cleanly as version 1.
    #[zeroize(skip)]
    #[serde(default = "schema_v1")]
    pub schema_version: u32,
    // ... existing fields ...
}

impl DeviceRecord {
    pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
}
```

- [ ] **Step 3: Add the same field to DeviceRecordMeta in storage.rs** (the `.meta` sidecar).

```rust
// In agent/src-tauri/src/storage.rs::DeviceRecordMeta:
#[serde(default = "default_schema_version_v1")]
schema_version: u32,
```

Both `DeviceRecord` (the encrypted blob) and `DeviceRecordMeta` (the plaintext sidecar) carry the version so the picker can refuse stale-format accounts without firing Hello.

- [ ] **Step 4: Write a failing test for backward-compat parsing.**

```rust
// In agent/src-tauri/src/zka.rs::tests:
#[test]
fn device_record_pre_schema_version_field_parses_as_v1() {
    // Record from before PR-1 — no schema_version field in JSON.
    let json = r#"{
        "config_id": "cfg-123",
        "email": "alice@example.com",
        "algorithm": "Ed25519",
        "ed25519_secret": "<base64>",
        "x25519_uak_secret": "<base64>",
        "keyset_b64": "...",
        "hindex_b64": "...",
        "sk2_b64": "...",
        "tpm_key_handle_name": "",
        "enrolled_at_ms": 1700000000000,
        "expires_at_ms": 0,
        "last_used_at_ms": 1700000000000
    }"#;
    let record: DeviceRecord = serde_json::from_str(json).expect("parse");
    assert_eq!(record.schema_version, 1, "missing field defaults to v1");
}
```

- [ ] **Step 5: Run the test, confirm it fails.**

```
cd agent/src-tauri && cargo test --bins -- device_record_pre_schema_version
```

Expected: PASS (since the implementation is already in place from steps 2-3). If FAIL, revisit serde defaults.

- [ ] **Step 6: Write a test for forward-incompat refusal.**

```rust
#[test]
fn device_record_with_unsupported_future_version_signals_uak_lost() {
    let json = r#"{ "schema_version": 999, ... }"#; // valid record but v999
    let parsed: Result<DeviceRecord, _> = serde_json::from_str(json);
    let record = parsed.expect("parse succeeds; version refusal happens at use site");
    assert!(
        record.schema_version > DeviceRecord::SUPPORTED_SCHEMA_VERSION,
        "test fixture is meant to exceed SUPPORTED"
    );
    // The actual refusal happens in zka_a4::handle_challenge — separate test.
}
```

- [ ] **Step 7: Add the refusal path in `zka_a4::handle_challenge`.**

In `agent/src-tauri/src/zka_a4.rs`, locate the function that takes a `DeviceRecord` and processes a challenge. Add at the top:

```rust
if record.schema_version > DeviceRecord::SUPPORTED_SCHEMA_VERSION {
    tracing::warn!(
        record_version = record.schema_version,
        agent_supports = DeviceRecord::SUPPORTED_SCHEMA_VERSION,
        "Record schema_version exceeds agent support; signalling UakLost"
    );
    return Err(ZkaError::UakLost {
        reason: format!(
            "record was written by a newer agent (schema v{}); current agent supports up to v{}",
            record.schema_version,
            DeviceRecord::SUPPORTED_SCHEMA_VERSION
        ),
    });
}
```

- [ ] **Step 8: Add a test exercising the refusal.**

```rust
#[test]
fn handle_challenge_refuses_records_from_newer_agents() {
    let mut record = make_test_record();
    record.schema_version = 999;
    let result = handle_challenge(&record, /* ...test challenge inputs... */);
    assert!(matches!(result, Err(ZkaError::UakLost { .. })));
}
```

- [ ] **Step 9: Run all bin tests.**

```
cargo test --bins
```

Expected: all tests pass (was 66 + 4 ignored; now 68 + 4 ignored after adding two new tests).

- [ ] **Step 10: Update `sdk-wrapper/src/types.ts`.**

```typescript
export interface AccountSummary {
  // ... existing fields ...
  schema_version: number;
}
```

Run `npm run build` from `sdk-wrapper/` to regenerate `dist/types.d.ts`.

- [ ] **Step 11: Update `setup.rs::setup_handler` to write `schema_version: 1` explicitly on new enrollments.**

```rust
// In handlers/setup.rs near where DeviceRecord is constructed:
let record = DeviceRecord {
    schema_version: DeviceRecord::SUPPORTED_SCHEMA_VERSION,
    // ... rest unchanged ...
};
```

- [ ] **Step 12: cargo fmt + clippy.**

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

Expected: clean.

- [ ] **Step 13: Update CHANGELOG, README, SECURITY-ARCHITECTURE.**

CHANGELOG: under `[Unreleased]` add `Added` entry "DeviceRecord schema_version field for upgrade safety."

README: in the on-disk-layout section (find via `Grep -n "schema" README.md`), add a sentence about the version field.

SECURITY-ARCHITECTURE.md: in the `.meta` sidecar fields list, add the new field with "non-secret, exists for forward-compat refusal at challenge time."

- [ ] **Step 14: Build the agent + smoke.**

```
cargo build
# Restart agent, sign in with an existing account, confirm record loads cleanly.
```

- [ ] **Step 15: Commit.**

```bash
git add -A
git commit -m "feat(zka): schema_version on DeviceRecord for upgrade safety

Pre-A.6 records lack a schema_version field — a future v2.0 agent
reading a v1.x record cannot tell. Add the field now (additive,
#[serde(default = \"schema_v1\")]) so future agents have something to
switch on.

zka_a4::handle_challenge refuses records with schema_version >
DeviceRecord::SUPPORTED_SCHEMA_VERSION, returning UakLost. This is the
\"newer agent wrote it; this agent doesn't understand it\" path —
treats forward-incompat as a clean re-enroll prompt rather than a
crash.

Co-Authored-By: Claude Opus 4.7 (1M context) <noreply@anthropic.com>"
```

- [ ] **Step 16: Push, open PR, merge after CI.**

```
git push -u origin feat/schema-version
gh pr create --title "feat(zka): schema_version on DeviceRecord for upgrade safety"
```

---

## PR-2: Self-integrity check + Event Log channel (1 week)

**Why:** A.6's threat model requires the agent verify its own Authenticode signature at startup (defends against `Program Files\Hawcx\` binary swap by an admin-with-one-shot attacker) and emit structured events to a Hawcx Event Log channel (foundation for fleet observability).

**Files:**
- New: `agent/src-tauri/src/integrity.rs` — Authenticode verification via `WinVerifyTrust` + thumbprint check
- New: `agent/src-tauri/src/eventlog.rs` — Event Log channel registration + emission helpers
- Modify: `agent/src-tauri/src/main.rs` — call `integrity::verify_self()` at startup; degrade to restricted mode on failure
- Modify: `agent/src-tauri/src/handlers/health.rs` — surface `integrity_check` field
- Modify: `agent/src-tauri/Cargo.toml` — add `windows = { ..., features = ["Win32_Security_WinTrust", "Win32_System_EventLog", ...] }`
- Test: integration test for verifying a known-good binary; unit test for thumbprint mismatch detection

**Acceptance criteria:**
- Agent at startup logs an Event Log entry to `Hawcx Desktop Agent` channel (custom channel registered by MSI in PR-7; for now use `Application` channel under source name `Hawcx Desktop Agent`).
- `/v1/health` returns `integrity: { verified: true, publisher_thumbprint: "..." }`.
- A binary tampered with (one byte changed) fails the integrity check at startup and the agent enters "restricted mode" — `/v1/health` returns `integrity: { verified: false }` and all Hello-gated handlers return `503 INTEGRITY_FAILED`.
- Unit tests for the thumbprint comparison logic.

**Verification:**
- Build, sign with a test cert, run, observe Event Log entry.
- Tamper one byte of the binary, run, observe restricted mode + error response from a Hello-gated handler.

**Complexity:** medium-high. The `WinVerifyTrust` API is gnarly; we use the `windows` crate's wrapper. Test fixtures need a real signed binary.

---

## PR-3: Kill-switch advisory fetcher + restricted mode (4 days)

**Why:** Compromised-release recovery needs an out-of-band kill switch independent of EV revocation (which is days-long).

**Files:**
- New: `agent/src-tauri/src/advisories.rs` — fetch `<base_url>/.well-known/hawcx/advisories.json`, verify Hawcx-side signature, check current version against deny-list
- Modify: `agent/src-tauri/src/main.rs` — fetch advisories on startup (best-effort, 5s timeout); on match, enter restricted mode (same path as PR-2's integrity failure)
- Modify: `agent/src-tauri/src/handlers/*` — every Hello-gated handler checks `restricted_mode` and returns `503 RESTRICTED` if active
- Modify: `agent/src-tauri/src/state.rs` — add `restricted_mode: Arc<AtomicBool>`
- Test: mock advisory server (use `wiremock` already in dev-deps) + golden-path tests
- Modify: `agent/ui/dashboard/index.html` + `dashboard.css` — banner "Restricted mode: agent version denied by Hawcx; upgrade required."

**Wire format for advisory file:**

```json
{
  "version": 1,
  "issued_at": "2026-05-05T12:00:00Z",
  "advisories": [
    {
      "type": "deny_version",
      "version_range": "1.0.0..=1.0.5",
      "reason": "GHSA-xxxx — settings IPC argument injection",
      "advisory_url": "https://github.com/hawcx/hx_desktop_agent/security/advisories/GHSA-xxxx",
      "issued_at": "2026-05-05T12:00:00Z"
    }
  ],
  "signature": "<base64-encoded Ed25519 signature over canonical JSON of the advisories array>"
}
```

The signing key is a Hawcx-side ops key (ed25519, separate from the EV cert). Public key embedded in the agent binary at build time. Multi-key support so we can rotate the ops key independently of cert rotation.

**Acceptance criteria:**
- Mock advisory server delivers a deny-list entry matching the running version → agent enters restricted mode within 5s of startup.
- Mock advisory with valid signature for an unrelated version → agent runs normally.
- Mock advisory with invalid signature → agent ignores it, logs warning, runs normally.
- Network unreachable → agent logs warning, runs normally (advisory fetch is best-effort).

**Complexity:** medium. Mostly straightforward HTTP + signature verification using existing primitives.

---

## PR-4: Port-conflict fallback with HMAC port.json (3 days)

**Why:** Port 4443 will collide on multi-user machines (FUS) or with other apps. Spec §11.3 needs a Hello-gated HMAC-tagged `port.json` so a malicious process can't redirect the SDK by writing the file first.

**Files:**
- Modify: `agent/src-tauri/src/server.rs` — try bind 4443; on `EADDRINUSE`, bind ephemeral, write `port.json`
- Modify: `agent/src-tauri/src/tpm.rs` (or a new module) — `KeyCredentialManager` named-key for the port-tag HMAC secret (Hello-gated derive)
- Modify: `sdk-wrapper/src/agent-client.ts` — read `port.json` if present, verify HMAC, fall back to 4443 default
- New: `sdk-wrapper/src/port-discovery.ts`
- Test: integration test (start agent, force port collision via second binding, confirm `port.json` written + SDK reads it correctly)

**Wire format:**

```json
{
  "port": 49832,
  "pid": 12345,
  "tag": "<base64 HMAC-SHA256(per_user_secret, port.to_string())>",
  "issued_at_ms": 1700000000000
}
```

**Acceptance criteria:**
- Two agents can run simultaneously (FUS scenario), each binding a different port, each writing its own `port.json` to its own `%APPDATA%`.
- SDK reads `port.json`, verifies tag, connects.
- A malicious-process-written `port.json` with wrong tag → SDK refuses to connect, logs error.
- Cold-start race: SDK retries with backoff if `port.json` is missing.

**Complexity:** medium. The HMAC secret needs to be Hello-gated derived (extending tpm.rs's existing `KeyCredentialManager` use).

---

## PR-5: Fast User Switching session-state monitor (2 days)

**Why:** Spec §4.3 + §15 — when a user is FUS-disconnected, their agent's wrap+presence cache is stale residual privilege. Proactively clear on `WTSDisconnected`.

**Files:**
- New: `agent/src-tauri/src/session_monitor.rs` — `WTSQuerySessionInformation` polling loop (60s)
- Modify: `agent/src-tauri/src/main.rs` — spawn the monitor task at startup
- Test: unit test for the state-transition logic (mocked WTS API)

**Acceptance criteria:**
- On detected transition `WTSActive` → `WTSDisconnected`, agent calls `biometric::clear_presence_cache()` + `tpm::clear_wrap_cache()`.
- On transition back to `WTSActive`, no special action (next Hello-gated op fires Hello as expected).
- Polling loop survives transient API errors (logs at debug, retries).

**Complexity:** low. Polling loop pattern is well-trodden.

---

## PR-6: Heartbeat.json + admin-imposed regkey overrides (1 week)

**Why:** Fleet observability foundation (§13). Plus `MaxPresenceTtlSecs` HKLM regkey to cap what the dashboard's Settings tab can weaken.

**Files:**
- New: `agent/src-tauri/src/heartbeat.rs` — write `heartbeat.json` every 60s
- Modify: `agent/src-tauri/src/settings.rs` — read `HKLM\SOFTWARE\Hawcx\Agent\MaxPresenceTtlSecs`, clamp dashboard-set values to ≤ this cap
- Modify: `agent/src-tauri/src/config.rs` — read more regkeys (`AppDataLocation`, `HeartbeatEndpoint`, `DisableAutostart`)
- Modify: `agent/src-tauri/src/handlers/health.rs` — include heartbeat-relevant fields
- Optional: `agent/src-tauri/src/heartbeat_post.rs` — opt-in network heartbeat to `HeartbeatEndpoint` (mTLS with self-signed cert)
- Test: heartbeat content shape; clamp behavior; opt-in network post

**Wire format for heartbeat.json:**

```json
{
  "schema_version": 1,
  "agent_version": "1.0.0",
  "agent_sha256": "...",
  "started_at_ms": 1700000000000,
  "uptime_secs": 12345,
  "last_hello_age_seconds": 42,
  "tpm_available": true,
  "tpm_provider": "MS_PLATFORM_KEY_STORAGE_PROVIDER",
  "account_count": 3,
  "schema_versions_in_use": [1],
  "windows_build": 22631,
  "webview2_version": "120.0.2210.91"
}
```

**Acceptance criteria:**
- File written every 60s, atomically (temp+rename, like settings.rs after PR #18).
- `HKLM\...\MaxPresenceTtlSecs = 60` caps the dashboard's TTL slider; user picking 600s in the UI silently saves at 60.
- Opt-in network heartbeat works against a mock collector; default-off works (no network calls).

**Complexity:** medium. Multiple small features. Network heartbeat needs care with TLS configuration.

---

## PR-7: WiX v6 MSI + firstrun helper (2 weeks)

**Why:** the actual MSI. Spec §3 + §5 + §7 + §8.

**Files:**
- New: `agent/installer/wix/Hawcx.wxs` — main installer
- New: `agent/installer/wix/CustomActions.wxs` — Scheduled Task install/uninstall, force-purge logic
- New: `agent/installer/firstrun/Cargo.toml` — separate crate
- New: `agent/installer/firstrun/src/main.rs` — `hawcx-agent-firstrun.exe` source (HKCU writes, helper spawn, audit log, self-integrity check)
- New: `agent/installer/build.ps1` — orchestrator: `cargo tauri build --no-bundle && wix build Hawcx.wxs`
- Modify: `agent/src-tauri/Cargo.toml` — add a `hawcx-agent-firstrun` workspace member if we use a workspace
- New: `docs/RELEASE-PROCESS.md` (initial sections — full version in PR-10)

**Acceptance criteria:**
- `agent/installer/build.ps1` produces an unsigned MSI in a clean lab build.
- Installing the MSI via `msiexec /i ... /quiet HAWCX_BASE_URL=test HAWCX_CONFIG_ID=test` writes the right HKLM keys, registers Active Setup, registers the Scheduled Task, installs the firewall rule.
- Uninstall removes everything per §7.3 spec.
- Force-purge (`HAWCX_PURGE_USER_STATE=1`) deletes per-user state on next user logon.
- Major upgrade preserves user state.
- LaunchCondition refuses install on Windows 10 < 1903.

**Complexity:** high. WiX has a steep learning curve. Active Setup version comparison gotchas. Scheduled Task XML schema. Custom Actions for force-purge.

**Decomposition recommendation:** ship as 3 sub-PRs:
- 7a: Bare MSI (file install + HKLM keys + LaunchCondition + uninstall)
- 7b: Active Setup + firstrun helper
- 7c: Scheduled Task + firewall rule + force-purge custom action

Each sub-PR ~3-4 days, each independently mergeable behind an `MSI_DEPLOYMENT_BUILD=1` env-flag gate so it doesn't break dev `cargo tauri dev`.

---

## PR-8: Build pipeline + signing infrastructure (1.5 weeks, blocked on EV cert)

**Why:** Reproducible builds, SBOM, provenance, automated signing, M-of-N approval gates.

**Files:**
- New: `.github/workflows/release.yml` (or `azure-pipelines.yml`) — full release pipeline
- New: `tools/check-msi-properties.ps1` — CI lint per spec §14.4
- New: `tools/generate-sbom.sh` — CycloneDX
- Modify: `agent/installer/build.ps1` — add signtool invocation (gated on env)
- New: `docs/SIGNING-KEY-LIFECYCLE.md`

**Acceptance criteria:**
- Two CI runs of the same source SHA produce byte-identical MSIs (modulo timestamp; the timestamp is itself reproducible-ish given SOURCE_DATE_EPOCH).
- SBOM published alongside MSI.
- Provenance attestation generated and uploadable to GitHub release.
- Production-tag releases require a manual approval gate.
- HSM PIN reaches signtool via OIDC + cloud-HSM agent (no plaintext secret in pipeline logs).

**Complexity:** high. Cross-functional with security/ops; not pure code. Blocked on the EV cert being procured + the cloud HSM contract being signed.

---

## PR-9: Verification matrix execution (2-3 weeks, parallelizable)

**Why:** Spec §16 — sixteen verification scenarios, each producing a `docs/deployment-verifications/N-<scenario>.md` log + a 60-90s screen recording.

**Files:**
- New: `docs/deployment-verifications/` directory with one file per scenario.
- Test infrastructure: a Windows VM lab. ME EC trial license. Intune dev tenant. CrowdStrike eval license.

**Decomposition:** sixteen scenarios; can run in parallel on different lab machines if the lab is set up. Single-engineer serial: ~3 weeks. Two-engineer parallel: ~10 days.

**Acceptance criteria:**
- All sixteen scenarios produce a green log entry.
- Any failures are documented as either: (a) bug we fix and reverify, or (b) a documented limitation in `docs/DEPLOYMENT.md`.

**Complexity:** medium. The work is mostly setup + observation; cycle time is dominated by VM provisioning + ME EC/Intune push delays.

---

## PR-10: Final documentation set (1.5 weeks)

**Files:**
- New: `docs/DEPLOYMENT.md` — single canonical customer-facing deployment guide (ME EC + Intune + GPO + manual)
- New: `docs/RELEASE-PROCESS.md` — Hawcx-side release procedure
- New: `docs/SIGNING-KEY-LIFECYCLE.md` — cert rotation, M-of-N, incident response
- New: `docs/INCIDENT-PLAYBOOK.md` — kill-switch, advisory, EV revocation
- New: `docs/deployment-scripts/me-ec-pre-install-verify.ps1`
- New: `docs/deployment-scripts/me-ec-inventory-hawcx.sql` (template)
- New: `docs/deployment-scripts/edr-exclusions/{crowdstrike,defender,sentinelone}.md`
- New: `docs/deployment-scripts/sysvol-audit.ps1`
- Update: `SECURITY-ARCHITECTURE.md §7` — add new attacker classes from spec §15
- Update: `README.md` — Phase A.6 section
- Update: `CHANGELOG.md` — final A.6 entry

**Acceptance criteria:**
- A new customer admin can follow `docs/DEPLOYMENT.md` end-to-end without Hawcx hand-holding for the standard ME EC path.
- Every admin command in the doc has been tested in PR-9's verification matrix.

---

## Out-of-band: EV cert procurement (6-8 weeks, START IMMEDIATELY)

Not a PR — a separate workstream the user (Selva / Hawcx ops) initiates.

- [ ] **Pick CA.** Sectigo, DigiCert, GlobalSign. Compare on: EV certificate cost, HSM compatibility (AWS CloudHSM, Azure Key Vault Premium, YubiHSM 2), OIDC-federated CI integration, response time to compromise scenarios.
- [ ] **Pick HSM.** AWS CloudHSM Premium (cloud-native, OIDC-federated, ~$1.4K/mo) is the recommended default. Azure Key Vault Premium is the Microsoft-stack equivalent. YubiHSM 2 is the on-prem option (~$650 hardware, no recurring) but adds physical custody + travel-with-the-key complexity for unattended CI.
- [ ] **Submit identity verification.** EV requires legal-entity verification (D-U-N-S, articles of incorporation, bank confirmation). 2-3 weeks turnaround at the CA.
- [ ] **Set up cloud HSM.** Provision the HSM, configure OIDC federation between GitHub Actions / Azure Pipelines and the HSM's IAM/RBAC, generate the key pair inside the HSM, submit the CSR to the CA.
- [ ] **Receive cert.** CA delivers the EV certificate. Total elapsed: 6-8 weeks.
- [ ] **Document custody.** `docs/SIGNING-KEY-LIFECYCLE.md` (PR-10) gets the actual rotation schedule, M-of-N membership, incident playbook contacts.

---

## Self-review (per writing-plans skill)

**1. Spec coverage check:** Each spec §3 sub-decision maps to a PR. Spec §15 threat-model deltas → PR-2 (self-integrity), PR-3 (kill-switch), PR-4 (port HMAC), PR-5 (FUS monitor), PR-6 (heartbeat + regkey caps). Spec §7 lifecycle → PR-7 (WiX). Spec §8 supervision → PR-7 (Scheduled Task) + PR-2 (Event Log). Spec §13 fleet observability → PR-6 (heartbeat). Spec §14 supply chain → PR-8 (build pipeline) + PR-10 (docs). Spec §16 verification → PR-9.

Gap from spec not reflected in plan: **§14.5 Hawcx-side artifact repository** (`releases.hawcx.com/agent/v<VERSION>/...`). Not a code change; it's an infra task tied to PR-8's release pipeline. Folded into PR-8's "publish artifacts" step rather than its own PR.

**2. Placeholder scan:** No "TBD" / "fill in details" lurking. Each PR has explicit Files + Acceptance criteria. PR-1 has the most-detailed step-by-step; PRs 2-10 are scoped at section level because the project is a 10-week endeavor and over-detailing weeks 4-10 in advance is the wrong cost-benefit (specs change once you start building).

**3. Type consistency:** PR-1's `schema_version: u32` matches PR-7's WiX detection-rule expectation (registry `REG_SZ "1.0.0"` for the MSI version is a separate string). `DeviceRecord::SUPPORTED_SCHEMA_VERSION` constant referenced consistently in PR-1's tests.

**4. Scope check:** Ten PRs, each independently mergeable. PR-1 and PR-7-onwards are decomposed where they're large. Plan size matches a 10-week project with a 6-8 week external-dep critical path.

---

## Execution handoff

**Plan complete and saved to `docs/superpowers/plans/2026-05-05-phase-a6-mdm-deployment.md`.** Two execution options:

**1. Subagent-Driven (recommended)** — fresh subagent per PR. PR-1 is fully detailed (16 steps); PRs 2-10 are scoped at section level and the per-PR plan gets refined when that PR is the next one to ship.

**2. Inline Execution** — execute PRs sequentially in this session using `superpowers:executing-plans`. Recommend NOT this path for A.6 — the project's external dependency (EV cert) makes "execute end-to-end now" infeasible.

Recommended path for the user: ship PR-1 immediately (it's foundation and unblocks everything else); kick off EV cert procurement in parallel; do PR-2 through PR-6 over the following 4 weeks; PR-7 onwards once the cert is in hand.
