# Changelog

_Author: Selva Kumaraswamy, CTO_

All notable changes to the Hawcx Desktop Agent are recorded here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project predates a tagged release so entries are grouped by phase and merge-PR instead of semver.

> **Maintenance rule:** every push to `main` (or to a feature branch heading for `main`) MUST update this file. See [CLAUDE.md → Documentation discipline](CLAUDE.md). New work goes under `[Unreleased]`; on merge, rename it to a dated phase heading.

---

## [Unreleased]

### Added
- **CI gap surfaced (TDD retrofit PR-4 review): `agent-ci.yml` does NOT run the installer-crate tests.** The `rust` job has `working-directory: agent/src-tauri` and runs `cargo test --all-targets` only from that crate. Because `agent/installer/firstrun/` and `agent/installer/purge-helper/` are standalone crates (NOT workspace members), neither PR-32's 14 firstrun tests nor PR-4's 13 purge-helper tests are executed by CI today — the "CI green" signal on those PRs only verifies src-tauri's 97 pre-existing tests. The tests ARE valuable when run locally (`cargo test` in the crate dir), and the TDD retrofit thread's PR-1 (`feat/a6-coverage-tooling` branch — committed locally, blocked on PAT `workflow` scope refresh) DOES add per-crate `cargo llvm-cov` invocations that close this gap. Until PR-1 lands, the 27 installer-crate tests are unenforced in CI. Surface this as a known limitation rather than silently relying on the misleading "CI green" signal.
- **purge-helper unit tests + `rotate_log_entries` extraction (TDD retrofit PR-4).** Brings `agent/installer/purge-helper/` from **0 tests → 13 tests** following the same pattern as PR-3 (#32 firstrun retrofit) one crate over. The rotation logic was inlined inside `append_audit_log` identically to firstrun's pre-PR-3 state; this PR extracts a sibling `rotate_log_entries(existing, new_line, retain) -> String` helper into purge-helper's `main.rs` (own copy — each crate stays independently signable/auditable rather than depending on a shared rotation crate). Strict TDD ordering on the new helper: tests written first, watched compile fail, extracted logic, tests turned green. Tests cover: (a) rotation invariants across small caps + `PURGE_LOG_RETAIN`; (b) the same `retain=0` infinite-loop guard PR-3 added (clamped to 1 unconditionally); (c) all three `PurgeOutcome` variants (`Success`, `PartialSuccess(Vec<String>)` with both populated and empty error lists, `IntegrityFailed(String)`) via `format_outcome`; (d) the `Hawcx/agent/purge.log` 3-segment suffix on `audit_log_path`; (e) the auto-derived `PurgeOutcome` Debug shape so `main()`'s eprintln on log-write failure remains greppable. Coverage delta: 0 % → ~30 % line coverage on the purge-helper crate (slightly higher than firstrun's ~25 % because purge-helper has a smaller Windows-FFI surface relative to its pure logic). Windows FFI paths (`RegDeleteTreeW`, `RegDeleteValueW`) remain integration-only at unit level. `append_audit_log` is byte-equivalent across the extraction (verified against PR-3's reference implementation).
- **firstrun helper unit tests + `rotate_log_entries` extraction (TDD retrofit PR-3).** Brings `agent/installer/firstrun/` from **0 tests → 14 tests** without touching the Windows FFI surface. Strict TDD on the rotation logic: wrote 6 failing tests for a new pure `rotate_log_entries(existing, new_line, retain) -> String` helper that didn't exist yet — `cargo test` reported `error[E0425]: cannot find function 'rotate_log_entries'` 6×; then extracted the inlined truncate-to-last-N block from `append_audit_log` into the helper, all 6 turned green. Tests-after with red-green discipline for the other pure helpers: 5 tests covering each `BootstrapOutcome` variant in `format_outcome` (locks in the exact strings IT operators grep in firstrun.log: `success` / `skipped:already-bootstrapped` / `skipped:autostart-disabled` / `integrity-failed: <reason>` / `failed: <reason>`); 1 test for `audit_log_path` asserting the 3-segment suffix `Hawcx/agent/firstrun.log` is correct regardless of `dirs::data_local_dir()`'s root; 1 test for `BootstrapOutcome`'s auto-derived Debug shape so `run()`'s `eprintln!("...outcome was {outcome:?}...")` stays greppable for variant names; 1 test guarding against `retain=0` (which would have infinite-looped because `usize >= 0` is always true — `rotate_log_entries` now `debug_assert!`s and clamps to 1). Coverage delta: 0 % → ~25 % line coverage on the firstrun crate; the Windows FFI paths (registry, process spawn) remain integration-only and untested at unit level, which is consistent with the project's "mocking the Win32 surface is more code than it saves" posture. No public surface change — `append_audit_log` is byte-equivalent across the extraction.
- **Task Scheduler XML regression test + PT30S → PT1M fix (TDD retrofit PR-2).** New integration test at `agent/src-tauri/tests/wix_task_xml.rs` (4 test functions) parses the shipped `agent/installer/wix/Hawcx-DesktopAgent.xml` and asserts: (1) `RestartOnFailure/Interval >= PT1M` — the Task Scheduler 1.4 schema rejects shorter values with "incorrectly formatted or out of range", which is what bit us during the PR-7c install smoke and forced an MSI rollback; (2) `Count * Interval <= 3600s` — final retry must land inside spec §8.1's 1-hour budget, with `Count` read DYNAMICALLY from the XML so a future bump to Count=4+ doesn't silently leave the upper-bound check frozen against the old assumption; (3) `Count > 0` — guards against a 0-retry config that would silently disable the recovery path; (4) the single-unit `PT<n>{S,M,H}` duration parser handles the shapes the shipped XML uses (combined-unit forms like `PT1M30S` are intentionally rejected with an actionable error pointing at the parser source — lift it if you need them). The XML on disk had `PT30S` — the PR-7c /code-review accepted that value thinking it satisfied spec §8.1's "30s delay," but conflated the EventTrigger's own `<Delay>PT30S</Delay>` (which IS allowed) with the RestartOnFailure Interval (which is NOT). Strict TDD discipline: wrote the failing test against the broken XML state on `main`, watched it FAIL with the right reason (`PT30S (30s) but Task Scheduler's XML schema rejects values shorter than PT1M`), applied the minimal fix `PT30S → PT1M`, watched it PASS. The integration test lives in `agent/src-tauri/tests/` so the existing CI rust job picks it up via `cargo test --all-targets` — no new CI surface needed. Comment block in the XML expanded to call out the regression-test path so a future "fix" that lowers Interval again gets caught at `cargo test` time, not `msiexec /i` time. **Corrects the PR-7c bullet below**: that entry described the Interval as "30 second interval" (PT30S) — the XML on disk after this PR is `PT1M`. The PR-7c text is preserved as-was because changelog history is append-only; this entry is the canonical record of the corrected value.
- **Force-purge custom action (Phase A.6 PR-7d).** New standalone Cargo crate `agent/installer/purge-helper/` produces `hawcx-agent-purge-helper.exe` (~141 KB after LTO+strip), the per-user state wipe helper that fires after a forced uninstall. New `agent/installer/wix/install-purge-tombstone.ps1` is the deferred-CustomAction script that copies the helper from `INSTALLFOLDER` to `%ProgramData%\Hawcx\purge\` (a survival path the MSI uninstall doesn't manage) and writes a new Active Setup entry at `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{8E3D9F1A-2C7B-4F8E-A5D2-6B4C1E8F2A50}` (separate ComponentID GUID from the firstrun's `{4F8B5A2D-...}` so they coexist) pointing at the surviving helper. `Hawcx.wxs` adds: `PurgeHelperExe` + `PurgeTombstoneScript` Components shipping the new files; `HAWCX_PURGE_USER_STATE` Property declared with `Secure="yes"`; `WritePurgeTombstone` deferred CustomAction (type 3106) sequenced before RemoveFiles, conditioned `REMOVE="ALL" AND HAWCX_PURGE_USER_STATE="1" AND NOT UPGRADINGPRODUCTCODE`. Build orchestrator (`build.ps1`) gains a third `cargo build --release` step (purge-helper) plus two new preprocessor variables (`PurgeHelperExePath`, `InstallPurgeTombstoneScriptPath`). Helper logic per spec §7.3: wipes `HKCU\SOFTWARE\Hawcx\Agent` (FirstRunMs + FirstRunVersion + future per-user state), `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HawcxAgent`, `%APPDATA%\Hawcx\agent\` (DPAPI records + settings.json + port.json + certs), `%LOCALAPPDATA%\Hawcx\agent\` (logs + heartbeat). KeyCredentialManager credentials are intentionally left intact — no admin API to enumerate-and-delete them from a SYSTEM context. Audit log line written to `%LOCALAPPDATA%\Hawcx\agent\purge.log` BEFORE the directory wipe (atomic temp+rename) so an auditor inspecting machines post-uninstall sees one entry per user per purge round. Active Setup's HKLM-vs-HKCU Version comparison makes the helper fire exactly once per user; subsequent runs are no-ops because the deletions are idempotent. Caveat documented in README: don't reinstall before all users have logged in to consume the tombstone — concurrent firstrun + purge on the same logon can race. Force-purge unlocks spec §7.3's fleet-wide cleanup path that the prior PR-7a/b/c left as the spec's last unfilled requirement. Build-verified end to end (MSI compiles, structural inspection confirms `WritePurgeTombstone` + Property + sequence + 3 new Files); runtime smoke deferred to PR-9 verification matrix because UAC handshake remains broken in this session.
- **Scheduled Task supervisor + Defender Firewall exception (Phase A.6 PR-7c).** New `agent/installer/wix/Hawcx-DesktopAgent.xml` ships the Task Scheduler 1.4 task definition; new `agent/installer/wix/install-task.ps1` is a 60-line PowerShell wrapper invoked by a deferred WiX CustomAction that substitutes `__INSTALL_FOLDER__` (the placeholder MSI properties don't reach via `schtasks /Create /XML`) and imports the task via UTF-16 temp file. `Hawcx.wxs` adds: a `TaskXmlFile` Component shipping the XML, an `InstallTaskScript` Component shipping the wrapper, a `FirewallRule` Component using `fw:FirewallException` with explicit `RemoteAddress=127.0.0.1` (loopback only — the rule matches the agent's bind scope exactly), and `InstallScheduledTask` / `UninstallScheduledTask` deferred CustomActions sequenced after `InstallFiles` / before `RemoveFiles` respectively. The uninstall CA is conditioned `REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE` so a `MajorUpgrade Schedule="afterInstallExecute"` doesn't delete the task the new install just registered. Build orchestrator (`build.ps1`) updated with two new `-d` preprocessor variables (`TaskXmlPath`, `InstallTaskScriptPath`) plus `-ext WixToolset.Firewall.wixext -ext WixToolset.Util.wixext`. Per spec §4.4 + §8.1: task triggers are (1) Logon (any interactive user) and (2) EventTrigger subscribed to Application log entries from source `Hawcx Desktop Agent` with EventID 1000 (the panic-canary the in-process supervisor emits on respawn); RestartOnFailure 3 retries / 30 second interval (3 retries within 90 seconds, well within spec's "1 hour" window); principal INTERACTIVE (S-1-5-4); MultipleInstancesPolicy=IgnoreNew so the task doesn't double-spawn the agent when both Logon and EventTrigger fire close together. Force-purge custom action (`HAWCX_PURGE_USER_STATE=1`) deferred to a follow-up PR-7d — the spec design requires a tombstone Active Setup entry that survives MSI uninstall plus a per-user purge helper, which is genuinely larger than a single sub-PR. Build-verified end to end (MSI compiles clean, structural inspection of CustomAction + Registry tables matches the .wxs); `install-task.ps1` substitution logic offline-verified (placeholder fully replaced, UTF-16 LE BOM correct); runtime install/uninstall smoke deferred to PR-9 verification matrix because UAC handshake didn't reach the user during this session.
- **Active Setup + per-user firstrun helper (Phase A.6 PR-7b).** New `agent/installer/firstrun/` Cargo crate (~140 KB after LTO+strip) builds `hawcx-agent-firstrun.exe`, a tiny standalone Windows binary the MSI now drops next to the main agent. `Hawcx.wxs` registers an Active Setup component at `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{HAWCX-AGENT-GUID}` with `Version=1,0,0,0` (note the COMMA separators per spec §5.1 — dots silently disable Active Setup's version comparison and are the #1 footgun) and StubPath pointing at the helper. On first interactive logon after install, Windows runs the helper once per Windows user. The helper: (1) runs an Authenticode self-integrity stub (PR-8 will wire the real cert + thumbprint); (2) reads `HKLM\...\DisableAutostart` policy + `InstalledVersion`; (3) writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\HawcxAgent` pointing at the main agent unless DisableAutostart=1; (4) stamps `HKCU\SOFTWARE\Hawcx\Agent\{FirstRunMs, FirstRunVersion}` for idempotence; (5) spawns the main agent via `CreateProcessW` with `CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS` so the agent survives the helper's exit; (6) appends one line to `%LOCALAPPDATA%\Hawcx\agent\firstrun.log` (last 50 entries retained, rotates via truncate-and-rewrite). Idempotent — re-invocations after `FirstRunMs` is set are no-ops recorded as `skipped:already-bootstrapped` in the audit log. Build orchestrator (`build.ps1`) now runs `cargo build --release` for both `agent/src-tauri` and `agent/installer/firstrun`, then passes both binary paths to `wix build` via `-d AgentExePath=...` and `-d FirstrunExePath=...`. Smoke test on this Windows 11 box (14/14 checks): install populates HKLM Active Setup entry with StubPath correctly resolved to `C:\Program Files\Hawcx\Desktop Agent\hawcx-agent-firstrun.exe`; manual firstrun invocation produces correct HKCU writes + spawns main agent + writes audit log; second invocation is idempotent; uninstall removes Program Files + HKLM keys + Active Setup entry while preserving HKCU per spec §7.3.
- **Bare WiX v6 MSI installer (Phase A.6 PR-7a).** New `agent/installer/wix/Hawcx.wxs` + `agent/installer/build.ps1`. The MSI installs `hawcx-desktop-agent.exe` to `%ProgramFiles%\Hawcx\Desktop Agent\` and writes `HKLM\SOFTWARE\Hawcx\Agent\{BaseUrl, ConfigId, DashboardEnabled, InstalledVersion}` from the corresponding MSI properties (`HAWCX_BASE_URL`, `HAWCX_CONFIG_ID`, `HAWCX_AGENT_DASHBOARD_ENABLED`, derived from `$(var.ProductVersion)`). LaunchConditions enforce Windows 10 1903+ via a `RegistrySearch` against `SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuildNumber` with the comparison `WINDOWSBUILD >= 18362` — note the unquoted integer literal: a quoted `"18362"` would silently switch MSI to lexicographic string compare and let Windows 7 / 8.1 (builds `7601` / `9600`) sneak past because `'7' > '1'` and `'9' > '1'`. Plus `Privileged` for admin context. `MajorUpgrade AllowDowngrades="no"` blocks downgrades; `AllowSameVersionUpgrades="yes"` permits repair flows. Embedded CAB (`MediaTemplate EmbedCab="yes"`) so the MSI is a single self-contained blob for ME EC / Intune / GPO distribution. Stable component GUIDs (registry component KeyPath = `InstalledVersion`, exe component KeyPath = the binary itself) match MSI repair semantics. Uninstall removes the install directory + HKLM keys via standard MSI machinery — no custom action needed at this PR's scope. **Out-of-scope for PR-7a:** Active Setup + firstrun helper (PR-7b), Scheduled Task + firewall + force-purge (PR-7c), Authenticode signing + SLSA L3 + SBOM (PR-8). Build via `pwsh agent/installer/build.ps1` after installing WiX v6 (`dotnet tool install --global wix --version 6.0.0`, requires .NET 8 SDK; WiX 7 added an OSMF EULA gate so we pin to v6).
- **Fleet-observability heartbeat + admin-policy registry reads (Phase A.6 PR-6).** New `agent/src-tauri/src/heartbeat.rs` writes `%APPDATA%\Hawcx\agent\heartbeat.json` every 60s — schema_version, agent_version, started_at_ms, uptime_secs, last_hello_age_seconds, tpm_available, tpm_provider, account_count, bind, integrity (tagged enum), restricted. Atomic temp+rename so a polling reader never sees a half-formed file. Same supervisor pattern as `session_monitor` (PR-5) — inner task awaited, panic surfaces as Event ID 1000 + 60s respawn backoff. Designed for ME EC / Intune / SCCM custom inventory queries (templates ship in PR-10's customer-side docs).
- **`agent/src-tauri/src/admin_policy.rs` (new)** — best-effort HKLM registry reads for `MaxPresenceTtlSecs` (REG_DWORD), `HeartbeatEndpoint` (REG_SZ), and `DisableAutostart` (REG_DWORD). All three fail-soft to "no override" so dev / lab boxes (which never run the MSI) keep working without HKLM writes. Read on demand, not cached, so a GPO-pushed policy update applies on the next read without an agent restart.
- **`MaxPresenceTtlSecs` cap wired into `settings::canonicalize`.** When the operator sets `HKLM\SOFTWARE\Hawcx\Agent\MaxPresenceTtlSecs = 60`, the dashboard's "Skip Hello if I just used it" slider gets clamped silently at save time — a user picking 600s sees the value rounded back to 60. Use case: security-conscious operators who want to forbid the 1-hour cache option that the bare dashboard exposes.
- **`Win32_System_Registry` Cargo feature** added to the `windows` crate spec; the new module uses `RegOpenKeyExW` / `RegQueryValueExW` / `RegGetValueW` directly without pulling in a separate `winreg` dep.
- **`IntegrityStatus` now derives `Deserialize`** so the heartbeat payload (which embeds it) round-trips via JSON in tests. Same shape as before — additive trait derive.
- New unit tests: `heartbeat::tests::*` (3) covering JSON round-trip, started_at stability, and restricted-field serialization shape; `admin_policy::tests::reads_fail_soft_on_unprovisioned_box` (1). Total bin-tests: 97 active + 4 ignored (was 93 + 4).

### Code-review fixes (post-A.6 PR-1 through PR-5 retroactive review)
- **`dashboard_forget_account` and `dashboard_set_settings` now refuse in restricted mode.** PR-2 promised every Hello-gated write would refuse with `503 INTEGRITY_FAILED` when `state.is_restricted()`; the HTTP handlers got the guard but the two Tauri IPC commands were missed. Both fire Hello (via wrap-key derive on `load_device_record` for forget; via explicit `verify_user_presence` for settings) and mutate the keystore — exactly the contract the integrity gate is meant to defend. (Score 85 finding from the retroactive review on PR #21.)
- **`session_monitor::spawn_monitor` now wraps `run_loop` in a panic-supervisor** with 60s backoff + Event Log Critical (ID 1000 `AgentPanic`) emit on respawn. Pre-fix, a panic anywhere in `run_loop`'s `unsafe` Windows API blocks would silently kill the FUS-disconnect watchdog forever — defeating the security control PR-5 was specifically meant to add. The supervisor outer-spawn drops its own JoinHandle (acceptable: it's the runtime's process-wide tail), but the inner spawn is awaited so panics surface.
- **`advisories.rs` placeholder pubkey doc-comment rewritten to name `verify_strict` as the load-bearing safety property.** Pre-fix the comment claimed "the Ed25519 verify routine" rejects forged signatures against the all-zeros pubkey — actually a `verify_strict`-specific property, NOT a property of plain `verify`. If a future maintainer "simplified" to `verify`, the placeholder would accept forged advisories — fleet-compromise vector. Comment now explicitly flags the dependency as permanent and warns against the swap.
- **`SECURITY-ARCHITECTURE.md` picker-layer claim corrected.** The doc previously asserted that `list_accounts` refuses records whose `schema_version > SUPPORTED_SCHEMA_VERSION`. The code does no such filter at the picker layer — only the challenge-time gate (in `zka::handle_device_challenge` and `zka_a4::handle_device_challenge`) is a real boundary. Doc now correctly describes the two-layer story: picker propagates the version; challenge-time gate enforces.
- **`SECURITY-ARCHITECTURE.md §7.3` extended** with a paragraph documenting the new FUS / RDP-disconnect protection (the `session_monitor` task and its supervisor). Pre-fix, `session_monitor.rs:24-26` claimed §7.3 documented the new mitigation, but §7.3 had not been updated.
- **`SECURITY-ARCHITECTURE.md §7.4` 4443-hardcoding** now correctly describes the operator-tunable port + `port.json` manifest. The "verify via `netstat -an | findstr 4443`" mitigation argument was strictly false post-PR-#23 (an agent on ephemeral 63031 returns nothing for that grep).
- **`README.md` refreshed** with PR-1 through PR-5 features (port-fallback + `port.json` in the on-disk-layout, self-integrity check + restricted mode + `INTEGRITY_FAILED`, kill-switch advisory, FUS / RDP session monitor, Event Log channel) and a new "Phase A.6 — Enterprise MDM deployment" row in the phase-status table linking to the spec. Caught up the five PRs that violated CLAUDE.md's non-negotiable doc-discipline rule one at a time.
- **Phase A.6 design spec §11.3 updated** with a deviation note explaining that the original HMAC-tagged `port.json` design was dropped in PR-4 because the SDK runs in a browser and has zero `KeyCredentialManager` access — the body is preserved for design-evolution context. Spec / implementation are now consistent.

cargo fmt + clippy --all-targets -D warnings + cargo test --bins all clean. 93 active bin-tests + 4 ignored (unchanged from PR-5 — these fixes are doc + comment + small body changes that don't move test coverage).

### Added
- **Fast User Switching / RDP-disconnect session monitor (Phase A.6 PR-5).** New `agent/src-tauri/src/session_monitor.rs` polls the agent's own session state via `WTSQuerySessionInformationW` every 60s; on detected `WTSActive → WTSDisconnected` transition (FUS away, RDP idle disconnect), eagerly clears `tpm::clear_wrap_cache()` + `biometric::clear_presence_cache()` so the original user reconnecting always re-prompts Hello. Defense-in-depth on top of the existing presence-cache TTL — closes the modest residual-privilege window where a second human at the same keyboard could hit Hello-skipped operations within the cache TTL after FUS. Detached task spawned at startup; never blocks. State-query failures (`Unknown`) don't fire a transition because the previous-state memory is preserved across blips. Polling cadence is intentional (no top-level HWND outside the dashboard webview, so the alternative `WTSRegisterSessionNotification` push-style API doesn't fit the architecture). New unit tests in `session_monitor::tests::*` (6) cover the transition table (Active→Disconnected fires; first-observation, steady-state, and reconnect don't) plus the `WTS_CONNECTSTATE_CLASS` → `SessionState` collapse logic. Total bin-tests: 93 active + 4 ignored (was 87 + 4).

### Added
- **Port-conflict fallback + `port.json` discovery manifest (Phase A.6 PR-4).** New `agent/src-tauri/src/port_json.rs` module + `server::bind_with_fallback`. The agent now tries `127.0.0.1:HAWCX_AGENT_PORT` (default 4443) first; on `AddrInUse`, it binds ephemeral `127.0.0.1:0` and lets the OS pick a free port. Always loopback. The chosen port + agent PID + agent TLS cert SHA-256 fingerprint + Unix-millis timestamp land in `%APPDATA%\Hawcx\agent\port.json` as a discovery manifest, written atomically via temp+rename.
- **Spec deviation called out in `port_json.rs` module comment**: the original spec §11.3 had an HMAC tag derived from a `KeyCredentialManager`-stored secret. That design is broken — the SDK runs in a browser and has zero access to KeyCredentialManager, so the SDK could never compute the HMAC even if it wanted to. Drop the `tag` field; real authentication is the agent's pinned TLS cert (the per-machine identity the SDK validates at TLS handshake time). The `cert_sha256_hex` field in the manifest is a sanity check, not a secret. Verified end-to-end on a Windows lab box: occupy 4443, start agent, observe ephemeral port 63031 chosen + manifest written + fallback path logged.
- New unit tests in `port_json::tests::*` (3): `cert_sha256_is_stable_for_identical_input`, `cert_sha256_differs_for_different_certs`, `manifest_round_trips_via_json`. Total bin-tests: 87 active + 4 ignored (was 84 + 4).

### Added
- **Kill-switch advisory channel (Phase A.6 PR-3).** New `agent/src-tauri/src/advisories.rs` module fetches `<base_url>/.well-known/hawcx/advisories.json` on startup (best-effort, 5s timeout, detached task — never blocks startup). Wire shape is a DSSE-style envelope: `{ envelope_version, payload_b64, signature_b64 }` where the signature is Ed25519 over the *decoded* payload bytes. Verification happens before JSON-parsing the payload, so a tampered file fails the signature check before any parser sees it. On a deny-list match for the running version, agent calls `set_restricted(true)`, emits Event ID 3000 `AdvisoryDenied` (Critical), and Hello-gated handlers refuse with `503 INTEGRITY_FAILED` until the next install. Independent of EV cert revocation — minutes-to-hours instead of days. `Advisory::DenyVersion` is the only variant in PR-3 (exact-version match by string equality); the tagged-enum design accommodates future variants like `deny_publisher_thumbprint` without breaking forward-compat.
- **PR-3 ships a placeholder ops public key** (32 bytes of zeros — cannot verify any real signature, so the channel is functionally disabled until PR-8 wires the actual ops key alongside EV cert procurement). Trust anchor is a `Vec<VerifyingKey>` so PR-8 can ship key rotation (overlap window with both old + new keys trusted, then drop the old).
- **Dashboard "restricted mode" banner** on the Status tab. `/v1/health.restricted` flag drives visibility; banner copy varies by `integrity.status` (tampered → "reinstall to recover", unsigned → "install the official signed build", advisory match → "install the latest agent").
- New unit + integration tests in `advisories::tests::*` (9 total): envelope sign/verify round-trip, signature-fails-with-wrong-key, tampered-payload-fails-signature, empty-trust-anchor, version match (exact + miss + empty list), URL builder, wiremock-backed 404 + 200-with-match. Total bin-tests: 84 active + 4 ignored (was 75 + 4).

### Added
- **Self-integrity check + Windows Event Log emission (Phase A.6 PR-2).** Two new modules:
  - `agent/src-tauri/src/integrity.rs` — `verify_self()` calls `WinVerifyTrust` against the running binary at startup and returns `IntegrityStatus::{Verified, Unsigned, Tampered}`. Dev builds (`debug_assertions = true`) accept `Unsigned` and continue normally; release builds treat `Unsigned` as restricted-mode-worthy because the official build pipeline always signs. `Tampered` always trips restricted mode regardless of profile.
  - `agent/src-tauri/src/eventlog.rs` — emits structured events to the `Application` Event Log channel under source name `Hawcx Desktop Agent`. Eight event IDs defined per spec §13.1: 1000 panic, 1001 started, 1002 shutdown, 2000 hello refused, 2001 run-key tampered, 2002 config_id changed, 3000 advisory denied, 3001 integrity failed. Best-effort emission — every call mirrors to `tracing` so the agent.log file appender stays the dev-side source of truth, and the Event Log call never blocks startup or hot paths. PR-2 emits 1001 (started) + 3001 (integrity failed) only; later PRs hook the rest.
- **Restricted mode plumbing.** `AppState` gains `integrity: Arc<IntegrityStatus>` + `restricted_mode: Arc<AtomicBool>`. Hello-gated handlers (`setup`, `challenge`, `enroll`, `authenticate`, `uak::create_handler`, `uak::derive_handler`, `uak::delete_handler`) call `error::guard_restricted_mode(&state)?` at the top so a tampered or kill-switch-denied agent never reaches a Hello prompt or a TPM op. `/v1/health` keeps working in restricted mode and surfaces the new `integrity` + `restricted` fields so ops can see what happened.
- **New `AgentError::Restricted` variant** mapping to `503 SERVICE_UNAVAILABLE` with code `INTEGRITY_FAILED`. The SDK can pattern-match on the code to surface a "Hawcx Agent in restricted mode — check Event Log" banner without conflating with `HELLO_DECLINED` or `IDP_REJECTED`.
- New unit tests: `integrity::tests::*` (3), `eventlog::tests::*` (2), `setup::challenge_handler_refuses_when_restricted_mode_set` (1). Total bin-tests: 75 active + 4 ignored (was 69 + 4).

### Added
- **`DeviceRecord::schema_version` for upgrade safety (Phase A.6 PR-1).** Pre-A.6 records had no version field — a future v2.0 agent reading a v1.x record couldn't tell. Added the field now (additive, `#[serde(default)]` so existing on-disk records parse cleanly as version 1) so future agents have something to switch on. Mirrored on `DeviceRecordMeta` (the plaintext sidecar) and `AccountSummary` (the picker-facing API type) so the `list_accounts` path can refuse to surface forward-incompat records without firing Hello to read the encrypted blob. `zka::handle_device_challenge` and `zka_a4::handle_device_challenge` both refuse records with `schema_version > DeviceRecord::SUPPORTED_SCHEMA_VERSION = 1`, returning `UakLost` so the SDK falls into the existing re-enrollment path. Three new unit tests: `device_record_pre_schema_version_field_parses_as_v1`, `device_record_explicit_schema_version_round_trip`, `handle_device_challenge_refuses_record_with_future_schema_version`. Total bin-tests: 69 active + 4 ignored (was 66 + 4).

### Changed
- **Atomic settings write.** `settings::save()` now writes to `settings.json.tmp` then `fs::rename`s onto the canonical path so a crash mid-write either keeps the old file intact OR commits the new one whole. Pre-cleanup the direct `fs::write` could leave a truncated file on a crash, silently demoting the operator's TTL/scope back to defaults at next boot.
- **`dashboard_set_settings` IPC arg shape flattened** to `(presence_ttl_secs, presence_scope)` parameters. Was wrapped in a `SetSettingsArgs` struct that required JS to send `{ args: { ... } }` — inconsistent with `dashboard_forget_account`'s flat `{ configId, email }` shape, and any future rename of the wrapper parameter would silently break the IPC. JS callers updated to send `{ presenceTtlSecs, presenceScope }` (Tauri 2 maps camelCase JS keys to snake_case Rust params).
- **Form-submit idle-minutes validation parity.** The `change` handler validated `1..=60` but the form-submit path only checked `Number.isFinite`, so a user typing 999 in the idle field and clicking Save would write the bad value to localStorage; `getIdleMinutes()` would then mask it back to the default on read, leaving the persisted value silently disagreeing with what the form shows. Submit handler now applies the same `1..=60` check and surfaces "Idle minutes must be 1–60" if violated.

- **Bumped tauri 2.10.3 → 2.11.0** via `cargo update -p tauri` to drop the vulnerable transitive `rand 0.7.3` chain (Dependabot GHSA-cq8v-f236-94qc — "Rand is unsound with a custom logger using rand::rng"; vuln range `>= 0.7.0, < 0.8.6`). The `tauri = "2"` selector in `Cargo.toml` already permitted the bump — no manifest edit needed; lockfile only. Side effect: also dropped the `kuchikiki / selectors / phf 0.8.x / rand_chacha 0.2.x / getrandom 0.1.x / rand_hc / rand_pcg / servo_arc / string_cache 0.7` legacy chain along with co-bumping `tauri-build` 2.6.0, `tauri-runtime` 2.11.0, `tauri-runtime-wry` 2.11.0, `wry` 0.55.1, `tao` 0.35.2, `tray-icon` 0.23.1.
- **Decoupled Hello-fire observability from the presence-cache gate** in `biometric.rs`. Pre-cleanup, both `note_presence_for` (the recording call from implicit Hellos via `TpmKeyStore` wrap-key derivation) and `last_presence_seconds` (the read call from `/v1/health` and the dashboard Status check) early-returned when `caching_active` was false (TTL=0 or scope=Disabled). The result was that a user picking "Off" in Settings would see Status check II read "Awaiting first reading…" forever, even right after a successful Hello. Fixed: `note_presence_for` now records timestamps unconditionally (it's pure observability per commit `f3645d8`), and the consult path (`verify_user_presence_inner` via `cache_key() == None`) is the only place that honors the cache-off invariant.
- **Stale 60s / 5-min hardcoded references in code comments and CLAUDE.md refreshed.** `main.rs::open_dashboard` doc now says "configured presence TTL (default 60s, see settings.rs)" with a `(under PerAccount scope; Universal scope collapses both keys)` qualifier on the cross-key claim; `install_dashboard_idle_watchdog` comment rewritten so the 10-min Rust backstop is correctly framed as covering the default JS 5 min AND clamping unbounded user idle picks (no longer claims "JS primary"). `CLAUDE.md` "Presence cache" section title bumped from "60-second TTL, per-account scoping" → "configurable TTL + scope (default 60s, per-account)"; the "Future configurability (not yet implemented)" subsection deleted (the future is now); replaced with a "How to change them" pointer to the dashboard's Settings tab.
- **`refreshAccounts` error-row colspan** corrected from `colspan="6"` to `colspan="5"` — the Phase column was dropped in PR #16's redesign so the load-failure row was overflowing the table. Belt-and-suspenders on the post-#16 review's cosmetic finding.

### Documentation
- CHANGELOG roll-forward per the post-merge convention. PRs #15 + #16 work moved out of `[Unreleased]` into dated phase headings (`Phase A.5 — Hello-gated dashboard window — 2026-05-04`, `Phase A.5.1 — dashboard productionization + Settings tab — 2026-05-05`).
- **`docs/PDF-BUILD.md` (new)** — runbook for the v1 PDF generation process (Edge headless + inline-SVG mermaid). Embeds the canonical `build.mjs` source, the print-quality CSS template, the Edge headless invocation with flag-by-flag rationale, troubleshooting (locked output, mermaid render timing, font fallback), knobs (page size, theme, fonts), and the comparison vs the npx `mermaid-cli` + `md-to-pdf` alternative. Authored after the comparative test that produced both flavors of `docs/TECHNICAL-DESIGN.pdf` showed the v1 vector output is the right default for customer-shareable artifacts.
- **Author tag added across all 20 docs** — every `.md` file in the repo now carries `Author: Selva Kumaraswamy, CTO`. Insertion pattern matches each file's existing metadata convention: new metadata-table row in `TECHNICAL-DESIGN.md`, new `author:` field in YAML frontmatter (`demo-app/DESIGN.md`, the try-to-break-it plan), new `**Author:**` line in bold metadata blocks (`SECURITY-ARCHITECTURE.md`, the POC spec, the design specs), and a new `_Author: Selva Kumaraswamy, CTO_` line right under the H1 for the remaining 13 plain-title docs (README, CLAUDE, CHANGELOG, ARCHITECTURE, DEMO, POSITIONING-CLAIMS, design-tokens, docs/README, Hawcx_v1, NativeWebCrypto, the three superpowers plans). Special cases: the A.4 design spec already had `**Author:** brainstormed with Claude on 2026-05-02` — that line was renamed to `**Drafted via:**` to preserve provenance and the canonical `**Author:**` was added above it; `NativeWebCrypto-Final.md` had no H1 at all, so a title (`# NativeWebCrypto — Final UAK Lifecycle`) was added along with the author line.

---

## Phase A.5.1 — dashboard productionization + Settings tab — 2026-05-05

PR #16 merge content (rolled out of `[Unreleased]` per the doc-discipline rule). Customer-friendly redesign of the dashboard, runtime-configurable presence cache and idle auto-lock via a new Settings tab, and the prevent-exit fix that keeps the tray alive when the dashboard window closes.

### Added
- **Customer-friendly dashboard redesign + new Settings tab.** Wholesale visual rewrite of the dashboard (`agent/ui/dashboard/{index.html,dashboard.css,dashboard.js}`) using the canonical demo-app `DESIGN.md` tokens — dark-first surface scale (`bg-page`/`bg-chrome`/`bg-surface`/`bg-raised`), brand-blue (`#147FFD`) accents with `--hawcx-blue-600` for primary CTAs (white-on-blue clears AA body), Radio Canada Big for display headings, Geist for body, Geist Mono for data, Michroma for the wordmark lockup, hairline-only depth (no shadows), and the canonical 480px aurora glow as the one decorative flourish. Brand mark uses the actual `logo-blue-32.png` (copied to `agent/ui/dashboard/`) instead of a generic Unicode hexagon. The agent's surface and the demo's surface now read as one product. Tab structure restructured 4 → 5: Status / Accounts / Activity / **Settings (new)** / **Engineering** (debug content moved here — claim blockquote, algorithm constants strip, diagnostics bundle, "Try to break it" probes). Customer-facing tabs (Status / Accounts / Activity) now lead with plain-English `<h1>` + lead paragraph instead of jumping into status pills.
- **Runtime-configurable Hello presence cache.** New `agent/src-tauri/src/settings.rs` module persists agent settings to `%APPDATA%\Hawcx\agent\settings.json`. Two operator-tunable knobs surfaced in the Settings tab:
  - **Hello presence TTL** — 0 / 30s / 1m (default) / 2m / 5m / 10m. Was previously a hardcoded `const PRESENCE_TTL = Duration::from_secs(60)`; now `biometric::presence_ttl()` reads from settings on every call. `0` is equivalent to `presence_scope = Disabled`.
  - **Presence scope** — `per-account` (default), `universal` (one Hello satisfies all accounts on this Windows user), `disabled` (no caching). Replaces the always-per-account behavior with three explicit modes; `cache_key()` returns `Option<String>` and skips read/write when caching is off.
  - Both saves clear the presence + wrap-key caches, so a tightening (e.g. TTL drop from 5m to 30s) takes effect immediately rather than letting an old entry coast.
  - Two new Tauri commands: `dashboard_get_settings`, `dashboard_set_settings` (both `require_dashboard_window`-gated).
- **Idle auto-lock minutes is now user-configurable.** Selectable 1 / 5 (default) / 10 / 15 / 30 minutes. Persists to dashboard `localStorage` (purely client-side; server-side timer is still the 10-min Rust blur watchdog). Was previously a hardcoded `IDLE_TIMEOUT_SECS = 5 * 60`.
- New `settings.rs` unit tests: `defaults_match_pre_settings_constants`, `caching_active_is_false_when_either_knob_disables`, `canonicalize_rejects_ttl_above_one_hour`, `missing_field_falls_back_to_default_via_serde_default`. Total bin-test count: 70 (was 66).

### Changed
- Diagnostics bundle now includes the configured `presence_cache_ttl_secs` and `presence_cache_scope` so support tickets reflect operator-tuned values, and the `last_hello_age_seconds: (no Hello within last Ns presence TTL)` line uses the configured TTL rather than the hardcoded "60s" string.
- Status panel copy rewritten in plain English: "READY" / "VERIFIED" / "BOUND" → "Unlocked" / "Verified" / "Bound" with full sentences explaining what each precondition proves. Engineering-grade copy (algorithm constants, attacker probes, claim blockquote with `§1` cite) lives on the new Engineering tab — customer screen now leads with "Everything is working." instead of `cite{SECURITY-ARCHITECTURE.md §1}`.

### Fixed
- **Closing the dashboard window no longer kills the agent.** PR #15 introduced the dashboard window without overriding Tauri's default "exit when last window closes" behavior — closing the dashboard fired `RunEvent::ExitRequested` and shut down the tray + localhost server. Now the run-loop calls `api.prevent_exit()` for window-cascade exits (no `code` set), keeping the tray alive. Explicit shutdown via the tray's `Quit` menu item still works because `app.exit(0)` sets a non-`None` code that bypasses the guard.

### Code-review fixes (post-PR-#16 self-review)
- **`dashboard_set_settings` now re-gates Hello.** The `dashboard.rs` module-level comment promises every write command re-gates per call (either through `verify_user_presence_for` or store-level Hello via wrap-key derivation). The new settings write didn't naturally hit either path because it just persists JSON and clears caches. Added an explicit `biometric::verify_user_presence("Change Hawcx Agent settings")` at the top of the handler so the auth model the comment describes actually holds for the new IPC. The presence cache typically covers immediate post-open writes (open-time Hello); on a stale dashboard this fires one explicit prompt before the operator can tighten or weaken the cache.
- **Module comment refreshed** to (a) acknowledge that the "60s TTL" mention is now the default of an operator-configurable knob and (b) call out that `dashboard_set_settings` re-gates explicitly because it doesn't naturally hit the keystore.
- **`refreshAccounts` error-row colspan** corrected from `colspan="6"` to `colspan="5"` — the Phase column was dropped in this PR's redesign so the load-failure path was overflowing the table.
- **README.md** "Hello-gated dashboard window" subsection refreshed: was still claiming five tabs (Status / Accounts / Activity / Settings / Engineering) and a hardcoded `5-min JS timer` for idle auto-lock; updated to the merged 4-tab structure (Status absorbs Accounts) and the 1–30 min user-configurable idle. Preconditions ASCII art's `(60s TTL)` annotation now reads `(configurable TTL — default 60s)`.

### Merged via
- PR #16 (`6b17ad4`)

---

## Phase A.5 — Hello-gated dashboard window — 2026-05-04

PR #15 merge content (rolled out of `[Unreleased]` per the doc-discipline rule). Introduces the Hello-gated dashboard window behind a feature flag, with two-layer IPC auth, idle auto-lock, an additive `tpm_key_handle_name` schema field, and 11 new Tauri commands. Adds an implicit-Hello presence-cache update so `/v1/health::last_hello_age_seconds` reflects all Hello fires, plus tray entries for opening the log file and copying a redacted diagnostics bundle to the clipboard.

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

### Documentation
- **Truthfulness pass on the SS-bytes claim.** Multiple docs and the `ncrypt::NCryptBackend` trait doc asserted "SS bytes never enter agent memory" / "HKDF runs inside the TPM via NCryptKeyDerivation(KDF_HKDF)". That describes the intended profile (`Hawcx_v1_Windows_Agent_Profile.md §3`) but not the running code: the Microsoft Platform Crypto Provider rejects `BCRYPT_KDF_HKDF`'s parameter list (`NTE_INVALID_PARAMETER`) on commodity Win11 boxes, so `ncrypt::real::RealBackend::derive_hkdf` extracts SS via `NCryptDeriveKey(TRUNCATE)`, runs HKDF-SHA256 in the `hkdf` crate, and `Zeroize`s the buffer. The UAK private scalar still never leaves the TPM (the absolute claim); SS does, transiently, in Rust heap (the deviation). New "Known deviation" subsections in `docs/TECHNICAL-DESIGN.md` and `docs/SECURITY-ARCHITECTURE.md` document the gap, the residual posture, and the deferred fix (swap the body of `derive_hkdf` once a Windows / NCrypt build accepts `BCRYPT_KDF_HKDF`). Touched: `docs/TECHNICAL-DESIGN.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY-ARCHITECTURE.md`, `docs/Hawcx_v1_Windows_Agent_Profile.md` (added an implementation-status preamble to §3 without rewriting the spec), `agent/src-tauri/src/ncrypt/mod.rs` (trait doc).
- **Comparison-with-alternatives table corrections in `docs/TECHNICAL-DESIGN.md` §12.** Two rows understated Hawcx's posture relative to FIDO2/WebAuthn:
  - **Phishing resistance** previously read "protocol does not transmit a static credential" — true but incomplete. Hawcx has the same cryptographic origin/domain binding as FIDO2/WebAuthn: the Ed25519 signature covers `Mapp = challenge ‖ domain`, so a signature minted for `attacker.com` cannot satisfy an `id.example.com` challenge.
  - **Server-side compromise resilience** previously credited only the 2-of-2 XOR property. Strengthened to also note that the Ed25519 public key `Pus` is sealed at rest inside `keyset` (AES-GCM-256 under `SK2`), so a static IDP record-store dump yields ciphertext, not `Pus` — a strictly stronger posture than FastPass / WebAuthn, which store the RP-side public key in plaintext.
- **Wire-payload claim corrected across all docs and code comments.** Previously multiple places said the replay tuple "`keyset`, `hindex`, `sk2` … travel over TLS to the IDP on every login." Per the profile (`§6` step 8 + `§7` step 2), `keyset` is uploaded to the IDP **once at registration** and held server-side; on every subsequent login only `hindex` and `sk2` go on the wire and the IDP retrieves the stored `keyset` itself. The local `.meta` cache continues to hold all three for picker rendering — orthogonal to wire behavior. Touched: `docs/TECHNICAL-DESIGN.md` §4.2 + §7, `docs/SECURITY-ARCHITECTURE.md` §6 + §7.2 + §11.5 audit invariant #1, `docs/superpowers/plans/2026-05-02-phase-a3-1-full-byte-exact.md`, `agent/src-tauri/src/dashboard.rs` (`probe_meta_sidecar` explanation string surfaced in the Engineering tab), `agent/src-tauri/src/storage.rs::DeviceRecordMeta`, `agent/src-tauri/src/zka.rs::DeviceRecord`. Also added a nuance to the §7.2 attacker scenario: the local `.meta` cache exposes `Pus` (decryptable from `keyset` + `sk2`) whereas the IDP's at-rest record store does not — server-side `Pus` is sealed inside `keyset` and only unwrapped transiently when a fresh `sk2` arrives.
- **`docs/TECHNICAL-DESIGN.md` (new)** — single customer-shareable technical design document consolidating the architecture, threat model, cryptographic profile, comparison with alternatives (Okta Verify + FastPass + Device Access · native WebAuthn), and honest current-limitations posture into one ~3500-word reference suitable for review by a customer security team. Companion to the deeper internal docs (`ARCHITECTURE.md`, `SECURITY-ARCHITECTURE.md`); these stay as authoritative sources for module-level and threat-model detail.
- **`README.md`** — corrected the "tray-only, no main window" claim (false now that the dashboard window exists behind a flag); added `dashboard.rs` and `agent/ui/dashboard/` to the repo layout; redrew the System Architecture mermaid to include user-facing surfaces (Tray + Dashboard) and the Tauri IPC plane alongside the loopback HTTPS plane; updated the `/v1/health` HTTP-surface row to mention the new `bind` field; rewrote the Hello-gated dashboard subsection to reflect the post-redesign 5-tab layout (Status / Accounts / Activity / Settings / Engineering) and cryptographic-monograph aesthetic.
- **`docs/ARCHITECTURE.md`** — full rewrite. The previous version was ~3 phases stale (described POC / Phase A as "tomorrow", showed the obsolete `KeyStore` / `IdpClient` trait signatures, listed `X-Hawcx-Project-Key` instead of `X-Config-Id`, did not mention `ncrypt/`, `tpm.rs`, `tray_icon.rs`, `dashboard.rs`, `zka.rs`, `zka_a4.rs`, or `settings.rs`). New version: process-model mermaid, full module map, current trait signatures (`KeyStore` with all 9 methods · `IdpClient` · `NCryptBackend`), Phase-A.4 sign-in `sequenceDiagram`, HTTP surface table, IPC surface table for the 11 dashboard commands, error-mapping table including `TpmRequired` + `UakLost`, spec-§ → code map.
- **`docs/SECURITY-ARCHITECTURE.md`** — surgical patches to the §-numbered sections that had drifted: §4 crypto-primitives table gains the canonical **P-256 ECDH (TPM-resident)** row plus an explicit "X25519 = legacy A.3.1" note; §5.1 rewrites the UAK section to describe the A.4 default (NCrypt P-256 with `dwExportPolicy=0`) and the legacy A.3.1 path that older records still verify against; §5.6 corrects "universal across accounts / 5 minutes" to "per-account default / 60s default / operator-configurable via Settings tab" and documents `note_presence_for`; §6 adds `tpm_key_handle_name` to the `.meta` sidecar field list with a "not a secret" note; §7.3 (physical-access threat) now credits PR #15's Hello-gated dashboard as a posture improvement and documents the dual JS/Rust idle-lock; §10 phase-status table fully replaced (was 2-3 phases stale; now includes A.3, A.3.1, A.4, A.5, A.6, the tray UX rounds, the dashboard, the exit-guard fix, the "Try to break it" panel, and the planned-next strategic bets); §11 gains a "Historical — shipped 2026-05-01" header so the design rationale section reads as embodied-in-code rather than future-work.

### Code-review fixes (post-PR-#15 self-review)
- **`%LOCALAPPDATA%` literal in dashboard.js's "Reveal in Explorer" handler not expanded.** New `dashboard_log_dir` IPC command returns the server-resolved directory (parent of `agent_log_path()`); JS calls it instead of passing an env-var-syntax path that `OpenerExt::open_path` can't expand. PR #13's "resolve paths server-side" pattern now applies to the dashboard too.
- **`sdk-wrapper/src/types.ts::AccountSummary` missing `tpm_key_handle_name`.** Added to the TS interface; `dist/types.d.ts` regenerated. Same wire-format / consumer-type drift PR #12 caught for `last_used_at_ms`.
- **`dashboard.js` hardcoded `127.0.0.1:4443` for top-bar bind.** `/v1/health::HealthResponse` gains a `bind: String` field (always loopback, port from `Config::agent_port`); JS reads `h.bind` instead of a literal. Operators on a non-default `HAWCX_AGENT_PORT` now see the right value.
- **Pre-PR-15 A.4 records mis-classified as A.3.1.** `KeyStore::touch_last_used` gains a `tpm_key_handle_name: Option<&str>` parameter; `challenge_handler` passes the wrapped record's value; `TpmKeyStore` opportunistically backfills empty `.meta` sidecars on the next sign-in. Records sign in once after upgrade and the phase pill renders correctly afterward.
- **`dashboard_lock_and_hide` now clears the wrap-key cache.** Previously only cleared the presence cache (60s TTL), leaving the 5-minute `tpm::wrap_cache` entries live. After idle-hide a Forget op could skip its Hello prompt because the wrap key was still cached — full reset now matches `lock_now` and the tray's Lock-now action.
- **Idle blur watchdog re-arms on focus regain + window destroy.** Previous version only handled `Focused(false)`; the comment claimed "Re-arm on any `Focused(true)` event" but no `else` branch existed. Stale 10-min timers were stacking up across blur/focus cycles, periodically nuking the presence cache mid-session. Both `Focused(true)` and `Destroyed` now bump the generation counter, invalidating any pending watchdog task.

### Merged via
- PR #15 (`520de2e`)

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
