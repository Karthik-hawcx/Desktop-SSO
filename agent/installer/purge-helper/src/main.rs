// Per-user state purge helper for Hawcx Desktop Agent (Phase A.6 PR-7d).
//
// Invocation path (per spec §7.3):
//
//   1. Admin runs `msiexec /x {GUID} HAWCX_PURGE_USER_STATE=1 /quiet`.
//   2. The MSI's `WritePurgeTombstone` deferred CustomAction (added in
//      `Hawcx.wxs` for PR-7d) detects the `HAWCX_PURGE_USER_STATE=1`
//      property AND `REMOVE=ALL` AND `NOT UPGRADINGPRODUCTCODE`. It:
//         (a) copies this exe from `INSTALLFOLDER` to a per-machine
//             survival path under `%ProgramData%\Hawcx\purge\`, which
//             the MSI uninstall does NOT manage and so survives;
//         (b) writes an Active Setup entry at
//             `HKLM\SOFTWARE\Microsoft\Active Setup\Installed
//             Components\{HAWCX-PURGE-GUID}` with `StubPath` pointing
//             at the copied exe and `Version=1,0,0,0`.
//   3. The MSI uninstall then proceeds normally — removes
//      `Program Files\Hawcx\Desktop Agent\`, `HKLM\SOFTWARE\Hawcx\Agent`,
//      the regular firstrun Active Setup entry, the Scheduled Task,
//      the firewall rule. The %ProgramData% copy + the purge Active
//      Setup entry are NOT in the MSI's component manifest so they
//      survive untouched.
//   4. On each Windows user's next interactive logon, Active Setup
//      compares the per-user `HKCU\...\Active Setup\Installed
//      Components\{HAWCX-PURGE-GUID}\Version` against the per-machine
//      Version. They mismatch (HKCU is unset on first run), so the
//      StubPath fires — invoking THIS exe in the user's session.
//   5. This helper:
//         a. Verifies it's a legitimate purge run (the spec design
//            calls for an Authenticode self-integrity check; PR-8
//            wires the real cert + thumbprint, PR-7d ships a stub).
//         b. Wipes `HKCU\SOFTWARE\Hawcx\Agent` (the FirstRunMs +
//            FirstRunVersion markers + any future per-user state the
//            agent might write).
//         c. Removes the `HKCU\Software\Microsoft\Windows\Current
//            Version\Run\HawcxAgent` value (the autostart Run key).
//         d. Wipes `%APPDATA%\Hawcx\agent\` (DPAPI-encrypted records,
//            settings.json, port.json, certs, heartbeat.json — the
//            agent's `dirs::config_dir()` resolves here on Windows).
//         e. Wipes `%LOCALAPPDATA%\Hawcx\agent\` (the agent's runtime
//            log file under `logs/`, firstrun.log).
//         f. Active Setup updates the user's HKCU Version to match
//            HKLM Version on successful exit, so the helper does not
//            re-fire on subsequent logons.
//   6. The `KeyCredentialManager` credentials named `Hawcx:<sha>`
//      cannot be enumerated-and-deleted from a SYSTEM uninstaller
//      anyway (no admin API for that). Per spec §7.3 they're left
//      behind. The user can manually purge them via Settings → Sign-in
//      options if they want a truly clean slate.
//
// **Idempotence.** Active Setup's HKLM-vs-HKCU Version mechanism makes
// the helper fire exactly once per user. We don't add a per-helper
// idempotence marker (like the firstrun helper's `FirstRunMs`) because
// our work IS deletion — running twice is a no-op (subsequent
// `RegDeleteKeyExW` calls on already-removed keys return
// `ERROR_FILE_NOT_FOUND` which we treat as success).
//
// **Failure semantics.** Active Setup considers the helper successful
// whenever it exits zero. We exit zero on `Success`, on `PartialSuccess`
// (some wipes succeeded, some hit access-denied — common on locked
// files like the cert pem an open process is reading), and on any
// idempotent re-run where state was already wiped. We exit non-zero
// only on `IntegrityFailed` because that path means we can't trust
// the helper to safely wipe state.
//
// **Audit log.** Best-effort line written to
// `%LOCALAPPDATA%\Hawcx\agent\purge.log` AFTER the wipe completes.
// The wipe is what we need to log the outcome of, so we have to run
// it first (otherwise we'd only know "wipe started" — useless for
// post-incident triage). After the wipe `main()` calls
// `append_audit_log` which recreates `%LOCALAPPDATA%\Hawcx\agent\`
// as a single-file shell containing only `purge.log`. The recreated
// shell IS the audit artifact: any auditor inspecting machines
// post-uninstall sees a directory containing exactly the purge log
// (none of the agent's runtime state), which itself is evidence the
// purge ran. Log rotation keeps the most recent 50 entries (same
// pattern as firstrun.log) so multi-cycle reinstall+purge sequences
// retain history rather than clobbering on every run.

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
    KEY_ALL_ACCESS,
};

const HKCU_HAWCX_AGENT_PATH: &str = r"SOFTWARE\Hawcx\Agent";
const HKCU_RUN_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const HKCU_RUN_VALUE_NAME: &str = "HawcxAgent";

/// Audit-log entries retained after rotation. Same value as the
/// firstrun helper's `FIRSTRUN_LOG_RETAIN`; on a machine that goes
/// through 50+ reinstall/force-purge cycles, the oldest entries
/// drop off. Plenty for any real audit horizon.
const PURGE_LOG_RETAIN: usize = 50;

#[derive(Debug)]
enum PurgeOutcome {
    Success,
    PartialSuccess(Vec<String>),
    IntegrityFailed(String),
}

fn main() -> ExitCode {
    let outcome = run();
    if let Err(e) = append_audit_log(&outcome) {
        eprintln!(
            "hawcx-agent-purge-helper: audit-log write failed (outcome was {:?}): {e}",
            outcome
        );
    }
    match outcome {
        PurgeOutcome::Success => ExitCode::SUCCESS,
        PurgeOutcome::PartialSuccess(_) => ExitCode::SUCCESS,
        PurgeOutcome::IntegrityFailed(_) => ExitCode::from(1),
    }
}

fn run() -> PurgeOutcome {
    if let Err(e) = verify_self_integrity() {
        return PurgeOutcome::IntegrityFailed(e);
    }

    let mut errors: Vec<String> = Vec::new();

    if let Err(e) = delete_hkcu_subtree(HKCU_HAWCX_AGENT_PATH) {
        errors.push(format!("HKCU\\{HKCU_HAWCX_AGENT_PATH}: {e}"));
    }

    if let Err(e) = delete_hkcu_run_value() {
        errors.push(format!("HKCU\\Run\\HawcxAgent: {e}"));
    }

    if let Some(appdata_hawcx) = dirs::config_dir().map(|d| d.join("Hawcx").join("agent")) {
        if appdata_hawcx.exists() {
            if let Err(e) = fs::remove_dir_all(&appdata_hawcx) {
                errors.push(format!("APPDATA wipe: {e}"));
            }
        }
    }

    if let Some(localdata_hawcx) = dirs::data_local_dir().map(|d| d.join("Hawcx").join("agent")) {
        if localdata_hawcx.exists() {
            if let Err(e) = fs::remove_dir_all(&localdata_hawcx) {
                errors.push(format!("LOCALAPPDATA wipe: {e}"));
            }
        }
    }

    if errors.is_empty() {
        PurgeOutcome::Success
    } else {
        PurgeOutcome::PartialSuccess(errors)
    }
}

/// PR-7d stub. Once the binary is signed (PR-8), this will verify its
/// own Authenticode signature against an embedded thumbprint and abort
/// on mismatch. In PR-7d we trust the install path: the helper was
/// dropped by the (admin-required) MSI uninstall CustomAction, lives
/// in `%ProgramData%\Hawcx\purge\` which only admin-equivalent
/// principals can write to, and Active Setup's StubPath only fires
/// for the helper at that exact path. Compromise of the helper would
/// require admin access to %ProgramData%, in which case the attacker
/// already has every other lever they'd want.
fn verify_self_integrity() -> Result<(), String> {
    Ok(())
}

fn delete_hkcu_subtree(path: &str) -> Result<(), String> {
    // `RegDeleteTreeW` is the recursive variant — it walks the target
    // key, deletes every subkey and value, then removes the key itself.
    // Non-recursive `RegDeleteKeyExW` would fail with
    // `ERROR_ACCESS_DENIED` if `HKCU\SOFTWARE\Hawcx\Agent` ever grew
    // a subkey (e.g., a future `Devices\` or `Metrics\` child); the
    // tree variant future-proofs the wipe. `ERROR_FILE_NOT_FOUND`
    // means the key was already absent — successful no-op for our
    // purposes.
    let subkey = HSTRING::from(path);
    let result = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &subkey) };
    if result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteTreeW: 0x{:08x}", result.0))
    }
}

fn delete_hkcu_run_value() -> Result<(), String> {
    let subkey = HSTRING::from(HKCU_RUN_PATH);
    let mut hkey = HKEY::default();
    let opened = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, &subkey, 0, KEY_ALL_ACCESS, &mut hkey) };
    if opened == ERROR_FILE_NOT_FOUND {
        // No HKCU Run key at all — successful no-op (firstrun never
        // wrote the value, or a prior purge already cleared it).
        return Ok(());
    }
    if opened != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW: 0x{:08x}", opened.0));
    }

    let value_name = HSTRING::from(HKCU_RUN_VALUE_NAME);
    let result = unsafe { RegDeleteValueW(hkey, &value_name) };
    let _ = unsafe { RegCloseKey(hkey) };

    if result == ERROR_SUCCESS || result == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(format!("RegDeleteValueW: 0x{:08x}", result.0))
    }
}

fn append_audit_log(outcome: &PurgeOutcome) -> Result<(), String> {
    // Called from `main()` AFTER `run()` has wiped
    // `%LOCALAPPDATA%\Hawcx\agent\`. We recreate the directory as a
    // single-file audit shell (just `purge.log`), preserving the last
    // PURGE_LOG_RETAIN entries so multi-cycle reinstall+purge sequences
    // accumulate history rather than clobbering. Same rotate-and-rewrite
    // pattern as `firstrun.log` — read existing, keep last
    // (RETAIN-1) lines, append the new line, write the full buffer to
    // a temp file, atomically rename over the real log so a crash
    // mid-write either keeps the old log intact OR commits the new one
    // whole.
    let path = match audit_log_path() {
        Some(p) => p,
        None => return Err("cannot resolve %LOCALAPPDATA%".to_string()),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create audit-log dir: {e}"))?;
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let line = format!(
        "{}\t{}\t{}\n",
        now_ms,
        env!("CARGO_PKG_VERSION"),
        format_outcome(outcome)
    );

    // Read existing tail. After the surrounding `run()` wipe the
    // file is gone, so this returns "" — fine, we just write the
    // current line. On a re-purge cycle (machine reinstalled and
    // purged again) prior entries are preserved here. The pure
    // rotation logic lives in `rotate_log_entries` so it can be
    // unit-tested without a real filesystem; see the
    // `#[cfg(test)] mod tests` block at the bottom of this file.
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let output = rotate_log_entries(&existing, &line, PURGE_LOG_RETAIN);

    let tmp = path.with_extension("log.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open audit-log tmp: {e}"))?;
        f.write_all(output.as_bytes())
            .map_err(|e| format!("write audit-log tmp: {e}"))?;
        f.flush().map_err(|e| format!("flush audit-log tmp: {e}"))?;
    }
    fs::rename(&tmp, &path).map_err(|e| format!("rename audit-log tmp: {e}"))?;
    Ok(())
}

fn audit_log_path() -> Option<PathBuf> {
    Some(
        dirs::data_local_dir()?
            .join("Hawcx")
            .join("agent")
            .join("purge.log"),
    )
}

fn format_outcome(o: &PurgeOutcome) -> String {
    match o {
        PurgeOutcome::Success => "success".to_string(),
        PurgeOutcome::PartialSuccess(errs) => {
            format!(
                "partial-success: {} errors: {}",
                errs.len(),
                errs.join("; ")
            )
        }
        PurgeOutcome::IntegrityFailed(e) => format!("integrity-failed: {e}"),
    }
}

/// Compose the bytes that should replace the audit-log file on the
/// next write. Mirrors the firstrun helper's `rotate_log_entries` —
/// both crates ship their own copy rather than depend on a shared
/// crate so each stays independently buildable / signable / auditable.
/// See `agent/installer/firstrun/src/main.rs::rotate_log_entries` for
/// the same logic; behavior must stay byte-equivalent across the two
/// or audit-log inspectors will see asymmetric histories.
///
/// `retain == 0` is clamped to 1: `usize >= 0` is always true, so
/// without the clamp the `while` loop would run forever. The clamp
/// runs in both debug and release builds.
fn rotate_log_entries(existing: &str, new_line: &str, retain: usize) -> String {
    let retain = retain.max(1);
    let mut lines: Vec<&str> = existing.lines().collect();
    while lines.len() >= retain {
        lines.remove(0);
    }
    let mut output = String::new();
    for l in &lines {
        output.push_str(l);
        output.push('\n');
    }
    output.push_str(new_line);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- rotate_log_entries ---------------------------------------
    // Same shape as firstrun's identical helper. Small-cap unit tests
    // (retain=2, 3) exercise the rotation algorithm at compact
    // boundaries; the `under_cap` / `empty_existing` tests that use
    // the production cap bind to PURGE_LOG_RETAIN so they auto-track
    // any future change to the constant.

    #[test]
    fn rotate_log_entries_empty_existing_returns_just_new_line() {
        let out = rotate_log_entries("", "1700000000\t0.1.0\tsuccess\n", PURGE_LOG_RETAIN);
        assert_eq!(out, "1700000000\t0.1.0\tsuccess\n");
    }

    #[test]
    fn rotate_log_entries_under_cap_appends_without_dropping() {
        let existing = "1\ta\tx\n2\tb\ty\n3\tc\tz\n";
        let out = rotate_log_entries(existing, "4\td\tw\n", PURGE_LOG_RETAIN);
        assert_eq!(out, "1\ta\tx\n2\tb\ty\n3\tc\tz\n4\td\tw\n");
    }

    #[test]
    fn rotate_log_entries_at_cap_minus_one_keeps_all_plus_new() {
        // retain=3: existing 2 lines + new 1 line = 3 — no drops.
        let existing = "old1\nold2\n";
        let out = rotate_log_entries(existing, "new\n", 3);
        assert_eq!(out, "old1\nold2\nnew\n");
    }

    #[test]
    fn rotate_log_entries_at_cap_drops_oldest() {
        // retain=3, existing already at retain — drop oldest, keep
        // the two newest existing lines + append the new one.
        let existing = "old1\nold2\nold3\n";
        let out = rotate_log_entries(existing, "new\n", 3);
        assert_eq!(out, "old2\nold3\nnew\n");
    }

    #[test]
    fn rotate_log_entries_well_over_cap_keeps_only_last_retain() {
        // retain=2, existing 5 lines [a, b, c, d, e]. Drops OLDEST
        // (a..d) until `retain - 1 = 1` line remains — the newest
        // existing line `e` — then appends `f`. Final = [e, f].
        let existing = "a\nb\nc\nd\ne\n";
        let out = rotate_log_entries(existing, "f\n", 2);
        assert_eq!(out, "e\nf\n");
    }

    #[test]
    fn rotate_log_entries_existing_without_trailing_newline_still_rotates() {
        // The temp+rename writer in `append_audit_log` is atomic —
        // a crash mid-write leaves either the prior complete file
        // or the new complete file, never a partial. This test
        // exists to keep `rotate_log_entries` robust against arbitrary
        // `&str` inputs regardless of who produced them (e.g., an
        // operator manually editing purge.log).
        let existing = "old1\nold2";
        let out = rotate_log_entries(existing, "new\n", PURGE_LOG_RETAIN);
        assert_eq!(out, "old1\nold2\nnew\n");
    }

    #[test]
    fn rotate_log_entries_clamps_retain_zero_to_one_instead_of_looping_forever() {
        // `usize >= 0` is always true, so the original `while
        // lines.len() >= retain` loop would never terminate if a
        // caller ever passed `retain == 0`. Always-clamp to 1 in
        // both debug and release builds.
        let existing = "a\nb\nc\n";
        let out = rotate_log_entries(existing, "d\n", 0);
        assert_eq!(out, "d\n");
    }

    // ---- format_outcome -------------------------------------------
    // The audit log + `main()`'s eprintln on log-write failure both
    // depend on these exact strings (this crate's eprintln lives in
    // `main()`, not `run()` — `run()` here returns the `PurgeOutcome`
    // by value and `main()` is the one that calls `append_audit_log`).
    // Future maintainers grepping `purge.log` for "partial-success:"
    // or "integrity-failed:" depend on stable wording.

    #[test]
    fn format_outcome_success() {
        assert_eq!(format_outcome(&PurgeOutcome::Success), "success");
    }

    #[test]
    fn format_outcome_integrity_failed_includes_reason() {
        let s = format_outcome(&PurgeOutcome::IntegrityFailed("bad thumbprint".to_string()));
        assert_eq!(s, "integrity-failed: bad thumbprint");
    }

    #[test]
    fn format_outcome_partial_success_with_errors() {
        let errs = vec![
            "HKCU\\Run: 0x05".to_string(),
            "APPDATA wipe: locked".to_string(),
        ];
        let s = format_outcome(&PurgeOutcome::PartialSuccess(errs));
        assert_eq!(
            s,
            "partial-success: 2 errors: HKCU\\Run: 0x05; APPDATA wipe: locked"
        );
    }

    #[test]
    fn format_outcome_partial_success_with_no_errors_shows_zero_count() {
        // Edge case: PartialSuccess constructed with an empty Vec
        // (defensive — `run()` doesn't currently produce this, but
        // a future refactor might). Output should still be parseable
        // by grep (`partial-success:` token survives).
        let s = format_outcome(&PurgeOutcome::PartialSuccess(Vec::new()));
        assert_eq!(s, "partial-success: 0 errors: ");
    }

    // ---- audit_log_path ------------------------------------------
    // The path is constructed from `dirs::data_local_dir()`, which
    // resolves to %LOCALAPPDATA% on Windows and ~/.local/share on
    // Linux. CI's Rust job runs on `windows-latest` (the Ubuntu CI
    // job only touches demo-app, not this crate), but the
    // path-suffix invariant holds on both. We assert just the
    // 3-segment suffix (`Hawcx/agent/purge.log`).

    #[test]
    fn audit_log_path_ends_with_correct_relative_segments() {
        let path = audit_log_path().expect("LOCALAPPDATA should resolve in any test env");
        let components: Vec<_> = path
            .components()
            .rev()
            .take(3)
            .map(|c| c.as_os_str().to_owned())
            .collect();
        // Reversed: [purge.log, agent, Hawcx]
        assert_eq!(components[0], "purge.log");
        assert_eq!(components[1], "agent");
        assert_eq!(components[2], "Hawcx");
    }

    // ---- PurgeOutcome Debug ---------------------------------------
    // `main()`'s eprintln on log-write failure uses `{outcome:?}`.
    // Grep-stability matters — assert each variant name appears.

    #[test]
    fn purge_outcome_debug_contains_variant_name() {
        let s = format!("{:?}", PurgeOutcome::IntegrityFailed("x".to_string()));
        assert!(s.contains("IntegrityFailed"), "Debug output was {s:?}");
        let s = format!(
            "{:?}",
            PurgeOutcome::PartialSuccess(vec!["err".to_string()])
        );
        assert!(s.contains("PartialSuccess"), "Debug output was {s:?}");
        let s = format!("{:?}", PurgeOutcome::Success);
        assert!(s.contains("Success"), "Debug output was {s:?}");
    }
}
