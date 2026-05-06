// Per-user first-launch helper for Hawcx Desktop Agent (Phase A.6 PR-7b).
//
// Invocation path (per spec §4.2 and §5):
//
//   1. MSI installs HKLM\...\Active Setup\Installed Components\{HAWCX-GUID}
//      with StubPath pointing at this exe.
//   2. On first interactive logon, Windows runs Active Setup once per
//      Windows user, executing this helper in the user's session.
//   3. This helper:
//        a. Optionally verifies its own Authenticode signature (stub in
//           PR-7b; the binary isn't signed yet — PR-8 wires the real cert
//           and embeds the expected thumbprint).
//        b. Reads HKLM\SOFTWARE\Hawcx\Agent\InstalledVersion (set by the
//           MSI in PR-7a) so we can stamp it into HKCU FirstRunVersion.
//        c. Reads HKLM\SOFTWARE\Hawcx\Agent\DisableAutostart. If set to
//           1, skips the HKCU Run-key write — gives operators a central
//           kill-switch for autostart without disabling the Scheduled
//           Task (which PR-7c will install separately).
//        d. Writes HKCU\Software\Microsoft\Windows\CurrentVersion\Run\
//           HawcxAgent (REG_SZ) pointing at hawcx-desktop-agent.exe in
//           the same Program Files dir as this helper.
//        e. Writes HKCU\SOFTWARE\Hawcx\Agent\{FirstRunMs, FirstRunVersion}
//           so subsequent invocations on the same user can detect that
//           bootstrap completed.
//        f. Spawns the main agent via CreateProcessW with
//           CREATE_BREAKAWAY_FROM_JOB so the agent isn't killed when
//           Active Setup unwinds and reaps this helper.
//        g. Appends one line to %LOCALAPPDATA%\Hawcx\agent\firstrun.log.
//           Bounded to the last 50 entries (rotates by truncate-and-rewrite).
//
// **Failure semantics.** Active Setup considers the helper successful
// whenever it exits zero. We exit zero on Success and the two skip
// outcomes; we exit 1 on `IntegrityFailed` / `Failed` (including HKCU
// Run-key write failure or agent spawn failure). Active Setup will not
// retry on next logon — it considers itself complete by version match
// — so recovery from a failure is a redeploy with bumped Active Setup
// Version. The audit log at `%LOCALAPPDATA%\Hawcx\agent\firstrun.log`
// captures the outcome bucket on every invocation; PR-8 will add
// Windows Event Log emission via `RegisterEventSourceW` + `ReportEventW`
// once the helper is signed and trusted to write to the Application
// channel under source `Hawcx Desktop Agent`.
//
// **Elevation.** Active Setup's StubPath inherits the logging-on user's
// FULL token, including admin rights when the user is an admin. Per
// spec §5.2 we do NOT call any admin API. PR-7b does NOT yet drop the
// inherited token before spawning the main agent — `spawn_main_agent`
// is a plain `CreateProcessW` with default `STARTUPINFOW`. Spec §5.2
// describes a `SetTokenInformation` belt-and-suspenders measure
// (drop UAC elevation if accidentally inherited); this is documented
// as defense-in-depth and is deferred to a follow-up. The agent's
// process token therefore matches whatever the user-session token
// gave us, which is the same outcome a user double-clicking the
// shortcut would produce.

#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_CREATE_KEY_DISPOSITION,
    REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{
    CreateProcessW, CREATE_BREAKAWAY_FROM_JOB, DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
};

/// Audit-log entry written to `%LOCALAPPDATA%\Hawcx\agent\firstrun.log`.
/// Last 50 lines retained; older entries rotated out by truncate-rewrite.
const FIRSTRUN_LOG_RETAIN: usize = 50;

/// Active Setup is supposed to fire once per user, but we still want
/// idempotence in case the same exe is invoked manually twice.
/// `FirstRunMs` in HKCU is the marker.
const HKCU_HAWCX_AGENT_PATH: &str = r"SOFTWARE\Hawcx\Agent";
const HKLM_HAWCX_AGENT_PATH: &str = r"SOFTWARE\Hawcx\Agent";
const HKCU_RUN_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// The HKLM\SOFTWARE\Hawcx\Agent\DisableAutostart kill-switch — when
/// set to 1, the helper skips the HKCU Run-key write entirely. The
/// Scheduled Task (PR-7c) is governed separately so an admin can use
/// either kill-switch independently.
const DISABLE_AUTOSTART_VALUE: &str = "DisableAutostart";

/// MSI populates `InstalledVersion` to the agent's version string at
/// install time (PR-7a). We mirror it into HKCU as a record of "which
/// MSI-shipped helper bootstrapped this user."
const INSTALLED_VERSION_VALUE: &str = "InstalledVersion";

const HKCU_FIRST_RUN_MS: &str = "FirstRunMs";
const HKCU_FIRST_RUN_VERSION: &str = "FirstRunVersion";
const HKCU_RUN_VALUE_NAME: &str = "HawcxAgent";

/// Outcome of the bootstrap. Audit-log lines record which bucket the
/// invocation landed in so a customer's IT team can correlate against
/// fleet metrics if anything goes sideways.
#[derive(Debug)]
enum BootstrapOutcome {
    Success,
    SkippedAlreadyBootstrapped,
    SkippedAutostartDisabled,
    IntegrityFailed(String),
    Failed(String),
}

fn main() -> ExitCode {
    match run() {
        Ok(BootstrapOutcome::Success) => ExitCode::SUCCESS,
        Ok(BootstrapOutcome::SkippedAlreadyBootstrapped) => ExitCode::SUCCESS,
        Ok(BootstrapOutcome::SkippedAutostartDisabled) => ExitCode::SUCCESS,
        // Active Setup uses non-zero exit to mean "rerun me" — but it
        // really only re-runs when the registered Version bumps.
        // Spec §4.2 chose: exit non-zero on real failures so the
        // outer process tree (Active Setup, customer monitoring) sees
        // a signal, but accept that a redeploy is required to retry.
        Ok(BootstrapOutcome::IntegrityFailed(_)) | Ok(BootstrapOutcome::Failed(_)) => {
            ExitCode::from(1)
        }
        Err(e) => {
            // Audit log already captures detail; this stderr write is
            // belt-and-suspenders for the rare case where logging
            // itself failed (no LOCALAPPDATA, etc.).
            eprintln!("hawcx-agent-firstrun: fatal: {e}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<BootstrapOutcome, String> {
    let outcome = bootstrap();
    // Always attempt the audit-log write, regardless of outcome — the
    // failure outcomes (Failed, IntegrityFailed, Skipped*) are exactly
    // the ones whose audit trail an IT team needs most. If the log
    // write itself fails, write to the helper's stderr (visible in
    // Active Setup's parent console only on debug builds, but better
    // than silent — and best-effort fallback is the right ergonomic
    // for a one-shot bootstrap helper). The `BootstrapOutcome` returned
    // by `bootstrap()` is the load-bearing failure signal; a
    // log-write hiccup must not change the exit code.
    if let Err(e) = append_audit_log(&outcome) {
        eprintln!(
            "hawcx-agent-firstrun: audit-log write failed (outcome was {:?}): {e}",
            outcome
        );
    }
    Ok(outcome)
}

fn bootstrap() -> BootstrapOutcome {
    // 1. Self-integrity check. Stub in PR-7b — verifies what's there
    //    if anything is, otherwise returns Verified. PR-8 will wire
    //    the real Authenticode + embedded thumbprint check.
    if let Err(e) = verify_self_integrity() {
        return BootstrapOutcome::IntegrityFailed(e);
    }

    // 2. Idempotence guard. If FirstRunMs is already set, the helper
    //    has already run successfully for this user — Active Setup
    //    re-firing (e.g. due to a manual exe invocation) is a no-op.
    if hkcu_first_run_ms_present() {
        return BootstrapOutcome::SkippedAlreadyBootstrapped;
    }

    // 3. Read HKLM policy + version. Both fail-soft: missing policy
    //    means "use default behavior", missing InstalledVersion means
    //    "stamp HKCU with empty string and continue".
    let disable_autostart = hklm_disable_autostart();
    let installed_version = hklm_installed_version();

    // 4. HKCU Run-key write. Skip when DisableAutostart=1 — operator
    //    chose central control, the Scheduled Task (PR-7c) will be
    //    the only autostart path.
    let agent_path = match resolve_main_agent_path() {
        Ok(p) => p,
        Err(e) => return BootstrapOutcome::Failed(format!("resolve agent path: {e}")),
    };

    if !disable_autostart {
        if let Err(e) = write_hkcu_run_key(&agent_path) {
            return BootstrapOutcome::Failed(format!("HKCU Run write: {e}"));
        }
    }

    // 5. Per-user state init. Always write FirstRunMs even when
    //    autostart is disabled — that way Active Setup sees us as
    //    successful and won't re-fire next logon (which would
    //    produce a duplicate audit-log entry but otherwise be a
    //    no-op). Spec §4.2 step 3.
    if let Err(e) = write_hkcu_first_run_marker(&installed_version) {
        return BootstrapOutcome::Failed(format!("HKCU FirstRun marker: {e}"));
    }

    // 6. Spawn the main agent. CREATE_BREAKAWAY_FROM_JOB detaches it
    //    from any job object Active Setup might have placed us in,
    //    DETACHED_PROCESS keeps the agent off our console (we have
    //    none, but explicit-is-better-than-implicit on Windows
    //    process flags). Skipped when autostart is disabled — there
    //    is no point starting the agent now if we just declined to
    //    register it for next logon.
    if !disable_autostart {
        if let Err(e) = spawn_main_agent(&agent_path) {
            return BootstrapOutcome::Failed(format!("spawn agent: {e}"));
        }
    }

    if disable_autostart {
        BootstrapOutcome::SkippedAutostartDisabled
    } else {
        BootstrapOutcome::Success
    }
}

/// PR-7b stub. Once the binary is signed (PR-8), this will:
///   1. Resolve own EXE path via GetModuleFileNameW.
///   2. Call WinVerifyTrust with a WINTRUST_DATA pointing at the file
///      and dwUIChoice=WTD_UI_NONE.
///   3. Compare WinVerifyTrust's reported signer thumbprint against
///      a const built into this exe at PR-8 build time.
///   4. Return Err on mismatch, Ok on match.
///
/// In PR-7b we can't usefully verify (no signature), so we return Ok
/// and rely on the customer's IT team to verify the MSI's Authenticode
/// signature themselves before pushing (per spec §9.1 and PR-10's
/// `me-ec-pre-install-verify.ps1`).
fn verify_self_integrity() -> Result<(), String> {
    Ok(())
}

/// Resolve `%ProgramFiles%\Hawcx\Desktop Agent\hawcx-desktop-agent.exe`
/// from this helper's own location. Both binaries live in the same MSI-
/// installed directory (per PR-7a's INSTALLFOLDER component), so we
/// take this exe's parent and append the agent name. This survives any
/// future relocation of the install dir without us hard-coding the path.
fn resolve_main_agent_path() -> Result<PathBuf, String> {
    let mut buf = vec![0u16; 32_768];
    let len = unsafe {
        windows::Win32::System::LibraryLoader::GetModuleFileNameW(
            windows::Win32::Foundation::HMODULE::default(),
            &mut buf,
        )
    };
    if len == 0 {
        return Err("GetModuleFileNameW returned 0".to_string());
    }
    let exe_path = OsString::from_wide(&buf[..len as usize]);
    let exe_path = PathBuf::from(exe_path);
    let parent = exe_path
        .parent()
        .ok_or_else(|| "firstrun exe has no parent dir".to_string())?;
    Ok(parent.join("hawcx-desktop-agent.exe"))
}

fn hkcu_first_run_ms_present() -> bool {
    let subkey = HSTRING::from(HKCU_HAWCX_AGENT_PATH);
    let value = HSTRING::from(HKCU_FIRST_RUN_MS);
    let mut hkey = HKEY::default();
    let opened = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, &subkey, 0, KEY_READ, &mut hkey) };
    if opened != ERROR_SUCCESS {
        return false;
    }
    let mut data_size: u32 = 0;
    let probe = unsafe { RegQueryValueExW(hkey, &value, None, None, None, Some(&mut data_size)) };
    let _ = unsafe { RegCloseKey(hkey) };
    probe == ERROR_SUCCESS
}

fn hklm_disable_autostart() -> bool {
    read_hklm_dword(DISABLE_AUTOSTART_VALUE).unwrap_or(0) == 1
}

fn hklm_installed_version() -> String {
    read_hklm_string(INSTALLED_VERSION_VALUE).unwrap_or_default()
}

fn read_hklm_dword(name: &str) -> Option<u32> {
    let subkey = HSTRING::from(HKLM_HAWCX_AGENT_PATH);
    let value = HSTRING::from(name);
    let mut hkey = HKEY::default();
    let opened = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, 0, KEY_READ, &mut hkey) };
    if opened != ERROR_SUCCESS {
        return None;
    }
    let mut buf: u32 = 0;
    let mut buf_size = std::mem::size_of::<u32>() as u32;
    let mut value_type = REG_DWORD;
    let result = unsafe {
        RegQueryValueExW(
            hkey,
            &value,
            None,
            Some(&mut value_type),
            Some(&mut buf as *mut _ as *mut u8),
            Some(&mut buf_size),
        )
    };
    let _ = unsafe { RegCloseKey(hkey) };
    if result != ERROR_SUCCESS || value_type != REG_DWORD {
        return None;
    }
    Some(buf)
}

fn read_hklm_string(name: &str) -> Option<String> {
    let subkey = HSTRING::from(HKLM_HAWCX_AGENT_PATH);
    let value = HSTRING::from(name);
    let mut hkey = HKEY::default();
    let opened = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, &subkey, 0, KEY_READ, &mut hkey) };
    if opened != ERROR_SUCCESS {
        return None;
    }
    // First call: probe size.
    let mut data_size: u32 = 0;
    let probe = unsafe { RegQueryValueExW(hkey, &value, None, None, None, Some(&mut data_size)) };
    if probe != ERROR_SUCCESS {
        let _ = unsafe { RegCloseKey(hkey) };
        return None;
    }
    let mut buf = vec![0u8; data_size as usize];
    let mut value_type = REG_VALUE_TYPE(0);
    let result = unsafe {
        RegQueryValueExW(
            hkey,
            &value,
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr()),
            Some(&mut data_size),
        )
    };
    let _ = unsafe { RegCloseKey(hkey) };
    if result != ERROR_SUCCESS {
        return None;
    }
    // REG_SZ stored as UTF-16 LE with a trailing NUL. Decode and
    // strip the terminator.
    let len_u16 = (buf.len() / 2).saturating_sub(1);
    let utf16: Vec<u16> = buf
        .chunks_exact(2)
        .take(len_u16)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&utf16))
}

fn write_hkcu_run_key(agent_path: &Path) -> Result<(), String> {
    let subkey = HSTRING::from(HKCU_RUN_PATH);
    let mut hkey = HKEY::default();
    let mut disposition = REG_CREATE_KEY_DISPOSITION(0);
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            &subkey,
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            Some(&mut disposition),
        )
    };
    if created != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW HKCU Run: 0x{:08x}", created.0));
    }

    let value_name = HSTRING::from(HKCU_RUN_VALUE_NAME);
    let agent_path_str = agent_path.to_string_lossy();
    let agent_path_w: Vec<u16> = agent_path_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let bytes = unsafe {
        std::slice::from_raw_parts(agent_path_w.as_ptr() as *const u8, agent_path_w.len() * 2)
    };

    let written = unsafe { RegSetValueExW(hkey, &value_name, 0, REG_SZ, Some(bytes)) };
    let _ = unsafe { RegCloseKey(hkey) };
    if written != ERROR_SUCCESS {
        return Err(format!(
            "RegSetValueExW HKCU Run\\HawcxAgent: 0x{:08x}",
            written.0
        ));
    }
    Ok(())
}

fn write_hkcu_first_run_marker(installed_version: &str) -> Result<(), String> {
    let subkey = HSTRING::from(HKCU_HAWCX_AGENT_PATH);
    let mut hkey = HKEY::default();
    let mut disposition = REG_CREATE_KEY_DISPOSITION(0);
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            &subkey,
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            Some(&mut disposition),
        )
    };
    if created != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW HKCU Hawcx: 0x{:08x}", created.0));
    }

    // FirstRunMs as a string (REG_SZ) — simpler than REG_QWORD across
    // 32/64-bit views and sufficient for audit purposes (humans read
    // these values, not the agent itself).
    //
    // The two writes happen inside a closure so we can `RegCloseKey`
    // unconditionally afterward — `?` early-return inside the closure
    // returns the Err to the surrounding code without leaking the
    // open key handle.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let now_ms_str = now_ms.to_string();
    let result = (|| -> Result<(), String> {
        write_string_value(hkey, HKCU_FIRST_RUN_MS, &now_ms_str)?;
        write_string_value(hkey, HKCU_FIRST_RUN_VERSION, installed_version)?;
        Ok(())
    })();
    let _ = unsafe { RegCloseKey(hkey) };
    result
}

fn write_string_value(hkey: HKEY, name: &str, value: &str) -> Result<(), String> {
    let value_name = HSTRING::from(name);
    let value_w: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes =
        unsafe { std::slice::from_raw_parts(value_w.as_ptr() as *const u8, value_w.len() * 2) };
    let written = unsafe { RegSetValueExW(hkey, &value_name, 0, REG_SZ, Some(bytes)) };
    if written != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW {name}: 0x{:08x}", written.0));
    }
    Ok(())
}

fn spawn_main_agent(agent_path: &Path) -> Result<(), String> {
    // CreateProcessW expects a writable wide-string command line. We
    // build "<path>" (quoted) so paths with spaces survive the
    // CommandLineToArgvW round-trip the agent will do at start.
    let quoted = format!("\"{}\"", agent_path.to_string_lossy());
    let mut cmdline: Vec<u16> = quoted.encode_utf16().chain(std::iter::once(0)).collect();

    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();

    let result = unsafe {
        CreateProcessW(
            PCWSTR::null(),
            PWSTR(cmdline.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        )
    };
    if result.is_err() {
        return Err(format!("CreateProcessW failed: {:?}", result));
    }
    // We immediately close the handles — the agent runs detached and
    // we don't wait for it. Leaving handles open would hold a process
    // reference that pins the agent in our process tree.
    if !pi.hProcess.is_invalid() {
        let _ = unsafe { CloseHandle(pi.hProcess) };
    }
    if !pi.hThread.is_invalid() {
        let _ = unsafe { CloseHandle(pi.hThread) };
    }
    Ok(())
}

fn append_audit_log(outcome: &BootstrapOutcome) -> Result<(), String> {
    let path = audit_log_path()?;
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

    // Read existing tail (last FIRSTRUN_LOG_RETAIN-1 lines) so the
    // file stays bounded. Bigger-than-the-cap files get truncated to
    // the most recent entries on every write.
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<&str> = existing.lines().collect();
    while lines.len() >= FIRSTRUN_LOG_RETAIN {
        lines.remove(0);
    }

    let mut output = String::new();
    for l in &lines {
        output.push_str(l);
        output.push('\n');
    }
    output.push_str(&line);

    // Atomic temp+rename — same crash-safety pattern the agent's
    // `heartbeat::write` / `port_json::write` / `settings::save` use
    // for every on-disk file. A power loss or kill mid-write either
    // keeps the prior log intact OR commits the new one whole; never
    // leaves a half-written file for a future invocation (or an IT
    // operator running `Get-Content firstrun.log`) to read.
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

fn audit_log_path() -> Result<PathBuf, String> {
    Ok(dirs::data_local_dir()
        .ok_or_else(|| "cannot resolve %LOCALAPPDATA%".to_string())?
        .join("Hawcx")
        .join("agent")
        .join("firstrun.log"))
}

fn format_outcome(o: &BootstrapOutcome) -> String {
    match o {
        BootstrapOutcome::Success => "success".to_string(),
        BootstrapOutcome::SkippedAlreadyBootstrapped => "skipped:already-bootstrapped".to_string(),
        BootstrapOutcome::SkippedAutostartDisabled => "skipped:autostart-disabled".to_string(),
        BootstrapOutcome::IntegrityFailed(e) => format!("integrity-failed: {e}"),
        BootstrapOutcome::Failed(e) => format!("failed: {e}"),
    }
}
