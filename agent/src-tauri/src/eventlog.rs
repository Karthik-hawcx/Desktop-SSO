// Windows Event Log emission for fleet observability (Phase A.6 PR-2).
//
// Customers run SIEM platforms (Splunk, Sentinel, QRadar) that ingest
// Event Log channels via Microsoft's native Forwarder. Writing
// structured events from the agent gives them a correlation surface
// without us shipping a separate telemetry pipeline.
//
// **Event source registration.** Properly registered Event Log sources
// install a message file via `regedit` under `HKLM\SYSTEM\CurrentControlSet
// \Services\EventLog\Application\Hawcx Desktop Agent`. That registration
// requires admin and lives in the MSI (Phase A.6 PR-7). For PR-2 we
// write to the `Application` channel under source name "Hawcx Desktop
// Agent" without prior registration — Event Viewer will show "the
// description cannot be found" in the rendered template, but the
// string-array payload (which is where we put the actual message)
// surfaces correctly. SIEM forwarders consume the raw event regardless.
//
// **Event ID schema.** Per
// `docs/superpowers/specs/2026-05-05-phase-a6-mdm-deployment-design.md`
// §13.1. Adding new IDs is fine; renumbering is not — customers will
// have built saved searches against these.
//
// **Failure mode.** Every emit is best-effort. If the Event Log API
// fails (extremely rare on a healthy Windows install), we log a
// `tracing::warn!` and continue. We never block agent startup or a
// hot-path operation on an Event Log write.

#![cfg_attr(not(windows), allow(dead_code, unused_variables))]

use std::sync::OnceLock;

/// Source name registered against the `Application` Event Log channel.
/// Load-bearing string — operator's saved searches and SIEM forwarder
/// rules will key on it. Don't change without a deprecation cycle.
pub const SOURCE_NAME: &str = "Hawcx Desktop Agent";

/// Event IDs surfaced by the agent. Add new IDs at the bottom of each
/// range; never renumber existing ones. Several variants are unused in
/// PR-2 because their emission sites land in PR-3 (`AdvisoryDenied`),
/// PR-6 (`ConfigIdChanged`, `RunKeyTampered`), and a separate panic-
/// hook follow-up (`AgentPanic`, `AgentShutdown`). Defined now so the
/// schema is byte-stable from the start.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub enum EventId {
    /// Agent process started cleanly. Body: version + bind address +
    /// integrity status summary.
    AgentStarted = 1001,
    /// Agent process shut down cleanly (tray Quit). Body: uptime
    /// seconds.
    AgentShutdown = 1002,
    /// Agent panicked. Body: panic location + backtrace summary.
    AgentPanic = 1000,
    /// Hello prompt was refused / cancelled. Body: reason. (Hooked
    /// later — PR-2 only registers the ID; emission is the next PR.)
    HelloRefused = 2000,
    /// HKCU `Run` value was modified to point somewhere other than the
    /// install path. Tamper-detection observation only, not blocking.
    /// (Hooked in PR-6.)
    RunKeyTampered = 2001,
    /// `HKLM\SOFTWARE\Hawcx\Agent\ConfigId` differs from the value the
    /// agent is currently configured with. (Hooked in PR-6.)
    ConfigIdChanged = 2002,
    /// The kill-switch advisory `<base_url>/.well-known/hawcx/advisories.json`
    /// matched the running version. Body: advisory reason + URL.
    /// (Hooked in PR-3.)
    AdvisoryDenied = 3000,
    /// Self-integrity check (Authenticode verify) failed. Body: the
    /// `IntegrityStatus::Tampered`'s reason.
    IntegrityFailed = 3001,
}

impl EventId {
    pub fn id(self) -> u32 {
        self as u32
    }
}

/// Severity for the Event Log entry. Maps to the `wType` argument of
/// `ReportEventW` via the `windows::Win32::System::EventLog::REPORT_EVENT_TYPE`
/// newtype. `Warning` + `Critical` ship as part of the schema even
/// though PR-2 only emits Info/Error — PR-3 (advisory) and the panic
/// hook will use them.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub enum EventSeverity {
    Info,
    Warning,
    Error,
    /// We treat "critical" the same as "error" at the API layer; the
    /// distinction surfaces only in the rendered description string.
    Critical,
}

#[cfg(windows)]
fn severity_to_report_type(
    s: EventSeverity,
) -> windows::Win32::System::EventLog::REPORT_EVENT_TYPE {
    use windows::Win32::System::EventLog::{
        EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    };
    match s {
        EventSeverity::Info => EVENTLOG_INFORMATION_TYPE,
        EventSeverity::Warning => EVENTLOG_WARNING_TYPE,
        EventSeverity::Error | EventSeverity::Critical => EVENTLOG_ERROR_TYPE,
    }
}

/// Cached event-source `HANDLE`. `RegisterEventSourceW` returns a fresh
/// handle each call; caching avoids the kernel call on every emission.
/// We store the raw pointer as `isize` because `HANDLE` isn't `Sync`
/// (it's just a `*mut c_void` newtype). The pointer itself is safe to
/// share — Microsoft's Event Log handles are reference-counted kernel
/// objects. The handle is intentionally leaked at process exit;
/// Windows reclaims it.
#[cfg(windows)]
static SOURCE_HANDLE: OnceLock<isize> = OnceLock::new();

#[cfg(windows)]
fn source_handle() -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::EventLog::RegisterEventSourceW;
    let raw = SOURCE_HANDLE.get_or_init(|| {
        let name = HSTRING::from(SOURCE_NAME);
        match unsafe { RegisterEventSourceW(windows::core::PCWSTR::null(), &name) } {
            Ok(h) => h.0 as isize,
            Err(_) => 0,
        }
    });
    if *raw == 0 {
        None
    } else {
        Some(HANDLE(*raw as *mut _))
    }
}

/// Emit an Event Log entry. Best-effort — never returns an error to the
/// caller. On non-Windows builds compiles to a no-op so unit tests of
/// callers run cross-platform.
pub fn emit(id: EventId, severity: EventSeverity, body: impl Into<String>) {
    let body = body.into();

    // Mirror to tracing so the same data lands in the agent.log file
    // appender. SIEM ingest happens via Event Log; developer ergonomics
    // happen via the file log.
    match severity {
        EventSeverity::Info => {
            tracing::info!(event_id = id.id(), body = %body, "eventlog emit");
        }
        EventSeverity::Warning => {
            tracing::warn!(event_id = id.id(), body = %body, "eventlog emit");
        }
        EventSeverity::Error | EventSeverity::Critical => {
            tracing::error!(event_id = id.id(), body = %body, "eventlog emit");
        }
    }

    #[cfg(windows)]
    {
        emit_windows(id, severity, &body);
    }
}

#[cfg(windows)]
fn emit_windows(id: EventId, severity: EventSeverity, body: &str) {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Security::PSID;
    use windows::Win32::System::EventLog::ReportEventW;

    let Some(handle) = source_handle() else {
        return;
    };

    let body_h = HSTRING::from(body);
    let strings: [PCWSTR; 1] = [PCWSTR(body_h.as_ptr())];

    let result = unsafe {
        ReportEventW(
            handle,
            severity_to_report_type(severity),
            0, // category
            id.id(),
            PSID::default(), // None — event posted by the calling user
            0,               // raw data byte count
            Some(&strings),
            None, // raw data pointer
        )
    };

    if let Err(e) = result {
        tracing::warn!(
            error = %e,
            "ReportEventW failed; Event Log emit dropped"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_are_byte_stable() {
        // Customers will build SIEM saved searches against these
        // numbers. Renumbering is a breaking change.
        assert_eq!(EventId::AgentStarted.id(), 1001);
        assert_eq!(EventId::AgentShutdown.id(), 1002);
        assert_eq!(EventId::AgentPanic.id(), 1000);
        assert_eq!(EventId::HelloRefused.id(), 2000);
        assert_eq!(EventId::RunKeyTampered.id(), 2001);
        assert_eq!(EventId::ConfigIdChanged.id(), 2002);
        assert_eq!(EventId::AdvisoryDenied.id(), 3000);
        assert_eq!(EventId::IntegrityFailed.id(), 3001);
    }

    #[test]
    fn emit_does_not_panic_on_any_severity() {
        // The actual Event Log call may fail (no registered source on
        // a CI runner, etc.) but `emit()` must never panic — it's
        // observability, not enforcement.
        emit(EventId::AgentStarted, EventSeverity::Info, "test");
        emit(EventId::IntegrityFailed, EventSeverity::Error, "test");
        emit(
            EventId::AdvisoryDenied,
            EventSeverity::Critical,
            "test".to_string(),
        );
    }
}
