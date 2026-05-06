// Fast User Switching / RDP-disconnect session-state monitor
// (Phase A.6 PR-5).
//
// **Why.** When a user switches via FUS (or an RDP user disconnects
// without logging off), the original session goes to `WTSDisconnected`
// but the agent process keeps running with its wrap-key + presence
// caches warm in memory. A second human at the keyboard is now using
// a different Windows user, but the previous agent could still serve
// Hello-skipped operations until the cache TTL expires (60s presence
// default; 5min wrap default). Modest residual privilege.
//
// PR-5 polls the agent's own session state every 60s; on detected
// `WTSActive → WTSDisconnected`, it eagerly clears both caches so the
// next interaction (whenever the original user reconnects) always
// re-prompts Hello. On the reverse transition (`Disconnected → Active`)
// nothing special happens — the next Hello-gated op naturally
// re-prompts because the cache is empty.
//
// **Polling cadence.** 60 seconds is intentional. The OS has
// `WTSRegisterSessionNotification` for push-style notifications, but
// that requires a window handle to deliver `WM_WTSSESSION_CHANGE`
// messages — we don't have a top-level HWND outside the dashboard
// webview. Polling is simpler, has no message-pump dependency, and
// 60s of residual privilege is acceptable per the threat model in
// `docs/SECURITY-ARCHITECTURE.md §7.3` (the same cadence the presence
// cache already uses by default).
//
// **Failure modes.** WTS API errors are logged at debug and the loop
// retries. The monitor is observability + defense-in-depth; the
// presence cache TTL is the primary correctness mechanism. A
// permanently-failing WTS call leaves us no worse than pre-PR-5.

use std::time::Duration;

use crate::biometric;
use crate::tpm;

/// Coarse session state we care about. Maps from the broader
/// `WTS_CONNECTSTATE_CLASS` enum — we collapse `Connected`,
/// `ConnectQuery`, `Idle`, etc. all to `Active` because for our
/// "is there a human at the keyboard" question only `Disconnected` /
/// `Down` matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Disconnected,
    Unknown,
}

#[cfg(windows)]
fn map_wts_state(raw: i32) -> SessionState {
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSConnected, WTSDisconnected, WTSDown,
    };
    if raw == WTSDisconnected.0 || raw == WTSDown.0 {
        SessionState::Disconnected
    } else if raw == WTSActive.0 || raw == WTSConnected.0 {
        SessionState::Active
    } else {
        // WTSIdle, WTSConnectQuery, WTSShadow, WTSListen, WTSReset,
        // WTSInit — none of these mean the user has stepped away. Treat
        // as Active for our purposes.
        SessionState::Active
    }
}

/// Query the running agent's session state. Returns `Unknown` on any
/// API failure (caller logs at debug).
pub fn current_state() -> SessionState {
    #[cfg(not(windows))]
    {
        SessionState::Unknown
    }

    #[cfg(windows)]
    {
        query_wts_current()
    }
}

#[cfg(windows)]
fn query_wts_current() -> SessionState {
    use windows::Win32::System::RemoteDesktop::{
        WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW, WTS_CURRENT_SERVER_HANDLE,
        WTS_CURRENT_SESSION,
    };

    let mut buffer: windows::core::PWSTR = windows::core::PWSTR::null();
    let mut bytes_returned: u32 = 0;
    let result = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSConnectState,
            &mut buffer,
            &mut bytes_returned,
        )
    };

    if result.is_err() || buffer.is_null() {
        return SessionState::Unknown;
    }

    // The returned buffer for WTSConnectState is a single i32 holding
    // the WTS_CONNECTSTATE_CLASS value, NOT a wide string. Read it as
    // a 4-byte little-endian integer.
    let raw_state: i32 = if (bytes_returned as usize) >= std::mem::size_of::<i32>() {
        unsafe { std::ptr::read_unaligned(buffer.0 as *const i32) }
    } else {
        unsafe { WTSFreeMemory(buffer.0 as *mut _) };
        return SessionState::Unknown;
    };

    unsafe { WTSFreeMemory(buffer.0 as *mut _) };
    map_wts_state(raw_state)
}

/// Pure-logic state-transition decision. Extracted so unit tests can
/// drive the full transition table without spinning up a real WTS
/// session. `previous` is `None` on first poll.
pub fn should_clear_caches(previous: Option<SessionState>, current: SessionState) -> bool {
    matches!(
        (previous, current),
        (Some(SessionState::Active), SessionState::Disconnected)
    )
}

/// Spawn the polling loop on the agent's tokio runtime. Long-running;
/// returns immediately. The loop survives transient API errors —
/// `Unknown` doesn't fire a transition because the previous-state
/// memory is preserved across `Unknown` blips.
///
/// **Supervisor.** A bare `tauri::async_runtime::spawn` would drop the
/// `JoinHandle`, and a panic anywhere in `run_loop` (`unsafe` Windows
/// API blocks, OOM, future windows-rs version surprises) would kill
/// the watchdog forever with zero observable signal. The watchdog is
/// the FUS-disconnect security control PR-5 added; silent death
/// reintroduces exactly the residual-privilege window the PR was
/// meant to close. So we wrap `run_loop` in an inner `tokio::spawn`,
/// `await` its `JoinHandle`, and on `is_panic` we emit an Event Log
/// Critical (ID 1000 `AgentPanic`) and respawn after a 60s backoff.
/// `run_loop` itself is an infinite loop, so the only way the inner
/// task returns is via panic — `Ok(_)` falls through to the same
/// respawn path with a logged anomaly.
pub fn spawn_monitor() {
    tauri::async_runtime::spawn(async move {
        loop {
            let handle = tokio::task::spawn(run_loop());
            match handle.await {
                Ok(_) => {
                    tracing::error!(
                        "session_monitor: run_loop returned unexpectedly; respawning in 60s"
                    );
                }
                Err(e) if e.is_panic() => {
                    let panic_msg = format!("{:?}", e.into_panic());
                    crate::eventlog::emit(
                        crate::eventlog::EventId::AgentPanic,
                        crate::eventlog::EventSeverity::Critical,
                        format!(
                            "session_monitor::run_loop panicked: {panic_msg}; \
                             respawning in 60s"
                        ),
                    );
                    tracing::error!(
                        panic = %panic_msg,
                        "session_monitor: run_loop panicked; respawning in 60s"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "session_monitor: inner task error (cancelled?); respawning in 60s"
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

async fn run_loop() {
    /// Polling interval in seconds. Matches the default presence cache
    /// TTL (`settings.rs` default = 60); a session disconnect that
    /// outlives the TTL is naturally caught by the cache anyway.
    const POLL_INTERVAL_SECS: u64 = 60;

    let mut previous: Option<SessionState> = None;
    let mut interval = tokio::time::interval(Duration::from_secs(POLL_INTERVAL_SECS));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // First tick is immediate; we want to seed `previous` without
    // firing a clear on the very first observation.
    interval.tick().await;
    let first = current_state();
    if first != SessionState::Unknown {
        previous = Some(first);
        tracing::debug!(state = ?first, "session_monitor: initial state");
    }

    loop {
        interval.tick().await;
        let now = current_state();
        if now == SessionState::Unknown {
            tracing::debug!("session_monitor: state query returned Unknown; ignoring");
            continue;
        }

        if should_clear_caches(previous, now) {
            // Active → Disconnected. The user just switched away (FUS)
            // or the RDP session disconnected. Wipe the caches so any
            // post-reconnect Hello-gated op fires Hello afresh.
            let cleared = tpm::clear_wrap_cache();
            biometric::clear_presence_cache();
            tracing::info!(
                cleared_wrap = cleared,
                "session_monitor: WTSActive → WTSDisconnected; cleared wrap + presence caches"
            );
        } else if previous != Some(now) {
            tracing::debug!(
                from = ?previous,
                to = ?now,
                "session_monitor: state transition"
            );
        }
        previous = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_clear_on_active_to_disconnected() {
        assert!(should_clear_caches(
            Some(SessionState::Active),
            SessionState::Disconnected
        ));
    }

    #[test]
    fn should_not_clear_on_first_observation() {
        // No previous state — first poll should not fire a clear even
        // if the agent boots into a Disconnected session (rare but
        // possible if the user FUS'd away during agent startup).
        assert!(!should_clear_caches(None, SessionState::Disconnected));
        assert!(!should_clear_caches(None, SessionState::Active));
    }

    #[test]
    fn should_not_clear_on_steady_state() {
        // Active → Active is the common case (every 60s while the user
        // is at their desk). No-op.
        assert!(!should_clear_caches(
            Some(SessionState::Active),
            SessionState::Active
        ));
        // Disconnected → Disconnected — same idea, the session has
        // been off for a while.
        assert!(!should_clear_caches(
            Some(SessionState::Disconnected),
            SessionState::Disconnected
        ));
    }

    #[test]
    fn should_not_clear_on_disconnected_to_active() {
        // Reconnect path. The cache is already empty from the earlier
        // Active → Disconnected clear; firing again is wasted work.
        // The spec is explicit: only the disconnect transition fires.
        assert!(!should_clear_caches(
            Some(SessionState::Disconnected),
            SessionState::Active
        ));
    }

    #[cfg(windows)]
    #[test]
    fn map_wts_state_collapses_uninteresting_states_to_active() {
        use windows::Win32::System::RemoteDesktop::{
            WTSConnectQuery, WTSIdle, WTSInit, WTSListen, WTSReset, WTSShadow,
        };
        // None of these are "user walked away" so we treat as Active.
        assert_eq!(map_wts_state(WTSIdle.0), SessionState::Active);
        assert_eq!(map_wts_state(WTSConnectQuery.0), SessionState::Active);
        assert_eq!(map_wts_state(WTSShadow.0), SessionState::Active);
        assert_eq!(map_wts_state(WTSListen.0), SessionState::Active);
        assert_eq!(map_wts_state(WTSReset.0), SessionState::Active);
        assert_eq!(map_wts_state(WTSInit.0), SessionState::Active);
    }

    #[cfg(windows)]
    #[test]
    fn map_wts_state_recognizes_disconnect_signals() {
        use windows::Win32::System::RemoteDesktop::{WTSDisconnected, WTSDown};
        assert_eq!(map_wts_state(WTSDisconnected.0), SessionState::Disconnected);
        assert_eq!(map_wts_state(WTSDown.0), SessionState::Disconnected);
    }
}
