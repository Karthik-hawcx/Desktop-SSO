// Hawcx Desktop Agent entry point.
// Sets up tracing, loads config, builds the tray icon, and spawns the
// localhost HTTPS server on Tauri's async runtime. There is intentionally
// no main window — the agent is invisible to the user except for the tray.

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod admin_policy;
mod advisories;
mod biometric;
mod config;
mod crypto;
mod dashboard;
mod error;
mod eventlog;
mod handlers;
mod heartbeat;
mod idp_client;
mod integrity;
mod ncrypt;
mod port_json;
mod server;
mod session_monitor;
mod settings;
mod state;
mod storage;
mod tls;
mod tpm;
mod tray_icon;
mod wire;
mod zka;
mod zka_a4;

use std::sync::{Arc, OnceLock};

use tauri::{
    menu::{Menu, MenuBuilder, MenuItem, Submenu, SubmenuBuilder},
    tray::TrayIconBuilder,
    AppHandle, Listener, Manager,
};
use tauri_plugin_notification::NotificationExt;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

/// Install a process-global panic hook that routes any unwinding panic
/// through `emit`. Wired in `main()` to dispatch `EventId::AgentPanic`
/// to the Windows Event Log so the Scheduled Task supervisor's
/// `EventTrigger` for Event ID 1000 can fire and respawn the agent.
/// Without this hook, a panic in Tauri's setup closure, the tray
/// builder, or any synchronous startup path dies silently — the
/// per-task supervisors in `heartbeat::spawn_heartbeat` /
/// `session_monitor::spawn_monitor` only catch panics on async tasks
/// they themselves spawned, not on the main thread.
///
/// `emit` is generic so the unit test can inject a capture callback
/// and verify behavior without touching the real Event Log.
fn install_panic_hook<F>(emit: F)
where
    F: Fn(String) + Send + Sync + 'static,
{
    std::panic::set_hook(Box::new(move |info| {
        emit(format!("{info}"));
    }));
}

fn main() {
    // Top-level panic hook → Event ID 1000. Installed FIRST — literally
    // first statement in main(), before init_tracing() and every other
    // startup step — so a panic in `init_tracing()` itself, `settings::init()`,
    // the rustls install, or the config load surfaces in the Event Log and
    // triggers the Scheduled Task EventTrigger. init_tracing() is engineered
    // to never panic in practice (all fs ops `ok()?`, env vars
    // `unwrap_or_else`), but install order should match the invariant the
    // comment claims rather than depend on init_tracing()'s current
    // implementation.
    install_panic_hook(|body| {
        eventlog::emit(
            eventlog::EventId::AgentPanic,
            eventlog::EventSeverity::Critical,
            body,
        );
    });

    init_tracing();

    // PR #47 (IVV resource-leak): trim daily-rotated log files older
    // than AGENT_LOG_RETENTION_DAYS. Best-effort housekeeping on
    // every startup; failures are logged at warn level and never
    // block boot. Synchronous fine — scanning the dir + a few
    // remove_file calls is microseconds, and tokio's runtime isn't
    // up yet at this point in main().
    if let Some(dir) = agent_log_dir() {
        prune_old_log_files(
            &dir,
            AGENT_LOG_PREFIX,
            AGENT_LOG_RETENTION_DAYS,
            time::OffsetDateTime::now_utc(),
        );
    }

    // Load persisted settings from disk before any consumer (biometric,
    // /v1/health) reads them. Lazy::new would otherwise defer the parse
    // to the first read — fine for correctness, but it means the parse-
    // failure warning would race with the first dashboard interaction
    // instead of landing in the boot section of the log.
    settings::init();

    // rustls 0.23 ships two CryptoProviders (aws-lc-rs + ring); since both are
    // pulled into our dep graph it refuses to pick one automatically. Pin
    // aws-lc-rs explicitly before any TLS code runs (axum-server, reqwest).
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install aws-lc-rs as the default rustls CryptoProvider");

    let cfg = match config::Config::from_env() {
        Ok(c) => Arc::new(c),
        Err(e) => {
            // Critical startup failure — emit to stderr and bail.
            // Tracing subscriber may not be ready, so eprintln! is appropriate here.
            eprintln!("hawcx-agent: failed to load config: {e}");
            std::process::exit(1);
        }
    };

    info!(
        version = env!("CARGO_PKG_VERSION"),
        port = cfg.agent_port,
        base_url = %cfg.base_url,
        "Hawcx Desktop Agent starting"
    );

    let idp = match idp_client::build(&cfg) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("hawcx-agent: failed to build IDP client: {e}");
            std::process::exit(1);
        }
    };
    // Phase A.6 — prefer the Hello-bound TpmKeyStore. If the device has no
    // KeyCredentialManager support (Win10 without Hello hardware, very old
    // installs), fall back to DpapiKeyStore so the agent still boots.
    let key_store: Arc<dyn storage::KeyStore> = match tpm::is_supported_blocking() {
        Ok(true) => match storage::TpmKeyStore::from_appdata() {
            Ok(s) => {
                info!("Using TpmKeyStore (Hello-bound key release)");
                Arc::new(s)
            }
            Err(e) => {
                eprintln!("hawcx-agent: failed to initialize TpmKeyStore: {e}");
                std::process::exit(1);
            }
        },
        Ok(false) | Err(_) => match storage::DpapiKeyStore::from_appdata() {
            Ok(s) => {
                info!("Using DpapiKeyStore (Hello unavailable; falling back)");
                Arc::new(s)
            }
            Err(e) => {
                eprintln!("hawcx-agent: failed to initialize key store: {e}");
                std::process::exit(1);
            }
        },
    };

    // Phase A.4 — install the NCrypt backend if a TPM is available.
    // On a TPM 2.0 box, the real backend wraps the Microsoft Platform
    // Crypto Provider. On TPM-less Windows we leave the OnceLock unset;
    // `ncrypt::is_available()` returns false and handlers return
    // `502 TPM_REQUIRED` for every new enrollment. (Prior revisions
    // gated this on a `HAWCX_TPM_RESIDENT_UAK` env var; PR #10 retired
    // the toggle since A.4 is now the only enrollment path.)
    //
    // An even earlier revision installed a MockBackend fallback here.
    // That silently succeeded at enrollment and broke at challenge time
    // on the next agent restart — fixed by leaving the slot empty so
    // the failure is loud and typed at the right boundary.
    match ncrypt::real::RealBackend::new() {
        Ok(b) => {
            info!("Phase A.4 NCrypt RealBackend installed (TPM-resident UAK available)");
            ncrypt::install_default(Arc::new(b));
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "TPM unavailable — /v1/setup_device_full will return 502 TPM_REQUIRED \
                 for any new enrollment. Existing A.3.1 records continue to work at \
                 challenge time via record-shape dispatch."
            );
        }
    }

    // Phase A.6 PR-2 — self-integrity gate. We capture the result on
    // AppState so /v1/health can surface it, then propagate the
    // policy decision to `restricted_mode`. Hello-gated handlers
    // refuse with 503 INTEGRITY_FAILED when restricted.
    //
    // GA prereq #9a — apply the thumbprint allowlist on top of the raw
    // WinVerifyTrust result. Today `EXPECTED_THUMBPRINTS` is empty so
    // this is a no-op (sees the raw status pass through). Once Phase
    // A.6 PR-8 lands WTHelper thumbprint extraction AND populates the
    // allowlist with the EV cert thumbprint(s), this is the gate that
    // distinguishes "signed by us" from "signed by anyone Authenticode
    // happens to trust" — see integrity.rs file-header for the full
    // semantics.
    let integrity = integrity::verify_self().apply_allowlist(integrity::EXPECTED_THUMBPRINTS);
    let restricted = integrity.enforces_restricted_mode();
    eventlog::emit(
        if restricted {
            eventlog::EventId::IntegrityFailed
        } else {
            eventlog::EventId::AgentStarted
        },
        if restricted {
            eventlog::EventSeverity::Error
        } else {
            eventlog::EventSeverity::Info
        },
        format!(
            "Hawcx Desktop Agent {} — {}",
            env!("CARGO_PKG_VERSION"),
            integrity.human_summary()
        ),
    );
    if restricted {
        error!(
            integrity = ?integrity,
            "Self-integrity check failed; agent entering restricted mode (Hello-gated handlers will refuse with 503 INTEGRITY_FAILED)"
        );
    } else {
        info!(integrity = ?integrity, "Self-integrity check passed");
    }

    // GA prereq #10 — per-session bearer token. Generated once per
    // agent process from OS-CSPRNG; mirrored into port.json so SDK
    // consumers can read it alongside the bound port + cert hash. No
    // routes mount the auth middleware yet — this PR ships the
    // plumbing so a follow-up can flip enforcement on after the SDK
    // wires reading + sending the header. See state::generate_bearer_token.
    let bearer_token = Arc::new(state::generate_bearer_token());

    let app_state = state::AppState {
        config: Arc::clone(&cfg),
        idp,
        key_store,
        app_handle: Arc::new(OnceLock::new()),
        integrity: Arc::new(integrity),
        restricted_mode: Arc::new(std::sync::atomic::AtomicBool::new(restricted)),
        bearer_token,
    };

    // Phase A.6 PR-6 — fleet-observability heartbeat. Writes
    // `%APPDATA%\Hawcx\agent\heartbeat.json` every 60s for ME EC /
    // Intune / SCCM inventory ingestion. No network by default; the
    // opt-in `HKLM\...\HeartbeatEndpoint` POST path is stubbed.
    heartbeat::spawn_heartbeat(app_state.clone());

    // Phase A.6 PR-5 — Fast User Switching / RDP-disconnect monitor.
    // Polls the agent's own session state every 60s; on Active →
    // Disconnected transition, eagerly clears wrap + presence caches
    // so the original user reconnecting always re-prompts Hello.
    // Detached task; never blocks startup.
    session_monitor::spawn_monitor();

    // Phase A.6 PR-3 — kill-switch advisory fetch, best-effort. Runs in
    // a detached task so it never blocks startup. On a deny-list match,
    // flips restricted_mode and emits Event ID 3000 AdvisoryDenied.
    // Network unreachable / 404 / signature failure all log + run
    // normally — the channel is for "we shipped a known-bad version"
    // scenarios, not general health.
    let advisory_state = app_state.clone();
    let advisory_base = cfg.base_url.clone();
    let advisory_version = env!("CARGO_PKG_VERSION").to_string();
    tauri::async_runtime::spawn(async move {
        let http = match reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "Advisory HTTP client build failed; running normally");
                return;
            }
        };
        if let Some(m) = advisories::fetch_and_check(&advisory_base, &advisory_version, &http).await
        {
            advisory_state.set_restricted(true);
            eventlog::emit(
                eventlog::EventId::AdvisoryDenied,
                eventlog::EventSeverity::Critical,
                format!(
                    "Hawcx-issued advisory denies version {}: {} (see {})",
                    advisory_version, m.reason, m.advisory_url
                ),
            );
            error!(
                version = %advisory_version,
                reason = %m.reason,
                url = %m.advisory_url,
                "Kill-switch advisory matched; agent in restricted mode (Hello-gated handlers will refuse with 503 INTEGRITY_FAILED)"
            );
        }
    });

    let tauri_cfg = Arc::clone(&cfg);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(app_state.clone())
        .invoke_handler(tauri::generate_handler![
            dashboard::dashboard_health,
            dashboard::dashboard_list_accounts,
            dashboard::dashboard_log_tail,
            dashboard::dashboard_log_dir,
            dashboard::dashboard_diagnostics_bundle,
            dashboard::dashboard_copy_to_clipboard,
            dashboard::dashboard_open_path,
            dashboard::dashboard_forget_account,
            dashboard::dashboard_lock_now,
            dashboard::dashboard_lock_and_hide,
            dashboard::dashboard_get_settings,
            dashboard::dashboard_set_settings,
            dashboard::dashboard_probe_lan_reach,
            dashboard::dashboard_probe_meta_sidecar,
        ])
        .setup(move |app| {
            // Stash the app handle so axum handlers can fire Tauri events
            // (e.g. `device-enrolled` to rebuild the tray's Accounts list).
            let _ = app_state.app_handle.set(app.app_handle().clone());

            build_tray(app, &tauri_cfg, app_state.clone())?;

            let state_for_event = app_state.clone();
            let app_for_event = app.app_handle().clone();
            app.listen("device-enrolled", move |_| {
                rebuild_tray_menu(&app_for_event, &state_for_event);
            });

            let state_for_server = app_state.clone();
            tauri::async_runtime::spawn(async move {
                // PR #46 review fix: inner `tokio::spawn` captures
                // panics into `JoinHandle::Err`. Without this, a panic
                // in axum middleware or any handler (an unwrap, an
                // `expect`, an arithmetic overflow in debug) would
                // unwind the outer future and leave `handle_server_
                // termination` un-called — the global panic hook
                // would still emit Event 1000, but `process::exit(1)`
                // would never fire and the tray would stay alive with
                // no HTTP surface.
                let join = tokio::spawn(server::run(state_for_server)).await;
                let result = coerce_server_join_result(join);
                // PR #46 review fix: call `std::process::exit(1)` not
                // `AppHandle::exit(1)`. The latter routes through
                // Tauri's `RunEvent::ExitRequested` handler which,
                // for any non-`None` code, emits `EventId::
                // AgentShutdown` (Event 1002). The SIEM crash-loop
                // invariant documented at that block requires Event
                // 1002's *absence* between two 1001s to detect a
                // crash. A degraded server-termination respawn must
                // exit *without* emitting 1002; `process::exit` skips
                // the Tauri event loop entirely.
                handle_server_termination(result, eventlog::emit, |code| std::process::exit(code));
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build tauri application")
        .run(|_app_handle, event| {
            // The agent is a tray-resident background process; closing the
            // dashboard window must NOT shut it down. Tauri's default
            // behavior fires `ExitRequested` when the last window closes,
            // which kills the whole app — including the tray icon and the
            // localhost HTTPS server. `api.prevent_exit()` suppresses that
            // path so the tray + server keep running.
            //
            // The actual quit path is the tray's `Quit` menu item, which
            // calls `app.exit(0)` directly — that bypasses this guard
            // because it's an explicit user-driven shutdown rather than a
            // window-close cascade.
            if let tauri::RunEvent::ExitRequested { code, api, .. } = event {
                if code.is_none() {
                    // No exit code = window-close cascade or platform
                    // shutdown signal. Keep the tray alive.
                    api.prevent_exit();
                } else {
                    info!("Hawcx Desktop Agent shutting down");
                    // Pair the panic-hook-emitted Event 1000 with a clean
                    // shutdown event. SIEM dashboards key on the absence
                    // of Event 1002 between Event 1001 (start) and the
                    // next 1001 to detect crash-restart loops.
                    eventlog::emit(
                        eventlog::EventId::AgentShutdown,
                        eventlog::EventSeverity::Info,
                        format!("exit_code={}", code.unwrap_or(0)),
                    );
                }
            }
        });
}

/// Coerce a `tokio::spawn(server::run(...)).await` result into a
/// `Result<(), server::ServerError>` so the panic / cancellation
/// paths reach `handle_server_termination` rather than silently
/// aborting the spawned future. PR #46 review fix — without this
/// helper, a panic inside `server::run` or anything it awaits would
/// only fire the global panic hook (Event 1000) and never call
/// `process::exit(1)`, leaving the tray alive with no HTTP surface.
fn coerce_server_join_result(
    join: Result<Result<(), server::ServerError>, tokio::task::JoinError>,
) -> Result<(), server::ServerError> {
    match join {
        Ok(inner) => inner,
        Err(join_err) if join_err.is_panic() => {
            let payload = join_err.into_panic();
            // Panic payloads are commonly `String` or `&'static str`;
            // fall back to a debug placeholder for anything else so
            // the supervisor signal still carries a sentinel.
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&'static str>()
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| "<non-string panic payload>".to_string());
            Err(server::ServerError::Panicked(format!(
                "server task panicked: {msg}"
            )))
        }
        Err(join_err) => Err(server::ServerError::Panicked(format!(
            "server task cancelled or aborted: {join_err}"
        ))),
    }
}

/// React to the localhost HTTPS server task ending. Both `Ok` and
/// `Err` returns from `server::run` are unexpected: `axum_server::
/// serve(...).await` should loop forever until the process exits.
/// Any return path means the tray is alive with no HTTP surface,
/// which is degraded enough to warrant a supervisor respawn.
///
/// IVV resilience finding (PR #46): the previous handler swallowed
/// `Err(e)` to a `tracing::error!` call and silently dropped `Ok`,
/// leaving the tray icon visible while every SDK call timed out. The
/// fix is to emit Event ID 1000 (`AgentPanic`) — the same trigger the
/// Scheduled Task watches — and then exit non-zero so the supervisor
/// can relaunch a fresh process with a fresh server.
///
/// `emit_event` and `exit_process` are injected so the unit tests can
/// assert behavior without spawning Tauri or touching the real Event
/// Log. Production wiring lives at the `tauri::async_runtime::spawn`
/// call site in `main()`.
fn handle_server_termination<E, X>(
    result: Result<(), server::ServerError>,
    emit_event: E,
    exit_process: X,
) where
    E: FnOnce(eventlog::EventId, eventlog::EventSeverity, String),
    X: FnOnce(i32),
{
    let body = match result {
        Ok(()) => "server::run returned Ok unexpectedly; the serve loop \
                   is supposed to run until process exit"
            .to_string(),
        Err(e) => format!("server::run terminated with error: {e}"),
    };
    error!(
        message = %body,
        "Localhost HTTPS server terminated; signaling exit so the \
         Scheduled Task supervisor respawns a fresh agent"
    );
    emit_event(
        eventlog::EventId::AgentPanic,
        eventlog::EventSeverity::Critical,
        body,
    );
    exit_process(1);
}

/// The directory the agent writes log files into:
/// `%LOCALAPPDATA%\Hawcx\agent\logs\`. Returned separately from the
/// per-day file name so callers that need either piece can pick what
/// they actually want without re-implementing the join.
pub(crate) fn agent_log_dir() -> Option<std::path::PathBuf> {
    Some(
        dirs::data_local_dir()?
            .join("Hawcx")
            .join("agent")
            .join("logs"),
    )
}

/// Static prefix for daily-rotated log files. The `tracing_appender::
/// rolling::daily` appender appends `.YYYY-MM-DD` to this prefix at
/// write time, so on disk the files are named `agent.log.2026-05-21`.
pub(crate) const AGENT_LOG_PREFIX: &str = "agent.log";

/// Path to the agent's current text log under `%LOCALAPPDATA%\Hawcx\
/// agent\logs\`. Returns `None` only if `%LOCALAPPDATA%` can't be
/// resolved (no env var, locked-down profile) — once the dir is
/// resolvable, this function always returns `Some`, even when no
/// log file has been written yet. The "no file yet" case returns
/// the legacy static path so the tray's "Open log file" surface can
/// still emit a sensible "no log yet" notification rather than
/// receiving a `None` and short-circuiting into the dir-fallback.
///
/// Fix #3 (IVV resilience): files are now rotated daily via
/// `tracing_appender::rolling::daily`, so the live file is named
/// `agent.log.YYYY-MM-DD` rather than the legacy static `agent.log`.
/// This function scans the log dir for the lexically-largest dated
/// suffix (date-wise newest) and returns that path. Legacy hosts
/// with only the static `agent.log` left over from pre-rotation
/// builds fall back to it — a one-time bridge until the first daily
/// rotation kicks in.
///
/// The tray's "Open log file" entry handles `None` by opening the
/// nearest existing logs directory; if no file exists yet it surfaces
/// a "no log yet" notification rather than mkdir'ing over the path.
pub(crate) fn agent_log_path() -> Option<std::path::PathBuf> {
    let dir = agent_log_dir()?;
    if let Some(latest) = find_latest_log_file(&dir, AGENT_LOG_PREFIX) {
        return Some(latest);
    }
    // Bridge for in-place upgrades: agents that ran the pre-rotation
    // build have a static `agent.log` sitting in the dir. Surface it
    // until the next daily rotation lands.
    let legacy = dir.join(AGENT_LOG_PREFIX);
    if legacy.is_file() {
        return Some(legacy);
    }
    // Pre-first-write: return the legacy path so the tray's "Open
    // log file" handler can still report a sensible "no log yet" — a
    // None here would short-circuit the dir-fallback in that handler.
    Some(legacy)
}

/// Scan a directory for files named `{prefix}.{date}` and return the
/// path with the lexically-largest date suffix. Because the appender
/// uses ISO-8601 `YYYY-MM-DD` strings, lexical order matches calendar
/// order. Returns `None` when the directory doesn't exist, can't be
/// read, or contains no matching files. Pure-data design so the
/// behavior can be unit-tested without spawning `tracing_appender`.
pub(crate) fn find_latest_log_file(
    dir: &std::path::Path,
    prefix: &str,
) -> Option<std::path::PathBuf> {
    let read = std::fs::read_dir(dir).ok()?;
    let suffix_prefix = format!("{prefix}.");
    let mut best: Option<(String, std::path::PathBuf)> = None;
    for entry in read.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(date_part) = name.strip_prefix(&suffix_prefix) else {
            continue;
        };
        // Guard against `agent.log.tmp` or similar non-date suffixes.
        if !is_iso_date(date_part) {
            continue;
        }
        let candidate = (date_part.to_string(), path);
        best = Some(match best {
            Some((best_date, best_path)) if best_date >= candidate.0 => (best_date, best_path),
            _ => candidate,
        });
    }
    best.map(|(_, p)| p)
}

/// Number of past days of daily-rotated log files to keep on disk.
/// PR #47 (IVV resource-leak follow-on to PR #46's rotation work):
/// 14 days is roughly aligned with a typical support-ticket window
/// (long enough to cover "issue happened last week") while keeping
/// the on-disk footprint bounded. Operators can override via a
/// follow-up admin-policy hook if needed; for now the constant is
/// frozen in code.
pub(crate) const AGENT_LOG_RETENTION_DAYS: u32 = 14;

/// Pure-data prune selector. Returns the names of files in
/// `file_names` that match `{prefix}.{YYYY-MM-DD}` and whose date
/// strings sort lexically *strictly less than* `cutoff_iso`. ISO-
/// 8601 date strings sort calendar-correctly so the string compare
/// is sound. Files at the exact cutoff are kept (boundary semantics:
/// "files older than `retention_days` are pruned").
pub(crate) fn select_log_files_to_prune(
    file_names: impl Iterator<Item = String>,
    prefix: &str,
    cutoff_iso: &str,
) -> Vec<String> {
    let suffix_prefix = format!("{prefix}.");
    file_names
        .filter_map(|name| {
            let date_part = name.strip_prefix(&suffix_prefix)?;
            if !is_iso_date(date_part) {
                return None;
            }
            if date_part < cutoff_iso {
                Some(name)
            } else {
                None
            }
        })
        .collect()
}

/// Compute the ISO-8601 cutoff date string for "today minus
/// `retention_days`." Files dated strictly earlier than this are
/// eligible for pruning. Uses `time::Date` arithmetic so month and
/// year rollovers are handled correctly.
pub(crate) fn cutoff_date_iso(now_utc: time::OffsetDateTime, retention_days: u32) -> String {
    let today = now_utc.date();
    let cutoff = today - time::Duration::days(retention_days as i64);
    format!(
        "{:04}-{:02}-{:02}",
        cutoff.year(),
        u8::from(cutoff.month()),
        cutoff.day()
    )
}

/// Remove daily-rotated log files older than `retention_days`.
/// Returns the number of files successfully deleted. Failures (locked
/// files, ACL denials) are logged at warn level and counted as not-
/// deleted; the function never errors out — log retention is a
/// best-effort housekeeping task, not a load-bearing startup step.
pub(crate) fn prune_old_log_files(
    dir: &std::path::Path,
    prefix: &str,
    retention_days: u32,
    now_utc: time::OffsetDateTime,
) -> usize {
    let cutoff = cutoff_date_iso(now_utc, retention_days);
    let Ok(read) = std::fs::read_dir(dir) else {
        return 0;
    };
    let file_names: Vec<String> = read
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
        .collect();
    let to_delete = select_log_files_to_prune(file_names.into_iter(), prefix, &cutoff);
    let mut count = 0;
    for name in to_delete {
        let path = dir.join(&name);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                count += 1;
                tracing::debug!(
                    path = %path.display(),
                    "log retention: pruned old daily file"
                );
            }
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "log retention: remove_file failed; will retry next startup"
                );
            }
        }
    }
    if count > 0 {
        tracing::info!(
            removed = count,
            cutoff = %cutoff,
            retention_days,
            "log retention: pruned old daily log files"
        );
    }
    count
}

/// `YYYY-MM-DD` shape gate. Doesn't validate calendar correctness — a
/// `2026-13-99` would still pass — because the appender controls the
/// naming and we only need to keep stray `.tmp` / `.bak` suffixes out
/// of the candidate set. Calendar-correctness is the appender's job.
fn is_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 {
        return false;
    }
    bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(|b| b.is_ascii_digit())
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[8..].iter().all(|b| b.is_ascii_digit())
}

/// Holds the non-blocking file-appender's worker guard for the lifetime
/// of the process. Dropping the guard flushes pending writes and stops
/// the worker; parking it in a static `OnceLock` keeps the appender
/// alive until process exit.
static LOG_GUARD: std::sync::OnceLock<tracing_appender::non_blocking::WorkerGuard> =
    std::sync::OnceLock::new();

fn init_tracing() {
    let level = std::env::var("HAWCX_AGENT_LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));

    // Tee tracing to both stdout (developer terminal) and a daily-
    // rotated file under %LOCALAPPDATA%\Hawcx\agent\logs\, named
    // agent.log.YYYY-MM-DD per `tracing_appender::rolling::daily`
    // (so the tray's "Open log file" entry has something to show).
    // `agent_log_path()` resolves the *current* day's file via
    // `find_latest_log_file`. If the directory can't be created or
    // the file can't be opened, log only to stdout — never block
    // startup on a cosmetic logging path.
    //
    // **Format split**: the file layer emits structured JSON (one event
    // per line) for SIEM ingest (Splunk / Sentinel / QRadar Forwarder)
    // and machine-readable incident triage. The stdout layer keeps the
    // `.compact()` text format so a developer running `cargo tauri dev`
    // still gets human-readable output to scan. IVV finding #7
    // remediation — pairs with the `email_hash =` substitution at every
    // handler call site that previously logged `email = %req.email`.
    let file_layer = agent_log_dir().and_then(|dir| {
        std::fs::create_dir_all(&dir).ok()?;
        // Fix #3 (IVV resilience): daily rotation. The previous
        // `rolling::never` reused one file forever; a long-running
        // agent could grow `agent.log` to hundreds of MB before
        // anyone noticed. `rolling::daily` produces one file per
        // calendar day named `{prefix}.YYYY-MM-DD`. Trimming /
        // retention is a follow-up — for now disk fills more slowly
        // and inventory queries can target one day's bucket.
        let appender = tracing_appender::rolling::daily(dir, AGENT_LOG_PREFIX);
        let (writer, guard) = tracing_appender::non_blocking(appender);
        let _ = LOG_GUARD.set(guard);
        Some(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(false)
                .with_target(true)
                .json(),
        )
    });

    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let stdout_layer = tracing_subscriber::fmt::layer().with_target(true).compact();
    tracing_subscriber::registry()
        .with(filter)
        .with(stdout_layer)
        .with(file_layer)
        .init();
}

/// Per-account submenu item id format. Matches `forget:<sha256(email|cfg)>`.
const FORGET_PREFIX: &str = "forget:";

fn build_tray(app: &tauri::App, cfg: &config::Config, state: state::AppState) -> tauri::Result<()> {
    let menu = build_menu(app.app_handle(), &state, cfg)?;

    // Tooltip mirrors the icon state in plain text — screen-readers and
    // hover users get the same signal as the visual badge.
    let tpm_status = if ncrypt::is_available() {
        "TPM ready"
    } else {
        "TPM unavailable"
    };
    let tooltip = format!(
        "Hawcx Agent v{} (127.0.0.1:{}) — {}",
        env!("CARGO_PKG_VERSION"),
        cfg.agent_port,
        tpm_status,
    );

    // Pick the right icon based on TPM availability so the tray tells
    // the user *something* before they even click. Failing to render
    // the dynamic icon falls back to the bundle's default — never let
    // a cosmetic issue block startup.
    let icon = if ncrypt::is_available() {
        tray_icon::default_icon().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "Failed to load default tray icon; falling back to bundle icon");
            app.default_window_icon()
                .expect("bundle.icon must be set in tauri.conf.json")
                .clone()
        })
    } else {
        tray_icon::tpm_unavailable_icon().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "Failed to render TPM-unavailable tray icon; falling back to bundle icon");
            app.default_window_icon()
                .expect("bundle.icon must be set in tauri.conf.json")
                .clone()
        })
    };

    let state_for_events = state.clone();
    let _tray = TrayIconBuilder::with_id("hawcx-agent")
        .icon(icon)
        .menu(&menu)
        .tooltip(tooltip)
        .on_menu_event(move |app, event| {
            handle_menu_event(app, &state_for_events, event.id.as_ref());
        })
        .build(app)?;

    Ok(())
}

fn build_menu(
    app: &AppHandle,
    state: &state::AppState,
    cfg: &config::Config,
) -> tauri::Result<Menu<tauri::Wry>> {
    let status_label =
        MenuItem::with_id(app, "status", "Hawcx Agent: Running", false, None::<&str>)?;
    let accounts_submenu = build_accounts_submenu(app, state)?;
    let lock = MenuItem::with_id(
        app,
        "lock-now",
        "Lock now (force Hello next op)",
        true,
        None::<&str>,
    )?;
    let open_folder =
        MenuItem::with_id(app, "open-folder", "Open agent folder", true, None::<&str>)?;
    let open_log = MenuItem::with_id(app, "open-log", "Open log file", true, None::<&str>)?;
    let copy_diagnostics = MenuItem::with_id(
        app,
        "copy-diagnostics",
        "Copy diagnostics to clipboard",
        true,
        None::<&str>,
    )?;
    let show_status = MenuItem::with_id(app, "show-status", "Show status", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    // Dark-merge: only render "Open dashboard" when the toggle is on.
    // PR-2 flips the default; PR-3 retires the toggle entirely.
    let open_dashboard = if cfg.dashboard_enabled {
        Some(MenuItem::with_id(
            app,
            "open-dashboard",
            "Open dashboard… (requires Hello)",
            true,
            None::<&str>,
        )?)
    } else {
        None
    };
    let mut builder = MenuBuilder::new(app)
        .item(&status_label)
        .separator()
        .item(&accounts_submenu)
        .separator();
    if let Some(open_dashboard) = open_dashboard.as_ref() {
        builder = builder.item(open_dashboard).separator();
    }
    builder
        .item(&lock)
        .item(&open_folder)
        .item(&open_log)
        .item(&copy_diagnostics)
        .item(&show_status)
        .separator()
        .item(&quit)
        .build()
}

/// `Accounts ▸` submenu. Each row is one enrolled `(config_id, email)`;
/// clicking the row deletes that record (DPAPI/TPM blob + meta sidecar).
fn build_accounts_submenu(
    app: &AppHandle,
    state: &state::AppState,
) -> tauri::Result<Submenu<tauri::Wry>> {
    let mut builder = SubmenuBuilder::new(app, "Accounts");

    match state.key_store.list_accounts() {
        Ok(accounts) if accounts.is_empty() => {
            let empty = MenuItem::with_id(
                app,
                "no-accounts",
                "(no accounts enrolled)",
                false,
                None::<&str>,
            )?;
            builder = builder.item(&empty);
        }
        Ok(accounts) => {
            // Header explains what clicking a row does. Post-A.3 the agent
            // is the canonical UAK store, so Forget DOES wipe the agent's
            // wrapped DeviceRecord (.dev) AND the TPM-resident NCrypt key
            // (A.4 records). What it does NOT touch is the IDP's
            // server-side trusted-device row — sign-in elsewhere keeps
            // working until the device is also revoked through the IDP
            // admin console. See CLAUDE.md "Three independent enrollment
            // stores" + "Phase A.3 — agent as canonical UAK store".
            let header = MenuItem::with_id(
                app,
                "accounts-header",
                "Click to remove from this picker (local only):",
                false,
                None::<&str>,
            )?;
            builder = builder.item(&header).separator();
            let now_ms = crate::crypto::now_ms();
            for a in accounts {
                let id = forget_id_for(&a.config_id, &a.email);
                let last_used = format_relative_time(now_ms, a.last_used_at_ms);
                let label = format!("{} ({}) — {}", a.email, short_id(&a.config_id), last_used,);
                let item = MenuItem::with_id(app, id, label, true, None::<&str>)?;
                builder = builder.item(&item);
            }
        }
        Err(e) => {
            error!(error = %e, "Failed to list accounts for tray menu");
            let err_item = MenuItem::with_id(
                app,
                "accounts-error",
                "(failed to read accounts)",
                false,
                None::<&str>,
            )?;
            builder = builder.item(&err_item);
        }
    }
    builder.build()
}

fn forget_id_for(config_id: &str, email: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(email.as_bytes());
    h.update(b"|");
    h.update(config_id.as_bytes());
    let digest = h.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{FORGET_PREFIX}{hex}")
}

fn short_id(s: &str) -> String {
    if s.len() <= 10 {
        s.to_string()
    } else {
        format!("{}…", &s[..8])
    }
}

/// Format a "X ago" suffix for a tray-picker row from a Unix-millis past
/// timestamp. Returns "just now" inside the first minute, "Nm" / "Nh"
/// for short windows, and an absolute date for anything older than a
/// week. Returns "—" when `past_ms <= 0` (records that predate the
/// timestamp field).
fn format_relative_time(now_ms: i64, past_ms: i64) -> String {
    if past_ms <= 0 || now_ms <= past_ms {
        // Treat unknown / future timestamps as missing data rather than
        // producing nonsense like "0m ago" or negative durations.
        return "—".to_string();
    }
    let delta_secs = (now_ms - past_ms) / 1000;
    if delta_secs < 60 {
        return "just now".to_string();
    }
    let mins = delta_secs / 60;
    if mins < 60 {
        return format!("{mins}m ago");
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{hours}h ago");
    }
    let days = hours / 24;
    if days < 7 {
        return format!("{days}d ago");
    }
    // Anything older than a week is just a calendar date — relative
    // resolution past that point is more confusing than helpful.
    let secs_unix = past_ms / 1000;
    let dt = time::OffsetDateTime::from_unix_timestamp(secs_unix)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day()
    )
}

fn handle_menu_event(app: &AppHandle, state: &state::AppState, id: &str) {
    match id {
        "quit" => {
            info!("Quit selected from tray menu");
            app.exit(0);
        }
        "lock-now" => {
            let cleared_wrap = tpm::clear_wrap_cache();
            biometric::clear_presence_cache();
            info!(cleared_wrap, "Wrap + presence caches cleared via Lock now");
            notify(
                app,
                "Hawcx Agent — Locked",
                "Presence cache cleared. The next sign-in will re-prompt Windows Hello.",
            );
        }
        "open-folder" => {
            let path = dirs::config_dir()
                .map(|p| p.join("Hawcx").join("agent"))
                .unwrap_or_default();
            info!(path = %path.display(), "Opening agent folder");
            if let Err(e) = open_path(app, &path) {
                error!(error = ?e, "Failed to open agent folder");
                notify(app, "Hawcx Agent", &format!("Couldn't open folder: {e}"));
            }
        }
        "open-log" => {
            // Two failure modes here, both surfaced as a notification
            // rather than silently falling back:
            //
            // - agent_log_path() returns None: the OS won't tell us where
            //   LOCALAPPDATA lives. There's nothing else to do.
            // - The file doesn't exist yet: `init_tracing` couldn't open
            //   it, OR no `tracing` event has been written and flushed
            //   yet. In either case, opening a non-existent path with
            //   `open_path` (which auto-mkdirs) would create a *directory*
            //   named `agent.log`, which is worse than the original
            //   problem. Surface the absence honestly instead.
            //
            // The fallback uses `dirs::data_local_dir()` (matches
            // `agent_log_path`'s base) — `dirs::config_dir()` returns
            // %APPDATA% on Windows which is a different folder entirely
            // and has no `logs/` subdirectory.
            let Some(path) = agent_log_path() else {
                let logs_dir = dirs::data_local_dir()
                    .map(|p| p.join("Hawcx").join("agent").join("logs"))
                    .unwrap_or_default();
                info!(
                    path = %logs_dir.display(),
                    "agent_log_path None; opening logs directory instead"
                );
                if let Err(e) = open_path(app, &logs_dir) {
                    error!(error = ?e, "Failed to open logs directory");
                    notify(app, "Hawcx Agent", &format!("Couldn't open logs: {e}"));
                }
                return;
            };
            if !path.is_file() {
                info!(path = %path.display(), "log file does not exist yet");
                notify(
                    app,
                    "Hawcx Agent — No log yet",
                    "The agent hasn't written any log entries yet. \
                     Sign in once or restart the agent and try again.",
                );
                return;
            }
            info!(path = %path.display(), "Opening log file");
            if let Err(e) = open_path(app, &path) {
                error!(error = ?e, "Failed to open log file");
                notify(app, "Hawcx Agent", &format!("Couldn't open log: {e}"));
            }
        }
        "copy-diagnostics" => match build_diagnostics_bundle(state) {
            Ok(bundle) => match copy_to_clipboard(&bundle) {
                Ok(()) => {
                    info!(bytes = bundle.len(), "Diagnostics copied to clipboard");
                    notify(
                        app,
                        "Hawcx Agent — Diagnostics copied",
                        "Paste into a support ticket or GitHub issue. \
                             No emails or key bytes are included; \
                             account identifiers are hashed.",
                    );
                }
                Err(e) => {
                    error!(error = %e, "Failed to copy diagnostics to clipboard");
                    notify(
                        app,
                        "Hawcx Agent — Copy failed",
                        &format!("Couldn't reach the clipboard: {e}"),
                    );
                }
            },
            Err(e) => {
                error!(error = %e, "Failed to assemble diagnostics bundle");
                notify(
                    app,
                    "Hawcx Agent — Diagnostics failed",
                    &format!("Couldn't build the bundle: {e}"),
                );
            }
        },
        "show-status" => {
            show_status(app, state);
        }
        "open-dashboard" => {
            // Hello-gated dashboard window. Spawn async — verify_user_presence
            // is async because it crosses to the WinRT executor on Windows.
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(e) = open_dashboard(&app_handle).await {
                    error!(error = %e, "open_dashboard failed");
                    notify(
                        &app_handle,
                        "Hawcx Agent",
                        &format!("Couldn't open dashboard: {e}"),
                    );
                }
            });
        }
        other if other.starts_with(FORGET_PREFIX) => {
            let target = &other[FORGET_PREFIX.len()..];
            forget_account_by_hash(app, state, target);
        }
        _ => {} // ignore disabled labels
    }
}

/// Open (or focus) the Hello-gated dashboard window. The Hello prompt
/// always fires on first open per session — `verify_user_presence`
/// uses the universal cache key, separate from per-account caches, so
/// a recent sign-in for `(config_id, email)` does NOT satisfy this gate
/// (under PerAccount scope; Universal scope collapses both keys, so a
/// recent per-account Hello will satisfy the dashboard gate too).
/// Subsequent opens within the configured presence TTL (default 60s,
/// see settings.rs) skip the prompt.
async fn open_dashboard(app: &AppHandle) -> Result<(), String> {
    use tauri::{WebviewUrl, WebviewWindowBuilder};

    biometric::verify_user_presence("Open Hawcx Agent dashboard")
        .await
        .map_err(|e| format!("Hello declined: {e}"))?;

    // Singleton: focus existing window if present (don't spawn a second).
    if let Some(existing) = app.get_webview_window(dashboard::DASHBOARD_WINDOW_LABEL) {
        existing.show().map_err(|e| e.to_string())?;
        existing.set_focus().map_err(|e| e.to_string())?;
        return Ok(());
    }

    let window = WebviewWindowBuilder::new(
        app,
        dashboard::DASHBOARD_WINDOW_LABEL,
        WebviewUrl::App("dashboard/index.html".into()),
    )
    .title("Hawcx Agent — Dashboard")
    .inner_size(1024.0, 720.0)
    .min_inner_size(720.0, 480.0)
    .visible(true)
    .resizable(true)
    .build()
    .map_err(|e| format!("Window build failed: {e}"))?;

    // Defense-in-depth idle watchdog. The JS side has the primary
    // user-configurable timer (1-30 min via Settings) + the
    // dashboard_lock_and_hide IPC; if the JS bundle ever stalls
    // (devtools-paused, infinite loop, etc.) the Rust side also clears
    // the presence cache when the window has been blurred for long
    // enough — see install_dashboard_idle_watchdog for the chosen
    // backstop value and rationale. Whichever fires first wins.
    install_dashboard_idle_watchdog(&window);

    info!("Dashboard window opened (Hello passed)");
    Ok(())
}

/// Watch for the dashboard window losing focus; if it stays blurred for
/// `DASHBOARD_BLUR_LOCKOUT_SECS`, clear the universal presence cache so
/// the next dashboard interaction (or open) requires fresh Hello.
/// Re-arm on any `Focused(true)` event.
fn install_dashboard_idle_watchdog(window: &tauri::WebviewWindow) {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tauri::{Manager, WindowEvent};

    /// 10 minutes. The JS-side timer is user-configurable (1-30 min via
    /// Settings); 10 min is the chosen Rust backstop because it covers
    /// the default JS setting (5 min) AND clamps unbounded idle if the
    /// user picks a longer JS timeout. Whichever fires first wins.
    const DASHBOARD_BLUR_LOCKOUT_SECS: u64 = 10 * 60;

    // Generation counter: each blur event increments the counter and
    // schedules a delayed task that no-ops if the counter changed (i.e.
    // the window regained focus, was hidden, or was destroyed before
    // the timer fired). `Focused(true)`, `Destroyed`, and the explicit
    // hide path (`dashboard_lock_and_hide`) all bump the counter so
    // every prior pending watchdog is invalidated.
    let blur_gen = Arc::new(AtomicU64::new(0));
    let app = window.app_handle().clone();

    let blur_gen_inner = Arc::clone(&blur_gen);
    window.on_window_event(move |event| {
        match event {
            WindowEvent::Focused(false) => {
                let g = blur_gen_inner.fetch_add(1, Ordering::SeqCst) + 1;
                let app2 = app.clone();
                let gen_check = Arc::clone(&blur_gen_inner);
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(DASHBOARD_BLUR_LOCKOUT_SECS)).await;
                    if gen_check.load(Ordering::SeqCst) != g {
                        return; // window refocused / hidden / destroyed before timer fired
                    }
                    biometric::clear_presence_cache();
                    if let Some(w) = app2.get_webview_window(dashboard::DASHBOARD_WINDOW_LABEL) {
                        let _ = w.hide();
                    }
                    info!(
                        "Dashboard idle-locked via blur watchdog ({DASHBOARD_BLUR_LOCKOUT_SECS}s)"
                    );
                });
            }
            // Re-arming events. Bumping the generation invalidates any
            // pending blur-watchdog task so it no-ops when its 10-min
            // sleep completes. Without this, stacked timers fire 10 min
            // after their respective blur events even if the user
            // returned, signed in, and walked away again — periodically
            // nuking the presence cache mid-session.
            WindowEvent::Focused(true) | WindowEvent::Destroyed => {
                blur_gen_inner.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
    });
}

fn forget_account_by_hash(app: &AppHandle, state: &state::AppState, target_hash: &str) {
    let accounts = match state.key_store.list_accounts() {
        Ok(a) => a,
        Err(e) => {
            error!(error = %e, "list_accounts failed during forget");
            return;
        }
    };
    let Some(matched) = accounts
        .into_iter()
        .find(|a| forget_id_for(&a.config_id, &a.email) == format!("{FORGET_PREFIX}{target_hash}"))
    else {
        info!(target_hash, "No matching account to forget");
        return;
    };
    let cfg = matched.config_id.clone();
    let email = matched.email.clone();

    // Phase A.4 — capture the TPM key name (if this is an A.4 record) so
    // we can wipe the NCrypt-resident UAK alongside the encrypted blob.
    let tpm_name = state
        .key_store
        .load_device_record(&cfg, &email)
        .map(|r| r.tpm_key_handle_name)
        .unwrap_or_default();

    match state.key_store.delete_device_record(&cfg, &email) {
        Ok(()) => {
            info!(
                email_hash = %redact_email(&email),
                config_id = %cfg,
                "Device record deleted via tray Forget"
            );
            if !tpm_name.is_empty() {
                if let Err(e) = state.key_store.delete_tpm_key(&tpm_name) {
                    tracing::warn!(
                        error = %e,
                        name = %tpm_name,
                        "delete_tpm_key failed during tray Forget; TPM key may remain"
                    );
                }
            }
            notify(
                app,
                "Hawcx Agent — Removed from picker",
                &format!(
                    "{} no longer appears in the picker on this device. Server-side trust still stands; sign-in elsewhere is unaffected.",
                    email
                ),
            );
            // Rebuild menu so the row disappears.
            rebuild_tray_menu(app, state);
        }
        Err(e) => {
            error!(error = %e, "delete_device_record failed");
            notify(app, "Hawcx Agent", &format!("Couldn't forget account: {e}"));
        }
    }
}

fn rebuild_tray_menu(app: &AppHandle, state: &state::AppState) {
    if let Some(tray) = app.tray_by_id("hawcx-agent") {
        match build_menu(app, state, &state.config) {
            Ok(menu) => {
                if let Err(e) = tray.set_menu(Some(menu)) {
                    error!(error = ?e, "Failed to swap tray menu");
                }
            }
            Err(e) => error!(error = ?e, "Failed to build new tray menu"),
        }
    }
}

/// Hashes an email + truncates to the first 12 hex chars, matching the
/// `_hash` shorthand used elsewhere. 12 chars is enough to disambiguate
/// records on a single machine without leaking the address.
///
/// Canonicalization MUST match `zka_a4::compute_uak_name`'s — both use
/// `to_ascii_lowercase()` on the trimmed bytes, *not* `to_lowercase()`.
/// `to_lowercase()` is locale-dependent (e.g. Turkish dotted-i) so a
/// machine in a tr_TR locale would hash `İ@example.com` to a different
/// digest in this function than the on-disk NCrypt key name uses, and
/// an operator correlating `email_hash=` rows in a diagnostics paste
/// against on-disk artifacts would get false negatives. ASCII-fold
/// gives byte-stable hashing across locales.
pub(crate) fn redact_email(email: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest: [u8; 32] = Sha256::digest(email.trim().to_ascii_lowercase().as_bytes()).into();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..12].to_string()
}

/// Assemble a redacted text bundle the user can paste into a support
/// ticket. Includes agent build identity, env (TPM / Hello), per-record
/// summary (hashed email, truncated config_id prefix, last-used relative
/// time), and a bounded tail of the agent's log file. Phase per record
/// (A.3.1 vs A.4) is *not* surfaced — that would require loading each
/// `DeviceRecord` which fires Hello on TpmKeyStore. Excludes anything
/// covered by spec §4.10 (private keys, decrypted material, signature
/// bytes, full challenges); `tracing` is the source, so per-line
/// discipline is already enforced upstream of this code.
pub(crate) fn build_diagnostics_bundle(state: &state::AppState) -> Result<String, String> {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(4096);

    let now_ms = crate::crypto::now_ms();

    let _ = writeln!(out, "Hawcx Desktop Agent — diagnostics");
    let _ = writeln!(out, "==================================");
    let _ = writeln!(out, "version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        out,
        "config_id (prefix): {}",
        short_id(&state.config.config_id)
    );
    let _ = writeln!(out, "base_url: {}", state.config.base_url);
    let _ = writeln!(out, "port: 127.0.0.1:{}", state.config.agent_port);
    let _ = writeln!(
        out,
        "tpm_supported (KeyCredentialManager): {}",
        tpm::is_supported_blocking().unwrap_or(false)
    );
    let _ = writeln!(
        out,
        "ncrypt_real_backend_installed: {}",
        ncrypt::is_available()
    );
    // `last_presence_seconds` returns None when the most-recent Hello
    // is older than the configured presence-cache TTL — not "never fired
    // since startup." Surface the configured TTL alongside so an
    // operator reading the bundle can tell why a recent sign-in might
    // not show up here.
    let settings = settings::current();
    match biometric::last_presence_seconds() {
        Some(s) => {
            let _ = writeln!(out, "last_hello_age_seconds: {s}");
        }
        None => {
            let _ = writeln!(
                out,
                "last_hello_age_seconds: (no Hello within last {}s presence TTL)",
                settings.presence_ttl_secs
            );
        }
    }
    let _ = writeln!(
        out,
        "presence_cache_ttl_secs: {}",
        settings.presence_ttl_secs
    );
    let _ = writeln!(out, "presence_cache_scope: {:?}", settings.presence_scope);

    let _ = writeln!(out);
    let _ = writeln!(out, "Accounts");
    let _ = writeln!(out, "--------");
    match state.key_store.list_accounts() {
        Ok(accounts) => {
            let _ = writeln!(out, "accounts: {}", accounts.len());
            // Group by phase via a record-shape proxy: A.4 records have
            // their last_used populated post-PR-#12 and are sorted MRU
            // first. We can't tell phase without loading each record
            // (which fires Hello on TpmKeyStore) — emit a count summary
            // and per-row hashes only.
            for a in &accounts {
                let _ = writeln!(
                    out,
                    "  email_hash={}  cfg={}  last_used={}",
                    redact_email(&a.email),
                    short_id(&a.config_id),
                    format_relative_time(now_ms, a.last_used_at_ms),
                );
            }
        }
        Err(e) => {
            let _ = writeln!(out, "list_accounts failed: {e}");
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "Recent log lines (tail of agent.log)");
    let _ = writeln!(out, "------------------------------------");
    match read_log_tail(50) {
        Ok(lines) if lines.is_empty() => {
            let _ = writeln!(out, "(no log lines available — file empty or absent)");
        }
        Ok(lines) => {
            for line in lines {
                let _ = writeln!(out, "{line}");
            }
        }
        Err(e) => {
            let _ = writeln!(out, "(could not read log file: {e})");
        }
    }

    Ok(out)
}

/// Read the last `n` lines from the agent's log file. Returns an empty
/// vec when the file doesn't exist (e.g. logging path couldn't be
/// resolved at startup).
///
/// Bounded by `READ_LOG_TAIL_MAX_BYTES`: the file appender uses
/// `rolling::never` (no rotation), so on a long-running agent the file
/// can grow past hundreds of megabytes. Reading the whole file just to
/// pull the last N lines on every "Copy diagnostics" tray click is a
/// non-trivial cost on the menu-event thread. Instead we open the file,
/// seek to (len - 64 KiB), and scan forward — that's enough to cover
/// 50 lines of structured tracing output (~200 bytes/line is typical)
/// while keeping the read off the unbounded path.
pub(crate) fn read_log_tail(n: usize) -> Result<Vec<String>, String> {
    use std::io::{Read, Seek, SeekFrom};

    /// 64 KiB window into the tail. At ~200 bytes per `tracing` line,
    /// that comfortably covers the default 50-line bundle plus headroom
    /// for long entries. Tunable here if `n` ever needs to grow.
    const READ_LOG_TAIL_MAX_BYTES: u64 = 64 * 1024;

    let Some(path) = agent_log_path() else {
        return Ok(Vec::new());
    };
    if !path.is_file() {
        return Ok(Vec::new());
    }

    let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    let read_from = len.saturating_sub(READ_LOG_TAIL_MAX_BYTES);
    file.seek(SeekFrom::Start(read_from))
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::with_capacity(READ_LOG_TAIL_MAX_BYTES.min(len) as usize);
    file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;

    // If we started mid-line (i.e. didn't begin at byte 0), drop the
    // first partial line so the bundle never opens with `…og message`.
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = if read_from == 0 {
        text.lines().map(|s| s.to_string()).collect()
    } else {
        text.lines().skip(1).map(|s| s.to_string()).collect()
    };
    let start = lines.len().saturating_sub(n);
    Ok(lines[start..].to_vec())
}

fn copy_to_clipboard(text: &str) -> Result<(), String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    clipboard.set_text(text).map_err(|e| e.to_string())
}

fn show_status(app: &AppHandle, state: &state::AppState) {
    let cfg = &state.config;
    let accounts = state
        .key_store
        .list_accounts()
        .map(|a| a.len())
        .unwrap_or(0);
    let tpm = tpm::is_supported_blocking().unwrap_or(false);
    let presence = biometric::last_presence_seconds()
        .map(|s| format!("verified {s}s ago"))
        .unwrap_or_else(|| "not verified".to_string());
    let body = format!(
        "v{} · 127.0.0.1:{}\nKeystore: {}\nTenant: {}\nAccounts: {}\nHello: {} ({})",
        env!("CARGO_PKG_VERSION"),
        cfg.agent_port,
        if tpm {
            "TpmKeyStore (Hello-bound)"
        } else {
            "DpapiKeyStore (fallback)"
        },
        short_id(&cfg.config_id),
        accounts,
        if tpm { "available" } else { "unavailable" },
        presence,
    );
    notify(app, "Hawcx Agent — Status", &body);
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    let result = app.notification().builder().title(title).body(body).show();
    if let Err(e) = result {
        error!(error = ?e, "notification show failed");
    }
}

fn open_path(app: &AppHandle, path: &std::path::Path) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    if !path.exists() {
        std::fs::create_dir_all(path).map_err(|e| e.to_string())?;
    }
    app.opener()
        .open_path(path.to_string_lossy().to_string(), None::<&str>)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes every test in this binary that touches the process-
    /// global panic hook. `std::panic::set_hook` / `take_hook` mutate
    /// thread-shared state without internal synchronization; two tests
    /// running concurrently can interleave their `take_hook` →
    /// `install_panic_hook` → `set_hook(old)` triples so that one test's
    /// panic routes through the other's capture callback. A
    /// std::sync::Mutex (PoisonError caught and recovered) serializes
    /// the critical section across the whole test binary. If new
    /// panic-hook tests land they must acquire the same lock.
    static PANIC_HOOK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn install_panic_hook_routes_panic_to_emit_callback() {
        use std::sync::{Arc, Mutex};

        // Acquire the binary-wide panic-hook lock. `into_inner` recovers
        // from a previous test that panicked while holding the guard —
        // any prior poisoning means the global state is in an undefined
        // shape, but the test still owns it for the duration of this
        // critical section.
        let _guard = PANIC_HOOK_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = captured.clone();

        let old_hook = std::panic::take_hook();
        install_panic_hook(move |body: String| {
            captured_clone.lock().unwrap().push(body);
        });

        // catch_unwind invokes the global panic hook for the unwind and
        // then catches it. With PANIC_HOOK_TEST_LOCK held, no other
        // panic-hook test runs concurrently; the captured callback is
        // the sole consumer of any panic during this window. Other tests
        // that panic NOT through catch_unwind would still abort the test
        // process, so the captured Vec only ever sees this catch_unwind's
        // emission.
        let result = std::panic::catch_unwind(|| panic!("panic-hook-test-xyzzy-42"));

        // Restore before any assertion so a failed assert doesn't poison
        // the panic plumbing for the rest of the test binary.
        std::panic::set_hook(old_hook);

        assert!(result.is_err(), "catch_unwind must propagate panic state");
        let logs = captured.lock().unwrap();
        let matches: Vec<&String> = logs
            .iter()
            .filter(|s| s.contains("panic-hook-test-xyzzy-42"))
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "expected exactly one captured panic with our unique tag; got {} entries (all: {:?})",
            matches.len(),
            *logs
        );
    }

    #[test]
    fn relative_time_handles_missing_or_future_timestamps() {
        // Pre-field-existed records serialize last_used_at_ms = 0; the
        // tray must render an explicit "—" rather than nonsense.
        assert_eq!(format_relative_time(1_000_000, 0), "—");
        // A clock that drifted backward (future past_ms) shouldn't yield
        // "in the future" in the picker — surface as missing data.
        assert_eq!(format_relative_time(1_000_000, 2_000_000), "—");
    }

    #[test]
    fn relative_time_short_windows() {
        // Pick a `now` well above the longest delta we test (a week) so
        // the subtractions don't go negative — `format_relative_time`
        // treats <=0 as "—" by design.
        let now = 1_700_000_000_000i64;
        assert_eq!(format_relative_time(now, now - 30_000), "just now");
        assert_eq!(format_relative_time(now, now - 60_000), "1m ago");
        assert_eq!(format_relative_time(now, now - 5 * 60_000), "5m ago");
        assert_eq!(format_relative_time(now, now - 60 * 60_000), "1h ago");
        assert_eq!(format_relative_time(now, now - 23 * 3_600_000), "23h ago");
        assert_eq!(format_relative_time(now, now - 24 * 3_600_000), "1d ago");
        assert_eq!(
            format_relative_time(now, now - 6 * 24 * 3_600_000),
            "6d ago"
        );
    }

    #[test]
    fn relative_time_falls_back_to_date_after_a_week() {
        // 1700000000000 ms = 2023-11-14T22:13:20Z
        let past = 1_700_000_000_000i64;
        let now = past + 8 * 24 * 3_600_000;
        let label = format_relative_time(now, past);
        assert_eq!(label, "2023-11-14");
    }

    #[test]
    fn diagnostics_bundle_redacts_emails_and_does_not_leak_secrets() {
        use crate::storage::{AccountSummary, KeyStore};
        use std::sync::Arc;

        struct StubStore;
        impl KeyStore for StubStore {
            fn generate_and_store(
                &self,
                _: &str,
            ) -> Result<ed25519_dalek::VerifyingKey, crate::storage::StoreError> {
                unimplemented!()
            }
            fn load(
                &self,
                _: &str,
            ) -> Result<ed25519_dalek::SigningKey, crate::storage::StoreError> {
                unimplemented!()
            }
            fn exists(&self, _: &str) -> bool {
                false
            }
            fn save_device_record(
                &self,
                _: &str,
                _: &str,
                _: &crate::zka::DeviceRecord,
            ) -> Result<(), crate::storage::StoreError> {
                unimplemented!()
            }
            fn load_device_record(
                &self,
                _: &str,
                _: &str,
            ) -> Result<crate::zka::DeviceRecord, crate::storage::StoreError> {
                unimplemented!()
            }
            fn delete_device_record(
                &self,
                _: &str,
                _: &str,
            ) -> Result<(), crate::storage::StoreError> {
                unimplemented!()
            }
            fn has_device_record(&self, _: &str, _: &str) -> bool {
                false
            }
            fn read_replay_tuple(&self, _: &str, _: &str) -> Option<(String, String, String)> {
                None
            }
            fn list_accounts(&self) -> Result<Vec<AccountSummary>, crate::storage::StoreError> {
                Ok(vec![
                    AccountSummary {
                        schema_version: 1,
                        config_id: "cfg-A-12345678abcdef".into(),
                        email: "alice@example.com".into(),
                        algorithm: "Ed25519".into(),
                        enrolled_at_ms: 1_700_000_000_000,
                        expires_at_ms: 0,
                        last_used_at_ms: 1_700_000_000_000,
                        tpm_key_handle_name: String::new(),
                    },
                    AccountSummary {
                        schema_version: 1,
                        config_id: "cfg-A-12345678abcdef".into(),
                        email: "bob@example.com".into(),
                        algorithm: "Ed25519".into(),
                        enrolled_at_ms: 1_700_000_000_000,
                        expires_at_ms: 0,
                        last_used_at_ms: 1_700_000_000_000,
                        tpm_key_handle_name: "hawcx-uak-abcdef".into(),
                    },
                ])
            }
        }

        let cfg = Arc::new(crate::config::Config {
            base_url: url::Url::parse("https://example.test/").unwrap(),
            config_id: "cfg-A-12345678abcdef".into(),
            agent_port: 4443,
            dashboard_enabled: false,
        });
        let mock = Arc::new(crate::idp_client::testing::MockIdpClient::ok("c", "d"));
        let (integrity, restricted_mode) = state::AppState::test_integrity_pair();
        let state = state::AppState {
            config: cfg,
            idp: mock,
            key_store: Arc::new(StubStore),
            app_handle: Arc::new(std::sync::OnceLock::new()),
            integrity,
            restricted_mode,
            bearer_token: state::AppState::test_bearer_token(),
        };

        let bundle = build_diagnostics_bundle(&state).expect("bundle builds");

        // Emails MUST be hashed, not present verbatim.
        assert!(
            !bundle.contains("alice@example.com"),
            "diagnostics bundle leaked alice's raw email:\n{bundle}"
        );
        assert!(
            !bundle.contains("bob@example.com"),
            "diagnostics bundle leaked bob's raw email:\n{bundle}"
        );
        // The hash representation should be present (sha-256 first 12 hex).
        assert!(
            bundle.contains("email_hash="),
            "expected email_hash= rows in:\n{bundle}"
        );
        // config_id is truncated to first 8 chars + ellipsis; the full
        // 20-char fixture string must not appear in the bundle.
        assert!(
            !bundle.contains("cfg-A-12345678abcdef"),
            "diagnostics bundle leaked full config_id:\n{bundle}"
        );
        assert!(
            bundle.contains("cfg-A-12"),
            "expected truncated config_id prefix in:\n{bundle}"
        );

        // Account count is reported.
        assert!(
            bundle.contains("accounts: 2"),
            "missing count in:\n{bundle}"
        );

        // Sanity: bundle includes the agent version.
        assert!(bundle.contains(env!("CARGO_PKG_VERSION")));
    }

    /// Fix #2 (IVV resilience): a panic or unexpected return from
    /// `server::run` used to leave the tray icon alive with no HTTP
    /// surface — the localhost server thread exited but the Tauri
    /// process kept running silently. Dashboard pings, SDK requests,
    /// and `/v1/health` all timed out with no visible failure mode.
    /// `handle_server_termination` makes that path observable
    /// (Critical eventlog entry) and recoverable (process exit so the
    /// Scheduled Task supervisor's EventTrigger respawns the agent).
    #[test]
    fn handle_server_termination_emits_critical_event_and_exits_on_err() {
        use std::sync::{Arc, Mutex};

        let events = Arc::new(Mutex::new(Vec::<(
            eventlog::EventId,
            eventlog::EventSeverity,
            String,
        )>::new()));
        let exits = Arc::new(Mutex::new(Vec::<i32>::new()));
        let events_clone = events.clone();
        let exits_clone = exits.clone();

        let err: Result<(), server::ServerError> = Err(server::ServerError::RustlsConfig(
            std::io::Error::other("synthetic test failure"),
        ));
        handle_server_termination(
            err,
            move |id, sev, body| events_clone.lock().unwrap().push((id, sev, body)),
            move |code| exits_clone.lock().unwrap().push(code),
        );

        let log = events.lock().unwrap();
        assert_eq!(log.len(), 1, "expected exactly one event emitted");
        let (id, sev, body) = &log[0];
        assert!(
            matches!(id, eventlog::EventId::AgentPanic),
            "want AgentPanic so the Scheduled Task EventTrigger on Event 1000 \
             picks the signal up; got {id:?}"
        );
        assert!(
            matches!(sev, eventlog::EventSeverity::Critical),
            "must be Critical, got {sev:?}"
        );
        assert!(
            body.contains("synthetic test failure"),
            "body must surface the inner error for SIEM triage: {body}"
        );

        assert_eq!(*exits.lock().unwrap(), vec![1]);
    }

    /// Fix #3 (IVV resilience): `agent.log` was opened with
    /// `tracing_appender::rolling::never` which means a single file
    /// grew forever. On busy agents (heartbeat ticks, dashboard
    /// pings, presence-cache events) the file could reach hundreds of
    /// MB before anyone noticed. Daily rotation caps each day's file
    /// to a 24-hour bucket; `find_latest_log_file` is the discovery
    /// helper `agent_log_path()` uses to resolve "where is today's
    /// log" — necessary because the daily appender names files
    /// `agent.log.YYYY-MM-DD`, not the static `agent.log`.
    #[test]
    fn select_log_files_to_prune_drops_files_older_than_cutoff() {
        // IVV resource-leak finding: PR #46 added daily rotation but
        // not retention — `agent.log.YYYY-MM-DD` files accumulate
        // indefinitely. The pure-function selector + io-side pruner
        // trim files older than `AGENT_LOG_RETENTION_DAYS` (14) on
        // every startup.
        let names = vec![
            "agent.log.2026-04-01".to_string(),
            "agent.log.2026-05-06".to_string(),
            "agent.log.2026-05-07".to_string(),
            "agent.log.2026-05-20".to_string(),
            "agent.log.2026-05-21".to_string(),
            "unrelated.log".to_string(),
            "agent.log.bak".to_string(),
        ];
        let mut pruned: Vec<String> =
            select_log_files_to_prune(names.into_iter(), "agent.log", "2026-05-07");
        pruned.sort();
        assert_eq!(
            pruned,
            vec![
                "agent.log.2026-04-01".to_string(),
                "agent.log.2026-05-06".to_string(),
            ],
            "expected only files strictly older than the cutoff to be pruned"
        );
    }

    #[test]
    fn cutoff_date_iso_subtracts_retention_correctly_across_month_boundary() {
        fn at_midnight(year: i32, month: u8, day: u8) -> time::OffsetDateTime {
            let date = time::Date::from_calendar_date(
                year,
                time::Month::try_from(month).expect("valid month"),
                day,
            )
            .expect("valid date");
            time::PrimitiveDateTime::new(date, time::Time::MIDNIGHT).assume_utc()
        }

        // Same-month: 2026-05-21 minus 14 = 2026-05-07.
        assert_eq!(cutoff_date_iso(at_midnight(2026, 5, 21), 14), "2026-05-07");
        // Month rollover: 2026-05-05 minus 14 = 2026-04-21.
        assert_eq!(cutoff_date_iso(at_midnight(2026, 5, 5), 14), "2026-04-21");
        // Year rollover: 2026-01-05 minus 14 = 2025-12-22.
        assert_eq!(cutoff_date_iso(at_midnight(2026, 1, 5), 14), "2025-12-22");
    }

    #[test]
    fn prune_old_log_files_removes_dated_files_and_leaves_others() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("agent.log.2026-04-01"), b"old").unwrap();
        std::fs::write(dir.path().join("agent.log.2026-05-21"), b"current").unwrap();
        std::fs::write(dir.path().join("other.log"), b"keep").unwrap();
        std::fs::write(dir.path().join("agent.log"), b"legacy").unwrap();

        // now = 2026-05-21 00:00 UTC → cutoff = 2026-05-07.
        let now = time::OffsetDateTime::from_unix_timestamp(1779321600).unwrap();
        let removed = prune_old_log_files(dir.path(), "agent.log", 14, now);
        assert_eq!(
            removed, 1,
            "expected exactly the 2026-04-01 file to be pruned"
        );
        assert!(!dir.path().join("agent.log.2026-04-01").exists());
        assert!(dir.path().join("agent.log.2026-05-21").exists());
        assert!(dir.path().join("other.log").exists());
        assert!(
            dir.path().join("agent.log").exists(),
            "legacy static agent.log (no dated suffix) must not be touched"
        );
    }

    #[test]
    fn find_latest_log_file_picks_newest_dated_suffix() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("agent.log.2026-05-19"), b"old").unwrap();
        std::fs::write(dir.path().join("agent.log.2026-05-21"), b"new").unwrap();
        std::fs::write(dir.path().join("agent.log.2026-05-20"), b"middle").unwrap();
        std::fs::write(dir.path().join("unrelated.log"), b"ignore").unwrap();

        let latest = find_latest_log_file(dir.path(), "agent.log");
        assert_eq!(
            latest
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str()),
            Some("agent.log.2026-05-21"),
            "expected the lexically-largest dated suffix; got {latest:?}"
        );
    }

    #[test]
    fn find_latest_log_file_returns_none_when_dir_missing_or_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Empty dir → None.
        assert!(find_latest_log_file(dir.path(), "agent.log").is_none());
        // Files that don't match the prefix → None.
        std::fs::write(dir.path().join("other.log"), b"x").unwrap();
        std::fs::write(dir.path().join("agent.log"), b"x").unwrap();
        assert!(
            find_latest_log_file(dir.path(), "agent.log").is_none(),
            "files without a dotted-date suffix must not be considered candidates"
        );
    }

    #[test]
    fn find_latest_log_file_handles_nonexistent_directory() {
        // Pre-first-write the appender hasn't created the dir yet.
        // The discovery helper must return None gracefully rather
        // than panicking on the read_dir error.
        let missing = std::path::PathBuf::from(r"C:\does\not\exist\hawcx-test-xyzzy");
        assert!(find_latest_log_file(&missing, "agent.log").is_none());
    }

    /// PR #46 fix-up: a panic *inside* `server::run` (or anything it
    /// awaits — axum middleware, an unwrap in a handler, TLS init)
    /// must reach `handle_server_termination` so the supervisor-respawn
    /// path fires. Pre-fix, the panic aborted the spawned future and
    /// `let result = ...` was never bound — `handle_server_termination`
    /// never ran, only the global panic hook emitted an event and the
    /// tray sat alive with no HTTP surface. Fix wraps the inner future
    /// in `tokio::spawn(...)`, joins, and coerces any `JoinError` into
    /// `ServerError::Panicked(...)` via `coerce_server_join_result`.
    #[tokio::test]
    async fn coerce_server_join_result_panicked_inner_becomes_panicked_variant() {
        let join = tokio::spawn(async {
            panic!("synthetic-panic-zyxw-99");
            #[allow(unreachable_code)]
            Ok::<(), server::ServerError>(())
        })
        .await;

        let coerced = coerce_server_join_result(join);
        match coerced {
            Err(server::ServerError::Panicked(msg)) => {
                assert!(
                    msg.contains("synthetic-panic-zyxw-99"),
                    "expected the inner panic payload to surface, got: {msg}"
                );
            }
            other => panic!("expected Panicked variant, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn coerce_server_join_result_passes_inner_ok_through() {
        let join = tokio::spawn(async { Ok::<(), server::ServerError>(()) }).await;
        assert!(matches!(coerce_server_join_result(join), Ok(())));
    }

    #[tokio::test]
    async fn coerce_server_join_result_passes_inner_err_through() {
        // A non-panic Err from `server::run` (e.g. a TLS init failure)
        // must pass through unchanged so `handle_server_termination`
        // can surface the original error string to the Event Log.
        let join = tokio::spawn(async {
            Err::<(), server::ServerError>(server::ServerError::RustlsConfig(
                std::io::Error::other("synthetic rustls error"),
            ))
        })
        .await;

        match coerce_server_join_result(join) {
            Err(server::ServerError::RustlsConfig(io_err)) => {
                assert!(io_err.to_string().contains("synthetic rustls error"));
            }
            other => panic!("expected RustlsConfig passthrough, got {other:?}"),
        }
    }

    #[test]
    fn handle_server_termination_also_emits_and_exits_on_unexpected_ok() {
        // `server::run` is supposed to loop forever via `axum_server::
        // serve(...).await` — an Ok return means the serve future
        // completed cleanly, which never happens under normal
        // operation. Treat that path as degraded state too so the
        // supervisor respawns. Otherwise the tray sits alive with no
        // HTTP surface and the user only notices when a dashboard
        // ping times out.
        use std::sync::{Arc, Mutex};
        let events = Arc::new(Mutex::new(Vec::<(
            eventlog::EventId,
            eventlog::EventSeverity,
            String,
        )>::new()));
        let exits = Arc::new(Mutex::new(Vec::<i32>::new()));
        let events_clone = events.clone();
        let exits_clone = exits.clone();

        handle_server_termination(
            Ok(()),
            move |id, sev, body| events_clone.lock().unwrap().push((id, sev, body)),
            move |code| exits_clone.lock().unwrap().push(code),
        );

        assert_eq!(events.lock().unwrap().len(), 1);
        assert_eq!(*exits.lock().unwrap(), vec![1]);
    }
}
