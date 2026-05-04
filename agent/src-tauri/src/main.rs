// Hawcx Desktop Agent entry point.
// Sets up tracing, loads config, builds the tray icon, and spawns the
// localhost HTTPS server on Tauri's async runtime. There is intentionally
// no main window — the agent is invisible to the user except for the tray.

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod biometric;
mod config;
mod crypto;
mod error;
mod handlers;
mod idp_client;
mod ncrypt;
mod server;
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

fn main() {
    init_tracing();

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

    let app_state = state::AppState {
        config: Arc::clone(&cfg),
        idp,
        key_store,
        app_handle: Arc::new(OnceLock::new()),
    };

    let tauri_cfg = Arc::clone(&cfg);

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .manage(app_state.clone())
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
                if let Err(e) = server::run(state_for_server).await {
                    error!(error = ?e, "Localhost HTTPS server terminated with error");
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build tauri application")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::ExitRequested { .. } = event {
                info!("Hawcx Desktop Agent shutting down");
            }
        });
}

fn init_tracing() {
    let level = std::env::var("HAWCX_AGENT_LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let filter = EnvFilter::try_new(&level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}

/// Per-account submenu item id format. Matches `forget:<sha256(email|cfg)>`.
const FORGET_PREFIX: &str = "forget:";

fn build_tray(app: &tauri::App, cfg: &config::Config, state: state::AppState) -> tauri::Result<()> {
    let menu = build_menu(app.app_handle(), &state)?;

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

fn build_menu(app: &AppHandle, state: &state::AppState) -> tauri::Result<Menu<tauri::Wry>> {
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
    let show_status = MenuItem::with_id(app, "show-status", "Show status", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    MenuBuilder::new(app)
        .item(&status_label)
        .separator()
        .item(&accounts_submenu)
        .separator()
        .item(&lock)
        .item(&open_folder)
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
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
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
        "show-status" => {
            show_status(app, state);
        }
        other if other.starts_with(FORGET_PREFIX) => {
            let target = &other[FORGET_PREFIX.len()..];
            forget_account_by_hash(app, state, target);
        }
        _ => {} // ignore disabled labels
    }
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
            info!(email = %email, config_id = %cfg, "Device record deleted via tray Forget");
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
        match build_menu(app, state) {
            Ok(menu) => {
                if let Err(e) = tray.set_menu(Some(menu)) {
                    error!(error = ?e, "Failed to swap tray menu");
                }
            }
            Err(e) => error!(error = ?e, "Failed to build new tray menu"),
        }
    }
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
}
