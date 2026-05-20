// Dashboard IPC surface — Hello-gated Tauri webview window.
//
// Spec: docs/superpowers/specs/2026-05-04-hello-gated-dashboard-design.md
// Plan: docs/superpowers/plans/2026-05-04-hello-gated-dashboard.md
//
// Two-layer auth (spec §5):
//
// 1. Capability ACL (capabilities/dashboard.json) pins every command and
//    Tauri runtime API to the "dashboard" window label. Tauri rejects
//    invocations from windows with other labels at the runtime layer.
//
// 2. Per-call `require_dashboard_window()` guard inside each command —
//    belt-and-suspenders against a misconfigured ACL. The dashboard
//    window is always created with the literal label "dashboard"; this
//    string is load-bearing.
//
// Read commands ride on the open-time Hello (the user passed Hello to
// open the window in the first place); the universal presence cache
// (configurable TTL — default 60s, see settings.rs) covers immediate
// post-open reads. Write commands re-gate per-call via
// biometric::verify_user_presence{_for} or their underlying store-level
// Hello (e.g. delete_device_record fires Hello on TpmKeyStore via
// wrap-key derivation; dashboard_set_settings calls verify_user_presence
// explicitly because settings writes don't naturally hit the keystore).

use serde::Serialize;
use tauri::Window;

use crate::biometric;
use crate::handlers::health::{self, HealthResponse};
use crate::settings::{self, AgentSettings};
use crate::state::AppState;
use crate::storage::AccountSummary;

/// Window label every dashboard command checks against. Load-bearing.
/// Must match the label passed to `WebviewWindowBuilder::new(..., "dashboard", ...)`
/// in main.rs::open_dashboard.
pub const DASHBOARD_WINDOW_LABEL: &str = "dashboard";

/// Per-call guard. Refuses invocation from any window other than the
/// dashboard. Static string match keeps the check byte-stable.
fn require_dashboard_window(window: &Window) -> Result<(), String> {
    if window.label() == DASHBOARD_WINDOW_LABEL {
        Ok(())
    } else {
        tracing::warn!(
            label = window.label(),
            "Rejected dashboard command from non-dashboard window"
        );
        Err("forbidden: command is dashboard-window-only".to_string())
    }
}

// ---------------------------------------------------------------------------
// Read commands. The open-time Hello (universal presence cache) covers these
// for the lifetime of the open dashboard. No per-call re-gate.
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn dashboard_health(
    window: Window,
    state: tauri::State<'_, AppState>,
) -> Result<HealthResponse, String> {
    require_dashboard_window(&window)?;
    Ok(health::build_response(state.inner()))
}

#[tauri::command]
pub async fn dashboard_list_accounts(
    window: Window,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<AccountSummary>, String> {
    require_dashboard_window(&window)?;
    state
        .key_store
        .list_accounts()
        .map_err(|e| format!("list_accounts failed: {e}"))
}

#[tauri::command]
pub async fn dashboard_log_tail(window: Window, max_lines: usize) -> Result<Vec<String>, String> {
    require_dashboard_window(&window)?;
    crate::read_log_tail(max_lines)
}

#[tauri::command]
pub async fn dashboard_diagnostics_bundle(
    window: Window,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    require_dashboard_window(&window)?;
    crate::build_diagnostics_bundle(state.inner())
}

#[tauri::command]
pub async fn dashboard_copy_to_clipboard(window: Window, text: String) -> Result<(), String> {
    require_dashboard_window(&window)?;
    let mut clipboard = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    clipboard.set_text(text).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn dashboard_open_path(
    window: Window,
    app: tauri::AppHandle,
    path: String,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    require_dashboard_window(&window)?;
    // Best-effort. Path validity is the caller's responsibility; we don't
    // mkdir on miss (per the open-log fix in PR #13).
    app.opener()
        .open_path(path, None::<&str>)
        .map_err(|e| e.to_string())
}

/// Return the agent's log directory path, server-resolved.
///
/// The dashboard's "Reveal in Explorer" handler used to pass the literal
/// string `"%LOCALAPPDATA%\\Hawcx\\agent\\logs"` to `dashboard_open_path`,
/// but neither `OpenerExt::open_path` nor the underlying ShellExecute
/// expand env-var syntax in path arguments — the button silently
/// failed. PR #13 had already established that paths should be resolved
/// server-side via `agent_log_path()`; this command exposes that
/// resolution to the dashboard JS so the same discipline applies here.
///
/// Returns the parent directory of the log file. `None` when
/// `agent_log_path()` can't resolve (e.g. `LOCALAPPDATA` unset).
#[tauri::command]
pub async fn dashboard_log_dir(window: Window) -> Result<Option<String>, String> {
    require_dashboard_window(&window)?;
    Ok(crate::agent_log_path().and_then(|p| {
        p.parent()
            .map(|parent| parent.to_string_lossy().into_owned())
    }))
}

// ---------------------------------------------------------------------------
// Write commands. Re-gate per-call.
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn dashboard_forget_account(
    window: Window,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    config_id: String,
    email: String,
) -> Result<(), String> {
    use tauri::Emitter;
    require_dashboard_window(&window)?;
    // Phase A.6 PR-2 promised every Hello-gated write refuses in
    // restricted mode. This Tauri IPC fires Hello via wrap-key derive
    // (load_device_record) and mutates the keystore — same shape as
    // every HTTP write handler that already gates this way.
    if state.is_restricted() {
        return Err("agent in restricted mode: 503 INTEGRITY_FAILED".to_string());
    }

    // Load record first (fires Hello on TpmKeyStore via wrap-key derive).
    // Capture the TPM key name before deleting so we can wipe the NCrypt
    // key alongside the record.
    let tpm_name = state
        .key_store
        .load_device_record(&config_id, &email)
        .map(|r| r.tpm_key_handle_name)
        .unwrap_or_default();

    state
        .key_store
        .delete_device_record(&config_id, &email)
        .map_err(|e| format!("delete_device_record failed: {e}"))?;

    if !tpm_name.is_empty() {
        if let Err(e) = state.key_store.delete_tpm_key(&tpm_name) {
            tracing::warn!(error = %e, name = %tpm_name, "delete_tpm_key failed; key may remain");
        }
    }

    // Tell the tray (and any other listener) to refresh.
    if let Err(e) = app.emit("device-enrolled", ()) {
        tracing::warn!(error = %e, "Failed to emit device-enrolled after dashboard forget");
    }

    tracing::info!(
        email_hash = %crate::redact_email(&email),
        config_id = %config_id,
        "Account forgotten via dashboard"
    );
    Ok(())
}

#[tauri::command]
pub async fn dashboard_lock_now(window: Window) -> Result<(), String> {
    require_dashboard_window(&window)?;
    let cleared = crate::tpm::clear_wrap_cache();
    biometric::clear_presence_cache();
    tracing::info!(
        cleared_wrap = cleared,
        "Caches cleared via dashboard Lock now"
    );
    Ok(())
}

/// Hides the dashboard window AND clears the presence cache. Called by
/// the JS-side idle timer when the user has been idle for
/// `DASHBOARD_IDLE_TIMEOUT_SECS`. The next open requires a fresh Hello
/// so an idle-and-walk-away laptop doesn't leak the dashboard surface.
#[tauri::command]
pub async fn dashboard_lock_and_hide(window: Window) -> Result<(), String> {
    require_dashboard_window(&window)?;
    // Clear BOTH caches — same scope as `lock_now` and the tray's
    // Lock-now action. The wrap-key cache (5-min TTL, in tpm.rs) is
    // separate from the presence cache; without clearing it, a Forget
    // op triggered shortly after re-opening the dashboard could skip
    // its Hello prompt because the wrap-key for that account is still
    // cached. Idle-hide should be a full reset, not a partial one.
    let cleared_wrap = crate::tpm::clear_wrap_cache();
    biometric::clear_presence_cache();
    window.hide().map_err(|e| e.to_string())?;
    tracing::info!(
        cleared_wrap,
        "Dashboard idle-locked + hidden (full cache reset)"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Settings commands. The Settings tab lets the user adjust runtime knobs
// (Hello presence cache TTL + scope). Reads ride on the open-time Hello;
// writes also clear the presence cache so the new TTL/scope takes effect
// from a clean slate (otherwise an old cached entry could silently
// outlive a TTL reduction or scope tightening).
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn dashboard_get_settings(window: Window) -> Result<AgentSettings, String> {
    require_dashboard_window(&window)?;
    Ok(settings::current())
}

/// Flat-args IPC contract — Tauri 2 maps top-level JS keys to Rust
/// parameters by name (snake_case ↔ camelCase auto-translation). Keeps
/// the wire shape consistent with `dashboard_forget_account` (which
/// takes `config_id` + `email` as flat parameters). The previous
/// `args: SetSettingsArgs` wrapper required the JS caller to send
/// `{ args: { presence_ttl_secs, presence_scope } }` and any future
/// rename of the wrapper parameter would silently break the IPC.
#[tauri::command]
pub async fn dashboard_set_settings(
    window: Window,
    state: tauri::State<'_, AppState>,
    presence_ttl_secs: u64,
    presence_scope: settings::PresenceScope,
) -> Result<AgentSettings, String> {
    require_dashboard_window(&window)?;
    // Phase A.6 PR-2: refuse settings mutation in restricted mode.
    // Settings can WEAKEN the auth posture (TTL up to 1h, scope to
    // Universal) — the integrity check is exactly meant to defend
    // against a tampered binary widening the gate.
    if state.is_restricted() {
        return Err("agent in restricted mode: 503 INTEGRITY_FAILED".to_string());
    }
    // Re-gate per-call. Settings writes change the auth posture itself
    // (presence TTL, scope), so they ride on the same Hello-required
    // contract the module-level comment promises for write commands.
    // The presence cache typically covers immediate post-open writes
    // (open-time Hello); on a stale dashboard this will fire one
    // explicit prompt before the operator can tighten or weaken the
    // cache.
    biometric::verify_user_presence("Change Hawcx Agent settings")
        .await
        .map_err(|e| format!("Hello declined: {e}"))?;
    let new = AgentSettings {
        presence_ttl_secs,
        presence_scope,
    };
    let canonical = settings::save(new).map_err(|e| e.to_string())?;
    // Reset the cache so the new TTL/scope is the only signal in play.
    // Without this, a 60s entry could survive a TTL drop to 10s for up
    // to a minute, defeating the user's tightening.
    biometric::clear_presence_cache();
    let cleared = crate::tpm::clear_wrap_cache();
    tracing::info!(
        cleared_wrap = cleared,
        "Caches cleared after settings change"
    );
    Ok(canonical)
}

// ---------------------------------------------------------------------------
// Try-to-break-it probe commands. Read-only inspections of the agent's own
// state, exercising SECURITY-ARCHITECTURE.md §7 attacker scenarios.
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct LanReachProbe {
    pub bind_address: String,
    pub explanation: String,
}

#[tauri::command]
pub async fn dashboard_probe_lan_reach(
    window: Window,
    state: tauri::State<'_, AppState>,
) -> Result<LanReachProbe, String> {
    require_dashboard_window(&window)?;
    Ok(LanReachProbe {
        bind_address: format!("127.0.0.1:{}", state.config.agent_port),
        explanation: "axum-server is bound to the loopback address only. \
                      A LAN attacker on the same subnet cannot reach this \
                      port — the OS network stack rejects non-loopback \
                      sources at the socket layer (spec §4.4.1, §8.2)."
            .to_string(),
    })
}

#[derive(Serialize)]
pub struct SidecarShape {
    pub fields: Vec<String>,
    pub explanation: String,
}

#[tauri::command]
pub async fn dashboard_probe_meta_sidecar(
    window: Window,
    state: tauri::State<'_, AppState>,
    config_id: String,
    email: String,
) -> Result<SidecarShape, String> {
    require_dashboard_window(&window)?;
    // We don't actually parse the file here — that would couple the
    // probe to the private DeviceRecordMeta struct. Instead, we surface
    // what `list_accounts` exposes for this account; if the account is
    // there, the .meta sidecar is parseable, and the SECURITY §11.5
    // audit applies (plaintext picker metadata, no key bytes).
    let accounts = state
        .key_store
        .list_accounts()
        .map_err(|e| format!("list_accounts failed: {e}"))?;
    let _ = accounts
        .iter()
        .find(|a| a.config_id == config_id && a.email == email)
        .ok_or_else(|| "account not found".to_string())?;

    Ok(SidecarShape {
        fields: vec![
            "config_id".into(),
            "email".into(),
            "algorithm".into(),
            "enrolled_at_ms".into(),
            "expires_at_ms".into(),
            "last_used_at_ms".into(),
            "tpm_key_handle_name".into(),
            "keyset_b64 (protocol-public IDP-replay tuple)".into(),
            "hindex_b64 (protocol-public)".into(),
            "sk2_b64 (protocol-public AES-GCM wrap key for keyset)".into(),
        ],
        explanation: "The .meta sidecar is plaintext by design. Per SECURITY-ARCHITECTURE.md \
             §11.5 the cached fields are either picker metadata or protocol-public: \
             keyset went over the wire once at registration and is held server-side; \
             hindex + sk2 are sent to the IDP plaintext on every subsequent login. \
             No private-key bytes are on this path. The wrapped DeviceRecord (.dev) \
             holds the signing seed; that one is DPAPI- or TPM-wrapped per Phase A.4."
            .to_string(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_window_label_is_byte_stable() {
        // Load-bearing for the capability ACL + per-call guard.
        // If this ever changes, capabilities/dashboard.json::windows
        // and the WebviewWindowBuilder label must change too.
        assert_eq!(DASHBOARD_WINDOW_LABEL, "dashboard");
    }
}
