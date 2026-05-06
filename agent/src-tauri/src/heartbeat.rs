// Fleet observability heartbeat (Phase A.6 PR-6).
//
// Per spec §13 — customer admins running ME EC / Intune / SCCM want a
// "is this agent alive and on what version" view across their fleet
// without us shipping a Hawcx-side telemetry pipeline. PR-6 writes a
// snapshot every 60s to `%APPDATA%\Hawcx\agent\heartbeat.json`. The
// customer's existing inventory tooling reads the file via a custom
// inventory query (templates ship in `docs/deployment-scripts/` per
// PR-10).
//
// **No network by default.** PR-6 is pure file-write. The opt-in
// `HKLM\SOFTWARE\Hawcx\Agent\HeartbeatEndpoint` (REG_SZ URL) is read
// by `admin_policy::heartbeat_endpoint()` but the actual POST path is
// stubbed for now — wiring mTLS-with-self-signed-cert to a customer
// collector is a separate workstream tied to PR-10's customer-side
// receiver template.
//
// **Atomic write.** Same pattern as `settings::save` and
// `port_json::write` — temp file + rename so a crash mid-write never
// leaves a half-formed `heartbeat.json` for a polling reader.
//
// **Schema.** Read by external systems; bumping `schema_version`
// without overlap windows breaks every customer's inventory query at
// once. Treat as a wire contract: additive fields under v1 are fine,
// removals or renames bump major.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    /// Wire-format version. Bumped on breaking changes only.
    pub schema_version: u32,
    /// `CARGO_PKG_VERSION` of the running binary.
    pub agent_version: String,
    /// Unix-millis the agent process started.
    pub started_at_ms: i64,
    /// Seconds since `started_at_ms` (computed at write time).
    pub uptime_secs: u64,
    /// Last Hello age per `biometric::last_presence_seconds`. `None`
    /// when no Hello within the configured TTL.
    pub last_hello_age_seconds: Option<u64>,
    /// Whether NCrypt RealBackend was installed at startup. False on
    /// TPM-less hosts.
    pub tpm_available: bool,
    /// NCrypt KSP name when available; `None` on TPM-less hosts.
    pub tpm_provider: Option<String>,
    /// Number of records `list_accounts` would surface right now.
    /// Best-effort; on store-read failures we report 0 + log the
    /// error rather than failing the whole heartbeat write.
    pub account_count: u32,
    /// Loopback bind, e.g. `127.0.0.1:4443` (or whatever the fallback
    /// landed on per `port_json`).
    pub bind: String,
    /// `IntegrityStatus` outcome at startup. JSON-tagged enum so
    /// inventory queries can split fleets by `integrity.status`.
    pub integrity: crate::integrity::IntegrityStatus,
    /// True when restricted mode is currently active (integrity
    /// failed at startup OR kill-switch advisory matched).
    pub restricted: bool,
}

impl HeartbeatPayload {
    /// Compose a fresh snapshot. Pure read — no I/O beyond presence-
    /// cache lookup + key-store list. Cheap enough to call on every
    /// 60s tick.
    pub fn snapshot(state: &AppState, started_at_ms: i64) -> Self {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(started_at_ms);
        let uptime_secs = ((now_ms.saturating_sub(started_at_ms)) / 1000).max(0) as u64;

        let tpm_available = crate::ncrypt::is_available();
        let tpm_provider = tpm_available.then(|| "MS_PLATFORM_CRYPTO_PROVIDER".to_string());
        let last_hello_age_seconds = crate::biometric::last_presence_seconds();

        let account_count = state
            .key_store
            .list_accounts()
            .map(|v| v.len() as u32)
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "heartbeat: list_accounts failed; reporting 0");
                0
            });

        // Phase A.6 PR-6 — read the *actual* bound port. PR-4's
        // ephemeral fallback means `state.config.agent_port` (the
        // *configured* port) lies on every multi-user host that
        // collided. Pre-bind reads return None and we fall back to
        // the configured port for diagnostics — heartbeat tick fires
        // at +60s by default so this only ever matters during the
        // narrow startup window.
        let bind_port = crate::port_json::bound_port().unwrap_or(state.config.agent_port);

        Self {
            schema_version: 1,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            started_at_ms,
            uptime_secs,
            last_hello_age_seconds,
            tpm_available,
            tpm_provider,
            account_count,
            bind: format!("127.0.0.1:{bind_port}"),
            integrity: (*state.integrity).clone(),
            restricted: state.is_restricted(),
        }
    }
}

/// Resolve `%APPDATA%\Hawcx\agent\heartbeat.json`.
pub fn manifest_path() -> Option<PathBuf> {
    Some(
        dirs::config_dir()?
            .join("Hawcx")
            .join("agent")
            .join("heartbeat.json"),
    )
}

/// Atomic temp+rename write. Same pattern as `settings::save` and
/// `port_json::write`.
pub fn write(payload: &HeartbeatPayload) -> Result<(), std::io::Error> {
    let path =
        manifest_path().ok_or_else(|| std::io::Error::other("could not resolve %APPDATA%"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(payload)
        .map_err(|e| std::io::Error::other(format!("json serialize: {e}")))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &json)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Process-wide started-at timestamp (Unix-millis). Set on first call;
/// returned on every subsequent call.
fn started_at_ms() -> i64 {
    static STARTED_AT: OnceLock<i64> = OnceLock::new();
    *STARTED_AT.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

/// Spawn the 60s heartbeat loop on the agent's tokio runtime.
/// Long-running; returns immediately.
///
/// **Supervisor.** Same shape as `session_monitor::spawn_monitor` —
/// we wrap the inner loop in `tokio::spawn` and `await` its handle
/// so a panic surfaces as Event ID 1000 + a respawn after 60s
/// backoff. Silent watchdog death would mean fleet-side observers
/// see "agent went quiet" and have to investigate; explicit panic
/// emission gives them a typed signal.
pub fn spawn_heartbeat(state: AppState) {
    let _ = started_at_ms(); // seed the OnceLock so all snapshots agree
    tauri::async_runtime::spawn(async move {
        loop {
            let state_clone = state.clone();
            let handle = tokio::task::spawn(async move {
                run_loop(state_clone).await;
            });
            match handle.await {
                Ok(_) => {
                    tracing::error!("heartbeat: run_loop returned unexpectedly; respawning in 60s");
                }
                Err(e) if e.is_panic() => {
                    let panic_msg = format!("{:?}", e.into_panic());
                    crate::eventlog::emit(
                        crate::eventlog::EventId::AgentPanic,
                        crate::eventlog::EventSeverity::Critical,
                        format!(
                            "heartbeat::run_loop panicked: {panic_msg}; \
                             respawning in 60s"
                        ),
                    );
                    tracing::error!(
                        panic = %panic_msg,
                        "heartbeat: run_loop panicked; respawning in 60s"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "heartbeat: inner task error; respawning in 60s"
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

async fn run_loop(state: AppState) {
    /// Tick every 60s. Same cadence as the spec §13 contract; matches
    /// the `session_monitor` polling cadence so fleet inventory
    /// queries see consistent freshness semantics across both files.
    const TICK_SECS: u64 = 60;

    let mut interval = tokio::time::interval(Duration::from_secs(TICK_SECS));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        interval.tick().await;
        let snapshot = HeartbeatPayload::snapshot(&state, started_at_ms());
        if let Err(e) = write(&snapshot) {
            // Failures are best-effort: log + carry on. The next tick
            // tries again. We don't want a transient %APPDATA% I/O
            // hiccup to crash the watchdog.
            tracing::warn!(error = %e, "heartbeat: write failed");
        } else {
            tracing::debug!(
                version = %snapshot.agent_version,
                uptime_secs = snapshot.uptime_secs,
                accounts = snapshot.account_count,
                tpm = snapshot.tpm_available,
                restricted = snapshot.restricted,
                "heartbeat written"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_round_trips_via_json() {
        let payload = HeartbeatPayload {
            schema_version: 1,
            agent_version: "0.1.0".to_string(),
            started_at_ms: 1_700_000_000_000,
            uptime_secs: 12345,
            last_hello_age_seconds: Some(42),
            tpm_available: true,
            tpm_provider: Some("MS_PLATFORM_CRYPTO_PROVIDER".to_string()),
            account_count: 3,
            bind: "127.0.0.1:4443".to_string(),
            integrity: crate::integrity::IntegrityStatus::Verified { thumbprint: None },
            restricted: false,
        };
        let json = serde_json::to_string(&payload).expect("serialize");
        let back: HeartbeatPayload = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.schema_version, 1);
        assert_eq!(back.agent_version, "0.1.0");
        assert_eq!(back.uptime_secs, 12345);
        assert_eq!(back.account_count, 3);
        assert_eq!(back.bind, "127.0.0.1:4443");
    }

    #[test]
    fn started_at_ms_is_stable_across_calls() {
        // First call seeds; second call must return identical value.
        // This is the property `HeartbeatPayload::snapshot` relies on
        // for monotonic uptime computation.
        let a = started_at_ms();
        std::thread::sleep(std::time::Duration::from_millis(10));
        let b = started_at_ms();
        assert_eq!(a, b);
    }

    #[test]
    fn payload_serializes_restricted_field_correctly() {
        // Inventory queries are going to filter on `restricted` —
        // confirm the field name + boolean shape in JSON.
        let payload = HeartbeatPayload {
            schema_version: 1,
            agent_version: "0.1.0".to_string(),
            started_at_ms: 0,
            uptime_secs: 0,
            last_hello_age_seconds: None,
            tpm_available: false,
            tpm_provider: None,
            account_count: 0,
            bind: "127.0.0.1:0".to_string(),
            integrity: crate::integrity::IntegrityStatus::Unsigned,
            restricted: true,
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("\"restricted\":true"));
        // `IntegrityStatus` uses #[serde(tag = "status")], so the
        // expected JSON shape is `"integrity":{"status":"unsigned"}`.
        assert!(json.contains("\"status\":\"unsigned\""));
    }
}
