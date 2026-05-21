// Persisted agent settings. Single JSON file under
// %APPDATA%\Hawcx\agent\settings.json. The dashboard's Settings tab is
// the only writer; the biometric module is the primary reader (presence
// cache TTL + scope).
//
// Defaults if the file is missing, unreadable, or malformed — settings
// are an ergonomics layer, never a security boundary, so refusing to
// boot on a parse error would be the wrong tradeoff.
//
// Idle auto-lock TTL lives in the dashboard's localStorage rather than
// here. It never leaves the webview, so persisting it via Rust would
// add an IPC round trip with no payoff.

use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const DEFAULT_PRESENCE_TTL_SECS: u64 = 60;
const MAX_PRESENCE_TTL_SECS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PresenceScope {
    /// Per-`(config_id, email)` cache key. Verifying as alice does NOT
    /// satisfy a subsequent verification as bob even within the TTL.
    /// This is the safe default and the behavior the threat model in
    /// CLAUDE.md "Presence cache" relies on.
    #[default]
    PerAccount,
    /// One global cache key shared across every account on this Windows
    /// user. Less secure (cross-account verification leaks) but useful
    /// on a single-account kiosk where every Hello prompt feels
    /// redundant. Documented behavior, not a bug.
    Universal,
    /// Caching off — every Hello-gated op re-prompts.
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSettings {
    /// Seconds the presence cache may serve a hit. `0` means "no caching"
    /// (equivalent to `presence_scope = Disabled`). Capped at 3600 to
    /// prevent operator typos from leaving Hello effectively bypassed.
    #[serde(default = "default_presence_ttl_secs")]
    pub presence_ttl_secs: u64,
    #[serde(default)]
    pub presence_scope: PresenceScope,
}

fn default_presence_ttl_secs() -> u64 {
    DEFAULT_PRESENCE_TTL_SECS
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            presence_ttl_secs: DEFAULT_PRESENCE_TTL_SECS,
            presence_scope: PresenceScope::default(),
        }
    }
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("settings I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("settings JSON parse failed: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("settings validation failed: {0}")]
    Validation(String),
    #[error("could not resolve settings path (no APPDATA?)")]
    NoPath,
}

fn settings_path() -> Option<PathBuf> {
    Some(
        dirs::config_dir()?
            .join("Hawcx")
            .join("agent")
            .join("settings.json"),
    )
}

static CURRENT: Lazy<RwLock<AgentSettings>> =
    Lazy::new(|| RwLock::new(load_from_disk_or_default()));

fn load_from_disk_or_default() -> AgentSettings {
    let Some(path) = settings_path() else {
        return AgentSettings::default();
    };
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return AgentSettings::default(),
        Err(e) => {
            tracing::warn!(
                error = %e,
                path = %path.display(),
                "settings: read failed; using defaults"
            );
            return AgentSettings::default();
        }
    };
    match serde_json::from_slice::<AgentSettings>(&bytes) {
        Ok(s) => load_canonicalize(s),
        Err(e) => {
            tracing::warn!(error = %e, "settings: parse failed; using defaults");
            AgentSettings::default()
        }
    }
}

/// Validation-only variant of `canonicalize` that **clamps** out-of-bound
/// values instead of returning an error. Used on the load path so a
/// hand-edited `settings.json` with `presence_ttl_secs: 3601` is silently
/// clamped to the cap rather than left at 3601 in memory (which would
/// leave the agent running with a Hello-bypass window larger than the
/// operator's intended ceiling). The save path keeps the strict
/// `canonicalize` because a dashboard user typing 3601 has *just* asked
/// for an out-of-bound value and deserves an explicit error.
///
/// Also applies the HKLM admin-policy cap from `MaxPresenceTtlSecs`, same
/// as the save path — an operator-set policy ceiling must take effect
/// even if the on-disk `settings.json` was written before the policy
/// was deployed.
fn load_canonicalize(mut s: AgentSettings) -> AgentSettings {
    if s.presence_ttl_secs > MAX_PRESENCE_TTL_SECS {
        tracing::warn!(
            on_disk = s.presence_ttl_secs,
            cap = MAX_PRESENCE_TTL_SECS,
            "settings: clamping out-of-bound presence_ttl_secs at load time"
        );
        s.presence_ttl_secs = MAX_PRESENCE_TTL_SECS;
    }
    if let Some(cap) = crate::admin_policy::max_presence_ttl_secs() {
        let cap = cap as u64;
        if s.presence_ttl_secs > cap {
            tracing::info!(
                on_disk = s.presence_ttl_secs,
                cap,
                "settings: clamping presence_ttl_secs to admin-imposed cap at load time"
            );
            s.presence_ttl_secs = cap;
        }
    }
    s
}

/// Force initialization at startup so a parse failure logs early (Lazy is
/// otherwise on first read, which would be a stray warning during the
/// first dashboard interaction). No-op if already loaded.
pub fn init() {
    let _ = current();
}

/// Read a snapshot of the current settings. Cheap (clones a small struct).
pub fn current() -> AgentSettings {
    CURRENT
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| AgentSettings::default())
}

/// Validate, then persist new settings to disk and update the in-memory
/// snapshot. Returns the canonicalized settings (clamped values, etc.)
/// so the caller can echo the effective state.
///
/// Crash-safe via temp-file + rename. `fs::write` to the canonical path
/// directly would leave a truncated file on a crash mid-write — next
/// boot's parser would silently fall back to defaults and the
/// operator's intentional TTL/scope choice would be lost. Writing to
/// `settings.json.tmp` first and atomically renaming on top of the old
/// file means a crash either keeps the old file intact OR commits the
/// new one whole. Settings are documented as an ergonomics layer, not
/// a security boundary, but losing operator config on crash is a real
/// support-ticket source — atomic write is cheap insurance.
pub fn save(new: AgentSettings) -> Result<AgentSettings, SettingsError> {
    let canonical = canonicalize(new)?;
    let path = settings_path().ok_or(SettingsError::NoPath)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(&canonical)?;

    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, &json)?;
    // `fs::rename` on Windows IS atomic on the same volume. Guaranteed by
    // the OS to either succeed entirely or leave the destination
    // unchanged. (`%APPDATA%\Hawcx\agent\` is always one volume so the
    // same-volume invariant holds.)
    fs::rename(&tmp_path, &path)?;

    if let Ok(mut g) = CURRENT.write() {
        *g = canonical.clone();
    }
    tracing::info!(
        presence_ttl_secs = canonical.presence_ttl_secs,
        presence_scope = ?canonical.presence_scope,
        "Settings persisted"
    );
    Ok(canonical)
}

fn canonicalize(mut s: AgentSettings) -> Result<AgentSettings, SettingsError> {
    if s.presence_ttl_secs > MAX_PRESENCE_TTL_SECS {
        return Err(SettingsError::Validation(format!(
            "presence_ttl_secs must be 0..={MAX_PRESENCE_TTL_SECS}"
        )));
    }
    // Phase A.6 PR-6 — admin-imposed cap from
    // `HKLM\SOFTWARE\Hawcx\Agent\MaxPresenceTtlSecs`. Operator-set
    // ceiling that trumps whatever the dashboard slider lets the user
    // pick. Silently clamp on save so the user sees the canonical
    // value echoed back (vs. surfacing an error — picking 600s when
    // policy says 60s isn't a config typo, it's a policy gap).
    if let Some(cap) = crate::admin_policy::max_presence_ttl_secs() {
        let cap = cap as u64;
        if s.presence_ttl_secs > cap {
            tracing::info!(
                requested = s.presence_ttl_secs,
                cap,
                "Clamping presence_ttl_secs to admin-imposed cap (HKLM MaxPresenceTtlSecs)"
            );
            s.presence_ttl_secs = cap;
        }
    }
    Ok(s)
}

/// True if the presence cache should be consulted at all. False when
/// `presence_ttl_secs == 0` OR `presence_scope == Disabled` — both knobs
/// independently disable caching.
pub fn caching_active(s: &AgentSettings) -> bool {
    s.presence_ttl_secs > 0 && s.presence_scope != PresenceScope::Disabled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_pre_settings_constants() {
        let d = AgentSettings::default();
        assert_eq!(d.presence_ttl_secs, 60);
        assert_eq!(d.presence_scope, PresenceScope::PerAccount);
    }

    #[test]
    fn caching_active_is_false_when_either_knob_disables() {
        let mut s = AgentSettings::default();
        assert!(caching_active(&s));
        s.presence_ttl_secs = 0;
        assert!(!caching_active(&s));
        s.presence_ttl_secs = 60;
        s.presence_scope = PresenceScope::Disabled;
        assert!(!caching_active(&s));
    }

    #[test]
    fn canonicalize_rejects_ttl_above_one_hour() {
        let s = AgentSettings {
            presence_ttl_secs: 3601,
            presence_scope: PresenceScope::PerAccount,
        };
        assert!(matches!(canonicalize(s), Err(SettingsError::Validation(_))));
    }

    #[test]
    fn load_clamps_hand_edited_above_cap_ttl_to_max() {
        // A hand-edited settings.json with `presence_ttl_secs: 3601` should
        // be clamped at load time, not accepted verbatim. Pre-fix,
        // `load_from_disk_or_default` returned the parsed struct as-is —
        // only the save-path's `canonicalize` enforced the cap, leaving
        // the running agent with an out-of-bound TTL until the next
        // dashboard save round-tripped through canonicalize. IVV-audit
        // MEDIUM: the operator's expectation that the cap is enforced
        // is undercut.
        //
        // The expected post-clamp value is `min(MAX_PRESENCE_TTL_SECS,
        // HKLM MaxPresenceTtlSecs)` — `load_canonicalize` applies both
        // ceilings. On a fresh dev / CI box the HKLM key isn't set so
        // `admin_policy::max_presence_ttl_secs()` returns None and the
        // expected value is `MAX_PRESENCE_TTL_SECS`. On a machine where
        // the MSI was installed for local testing the HKLM cap may be
        // below 3600; this test must remain deterministic across both
        // environments by computing the expected value from the same
        // policy lookup `load_canonicalize` does, rather than hardcoding
        // `MAX_PRESENCE_TTL_SECS`.
        let parsed: AgentSettings =
            serde_json::from_slice(br#"{"presence_ttl_secs": 3601}"#).expect("parse");
        // Pre-fix: parsed.presence_ttl_secs == 3601 (out of bounds, no clamp).
        // Post-fix: load_canonicalize clamps to the cap.
        let canonical = load_canonicalize(parsed);
        let admin_cap = crate::admin_policy::max_presence_ttl_secs()
            .map(|c| c as u64)
            .unwrap_or(u64::MAX);
        let expected = std::cmp::min(MAX_PRESENCE_TTL_SECS, admin_cap);
        assert_eq!(
            canonical.presence_ttl_secs, expected,
            "loaded TTL must be clamped to min(MAX_PRESENCE_TTL_SECS, HKLM cap) = {expected}"
        );
        assert!(canonical.presence_ttl_secs <= MAX_PRESENCE_TTL_SECS);
    }

    #[test]
    fn load_canonicalize_passes_in_bound_values_unchanged() {
        let s = AgentSettings {
            presence_ttl_secs: 120,
            presence_scope: PresenceScope::PerAccount,
        };
        let out = load_canonicalize(s.clone());
        assert_eq!(out, s, "in-bound values must be left alone");
    }

    #[test]
    fn missing_field_falls_back_to_default_via_serde_default() {
        // Operator hand-edits the file, omits a field — we should round-
        // trip through defaults rather than dying at parse time.
        let json = br#"{"presence_ttl_secs": 30}"#;
        let parsed: AgentSettings = serde_json::from_slice(json).expect("parse");
        assert_eq!(parsed.presence_ttl_secs, 30);
        assert_eq!(parsed.presence_scope, PresenceScope::PerAccount);
    }
}
