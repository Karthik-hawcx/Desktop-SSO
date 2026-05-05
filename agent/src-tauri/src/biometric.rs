// Windows Hello user-presence gate via UserConsentVerifier.
// The reason string is shown in the Hello dialog. The agent uses Hello purely
// as a presence check — see spec §1.4 (Hawcx is NOT a passkey provider).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use thiserror::Error;
use windows::core::HSTRING;
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};

/// Recent-presence cache, **scope + TTL configurable** via the dashboard's
/// Settings tab (persisted to `settings.json` — see `crate::settings`).
///
/// Default scope is per-account: each `(config_id, email)` pair has its
/// own last-Hello timestamp, so verifying as alice does not satisfy a
/// subsequent verification as bob. `Universal` collapses every key to
/// `__universal__`. `Disabled` skips the cache entirely.
///
/// Default TTL is 60 seconds — short enough that walking-away-and-back
/// forces a fresh gate, long enough that picker click → Hello → retry
/// click flows don't re-prompt. Operators can lower or raise this via
/// the Settings tab; `0` means "no caching" (same as `Disabled` scope).
///
/// Cleared on agent restart and on the tray's "Lock now" action.
type PresenceCache = HashMap<String, Instant>;
static PRESENCE_CACHE: Lazy<Mutex<PresenceCache>> = Lazy::new(|| Mutex::new(HashMap::new()));
const UNIVERSAL_KEY: &str = "__universal__";

fn presence_ttl() -> Duration {
    Duration::from_secs(crate::settings::current().presence_ttl_secs)
}

/// `Some(key)` when the cache should be consulted/written for this call.
/// `None` when caching is disabled (TTL=0 OR scope=Disabled), in which
/// case callers must skip both the read and the write paths.
fn cache_key(account: Option<(&str, &str)>) -> Option<String> {
    let s = crate::settings::current();
    if !crate::settings::caching_active(&s) {
        return None;
    }
    use crate::settings::PresenceScope;
    Some(match s.presence_scope {
        PresenceScope::Universal => UNIVERSAL_KEY.to_string(),
        PresenceScope::PerAccount => match account {
            Some((cfg, email)) => format!("{cfg}|{email}"),
            None => UNIVERSAL_KEY.to_string(),
        },
        // Disabled is filtered above by caching_active().
        PresenceScope::Disabled => unreachable!(),
    })
}

pub fn clear_presence_cache() {
    if let Ok(mut g) = PRESENCE_CACHE.lock() {
        g.clear();
    }
}

/// Record that Hello fired through a non-`verify_user_presence` path —
/// specifically, when `TpmKeyStore` triggers Hello implicitly during
/// wrap-key derivation (`KeyCredentialManager::request_signature`). The
/// keystore op succeeding implies Hello passed; we record `now()` so
/// `/v1/health` can surface `last_hello_age_seconds` correctly.
///
/// Caller should invoke this *after* the keystore op returns Ok and only
/// when `KeyStore::is_hello_gated()` is true (i.e. Hello fired implicitly,
/// not via the explicit `verify_user_presence_for` path which already
/// records on success).
///
/// **Observability-only:** this function is intentionally decoupled from
/// the caching gate. It records timestamps unconditionally — even when
/// `caching_active(...)` is false (TTL=0 or scope=Disabled) — so
/// `/v1/health` reflects "Hello fired N seconds ago" regardless of
/// whether the cache is being consulted as a Hello-skip gate. The actual
/// gate (cache lookup that bypasses Hello) lives in
/// `verify_user_presence_inner` and stays scope-aware via `cache_key()`.
pub fn note_presence_for(config_id: &str, email: &str) {
    // Always build a key; ignore scope here. Under PerAccount/Universal
    // we record under the per-account composite so a subsequent gated
    // lookup with the same (cfg, email) can still hit. Under Disabled,
    // gated lookups skip the cache anyway, so the recorded entry is
    // observability-only and never short-circuits a Hello prompt.
    let key = format!("{config_id}|{email}");
    if let Ok(mut g) = PRESENCE_CACHE.lock() {
        g.insert(key, Instant::now());
    }
}

/// Returns Some(seconds_since_last_hello) for the most-recent valid cache
/// entry across any account, else None. Used by the tray "Show status"
/// toast and `/v1/health`. The TTL window is whatever the operator
/// configured (default 60s).
///
/// Returns the most recent Hello regardless of caching mode (the cache
/// walk is observability, not the gate). `note_presence_for` records
/// timestamps unconditionally so this surface keeps working even when
/// the operator has set TTL=0 or scope=Disabled — those settings mean
/// "every gated call re-prompts," not "hide the timestamp from health."
/// The Hello-skip gate itself lives in `verify_user_presence_inner` and
/// remains scope-aware via `cache_key()`.
pub fn last_presence_seconds() -> Option<u64> {
    let g = PRESENCE_CACHE.lock().ok()?;
    let ttl = presence_ttl();
    let now = Instant::now();
    let mut best: Option<u64> = None;
    for &t in g.values() {
        let elapsed = now.duration_since(t);
        if elapsed <= ttl {
            let secs = elapsed.as_secs();
            best = Some(match best {
                Some(prev) => prev.min(secs),
                None => secs,
            });
        }
    }
    best
}

#[derive(Debug, Error)]
pub enum BiometricError {
    #[error("Windows Hello hardware not available on this device")]
    NoDevice,
    #[error("Windows Hello not configured for the current user")]
    NotConfigured,
    #[error("Windows Hello disabled by group policy")]
    DisabledByPolicy,
    #[error("Windows Hello sensor is busy")]
    DeviceBusy,
    #[error("retry limit reached")]
    RetriesExhausted,
    #[error("user cancelled the Hello prompt")]
    Canceled,
    #[error("Windows Hello returned an unexpected result: {0:?}")]
    Unexpected(UserConsentVerificationResult),
    #[error("Windows Hello unavailable: {0:?}")]
    Unavailable(UserConsentVerifierAvailability),
    #[error("WinRT call failed: {0}")]
    WinRt(#[from] windows::core::Error),
    #[error("blocking task join error")]
    Join,
}

/// Trigger a Windows Hello prompt and resolve when the user responds.
/// Universal (no account context) variant — uses the `__universal__`
/// cache key so the result is shared across calls that don't carry an
/// account identifier.
pub async fn verify_user_presence(reason: &str) -> Result<(), BiometricError> {
    verify_user_presence_inner(None, reason).await
}

/// Per-account variant. Cache + verification are scoped to the supplied
/// `(config_id, email)`. Verifying as alice does not satisfy a subsequent
/// verification as bob — even within the TTL.
pub async fn verify_user_presence_for(
    config_id: &str,
    email: &str,
    reason: &str,
) -> Result<(), BiometricError> {
    verify_user_presence_inner(Some((config_id, email)), reason).await
}

async fn verify_user_presence_inner(
    account: Option<(&str, &str)>,
    reason: &str,
) -> Result<(), BiometricError> {
    let key = cache_key(account);
    let ttl = presence_ttl();

    if let Some(ref k) = key {
        if let Ok(g) = PRESENCE_CACHE.lock() {
            if let Some(when) = g.get(k) {
                let elapsed = when.elapsed();
                if elapsed <= ttl {
                    tracing::info!(
                        cache_key = %k,
                        age_s = elapsed.as_secs(),
                        "Presence cache hit; skipping Hello prompt"
                    );
                    return Ok(());
                }
            }
        }
    }

    let reason = reason.to_string();
    let outcome = tokio::task::spawn_blocking(move || verify_blocking(&reason))
        .await
        .map_err(|_| BiometricError::Join)?;

    if outcome.is_ok() {
        if let Some(k) = key {
            if let Ok(mut g) = PRESENCE_CACHE.lock() {
                g.insert(k, Instant::now());
            }
        }
    }
    outcome
}

fn verify_blocking(reason: &str) -> Result<(), BiometricError> {
    let availability = UserConsentVerifier::CheckAvailabilityAsync()?.get()?;
    if availability != UserConsentVerifierAvailability::Available {
        return Err(map_unavailable(availability));
    }

    let hreason = HSTRING::from(reason);
    let result = UserConsentVerifier::RequestVerificationAsync(&hreason)?.get()?;
    map_result(result)
}

fn map_unavailable(a: UserConsentVerifierAvailability) -> BiometricError {
    match a {
        UserConsentVerifierAvailability::DeviceNotPresent => BiometricError::NoDevice,
        UserConsentVerifierAvailability::NotConfiguredForUser => BiometricError::NotConfigured,
        UserConsentVerifierAvailability::DisabledByPolicy => BiometricError::DisabledByPolicy,
        UserConsentVerifierAvailability::DeviceBusy => BiometricError::DeviceBusy,
        other => BiometricError::Unavailable(other),
    }
}

fn map_result(r: UserConsentVerificationResult) -> Result<(), BiometricError> {
    match r {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::DeviceNotPresent => Err(BiometricError::NoDevice),
        UserConsentVerificationResult::NotConfiguredForUser => Err(BiometricError::NotConfigured),
        UserConsentVerificationResult::DisabledByPolicy => Err(BiometricError::DisabledByPolicy),
        UserConsentVerificationResult::DeviceBusy => Err(BiometricError::DeviceBusy),
        UserConsentVerificationResult::RetriesExhausted => Err(BiometricError::RetriesExhausted),
        UserConsentVerificationResult::Canceled => Err(BiometricError::Canceled),
        other => Err(BiometricError::Unexpected(other)),
    }
}
