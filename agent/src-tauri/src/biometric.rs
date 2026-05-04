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

/// Recent-presence cache, **per-account**. Each `(config_id, email)` pair
/// has its own last-Hello timestamp; verifying as alice does not satisfy
/// a subsequent verification as bob. Calls with no account context (the
/// legacy `verify_user_presence` path) use the special key `__universal__`
/// — those still cache, but only against each other.
///
/// TTL is short by design: 60 seconds. Long enough that a user clicking
/// the picker, getting prompted, and clicking again to retry won't be
/// re-prompted; short enough that walking-away-and-back forces a fresh
/// gate.
///
/// Cleared on agent restart and on the tray's "Lock now" action.
type PresenceCache = HashMap<String, Instant>;
static PRESENCE_CACHE: Lazy<Mutex<PresenceCache>> = Lazy::new(|| Mutex::new(HashMap::new()));
const PRESENCE_TTL: Duration = Duration::from_secs(60);
const UNIVERSAL_KEY: &str = "__universal__";

fn cache_key(account: Option<(&str, &str)>) -> String {
    match account {
        Some((cfg, email)) => format!("{cfg}|{email}"),
        None => UNIVERSAL_KEY.to_string(),
    }
}

pub fn clear_presence_cache() {
    if let Ok(mut g) = PRESENCE_CACHE.lock() {
        g.clear();
    }
}

/// Record that Hello fired through a non-`verify_user_presence` path —
/// specifically, when `TpmKeyStore` triggers Hello implicitly during
/// wrap-key derivation (`KeyCredentialManager::request_signature`). The
/// keystore op succeeding implies Hello passed; we record `now()` so the
/// 60s presence cache reflects it and `/v1/health` can surface
/// `last_hello_age_seconds` correctly.
///
/// Caller should invoke this *after* the keystore op returns Ok and only
/// when `KeyStore::is_hello_gated()` is true (i.e. Hello fired implicitly,
/// not via the explicit `verify_user_presence_for` path which already
/// records on success).
pub fn note_presence_for(config_id: &str, email: &str) {
    let key = cache_key(Some((config_id, email)));
    if let Ok(mut g) = PRESENCE_CACHE.lock() {
        g.insert(key, Instant::now());
    }
}

/// Returns Some(seconds_since_last_hello) for the most-recent valid cache
/// entry across any account, else None. Used by the tray "Show status"
/// toast. (The toast is a glance-level summary, so a global "most recent"
/// is the right semantic; the per-account scoping still applies to the
/// actual verify path.)
pub fn last_presence_seconds() -> Option<u64> {
    let g = PRESENCE_CACHE.lock().ok()?;
    let now = Instant::now();
    let mut best: Option<u64> = None;
    for &t in g.values() {
        let elapsed = now.duration_since(t);
        if elapsed <= PRESENCE_TTL {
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

    if let Ok(g) = PRESENCE_CACHE.lock() {
        if let Some(when) = g.get(&key) {
            let elapsed = when.elapsed();
            if elapsed <= PRESENCE_TTL {
                tracing::info!(
                    cache_key = %key,
                    age_s = elapsed.as_secs(),
                    "Presence cache hit; skipping Hello prompt"
                );
                return Ok(());
            }
        }
    }

    let reason = reason.to_string();
    let outcome = tokio::task::spawn_blocking(move || verify_blocking(&reason))
        .await
        .map_err(|_| BiometricError::Join)?;

    if outcome.is_ok() {
        if let Ok(mut g) = PRESENCE_CACHE.lock() {
            g.insert(key, Instant::now());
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
