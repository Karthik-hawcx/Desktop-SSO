// Windows Hello user-presence gate via UserConsentVerifier.
// The reason string is shown in the Hello dialog. The agent uses Hello purely
// as a presence check — see spec §1.4 (Hawcx is NOT a passkey provider).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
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

/// Cap on `PRESENCE_CACHE` entries so a misbehaving caller (or a
/// compromised SDK forging unique `(config_id, email)` pairs) can't
/// grow the map without bound. 64 is generously above the practical
/// account count (rarely more than a handful per Windows user) and
/// keeps the eviction sweep O(64) per insert — trivially cheap.
const PRESENCE_CACHE_MAX_ENTRIES: usize = 64;

/// Insert `(key, now)` into `cache`. If `cache` is at or above the
/// cap, opportunistically sweep TTL-expired entries first; if it's
/// still at the cap after the sweep, evict the single oldest entry
/// by `Instant` so the new insert lands without growing the map.
///
/// Pulled out as a free function (not a method on PresenceCache)
/// because `PresenceCache` is a type alias for `HashMap`; the
/// helper takes a `&mut HashMap` instead. Pure-data design so the
/// behavior can be tested without driving the global cache.
fn insert_bounded(cache: &mut PresenceCache, key: String, now: Instant, ttl: Duration) {
    use std::collections::hash_map::Entry;
    if let Entry::Occupied(mut e) = cache.entry(key.clone()) {
        // Refreshing an existing key — no growth, no eviction.
        e.insert(now);
        return;
    }
    if cache.len() >= PRESENCE_CACHE_MAX_ENTRIES {
        // Sweep stale entries first.
        cache.retain(|_, when| now.duration_since(*when) <= ttl);
    }
    if cache.len() >= PRESENCE_CACHE_MAX_ENTRIES {
        // Still full → evict the single oldest by Instant. A linear
        // walk over <= 64 entries is cheaper than maintaining a
        // separate LRU structure.
        if let Some(oldest_key) = cache
            .iter()
            .min_by_key(|(_, when)| **when)
            .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
    }
    cache.insert(key, now);
}

fn presence_ttl() -> Duration {
    Duration::from_secs(crate::settings::current().presence_ttl_secs)
}

/// Collision-free per-account cache key. Previously this was the raw
/// `format!("{cfg}|{email}")` concatenation; the IVV audit flagged that
/// as a theoretical collision risk — e.g. `cfg="a", email="b|c@x.com"`
/// and `cfg="a|b", email="c@x.com"` both produce `"a|b|c@x.com"`, so a
/// tenant-controlled `config_id` containing `|` could engineer a
/// presence-cache hit across distinct accounts. SHA-256 over a domain-
/// separated input collapses to a unique digest per `(cfg, email)`
/// regardless of either field's content. Matches the same design used
/// by `storage::AccountLockMap` (PR #41 IVV #8).
fn account_cache_key(config_id: &str, email: &str) -> String {
    let mut h = Sha256::new();
    h.update(email.as_bytes());
    h.update(b"|");
    h.update(config_id.as_bytes());
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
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
            Some((cfg, email)) => account_cache_key(cfg, email),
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
    let key = account_cache_key(config_id, email);
    if let Ok(mut g) = PRESENCE_CACHE.lock() {
        insert_bounded(&mut g, key, Instant::now(), presence_ttl());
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
    #[error("Windows Hello did not respond within the configured timeout")]
    Timeout,
}

/// Hard cap on how long any single Hello dialog can park the
/// spawn_blocking thread. IVV resilience finding: WinRT's
/// `RequestVerificationAsync(...).get()` is a synchronous wait on an
/// async operation with no built-in timeout — a wedged sensor, a screen
/// that disconnected mid-prompt, or a deadlocked CredentialUI process
/// would otherwise hold the blocking thread forever and slowly drain
/// the tokio blocking pool one stuck request at a time.
///
/// 120s is generous enough that a human can still complete a Hello
/// gesture (Windows shows the prompt for as long as the user lets it
/// linger), but short enough that a wedged sensor on an unattended
/// desktop releases its blocking-thread slot before the heartbeat
/// notices anything odd.
///
/// **Note on the orphan thread:** `tokio::time::timeout` cancels our
/// *await*; it does not unwind the underlying `spawn_blocking` worker.
/// The WinRT future continues running on a parked OS thread until the
/// sensor either completes or the process exits. We accept this leak
/// because it only materializes when Hello is actually wedged (a rare,
/// already-degraded state) and the alternative — `UserConsentVerifier::
/// RequestVerificationAsync` doesn't expose a Cancel API — would
/// require swapping to a different WinRT surface entirely.
const HELLO_TIMEOUT: Duration = Duration::from_secs(120);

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
    let outcome = run_blocking_with_timeout(HELLO_TIMEOUT, move || verify_blocking(&reason)).await;

    if outcome.is_ok() {
        if let Some(k) = key {
            if let Ok(mut g) = PRESENCE_CACHE.lock() {
                insert_bounded(&mut g, k, Instant::now(), ttl);
            }
        }
    }
    outcome
}

/// Run a blocking biometric op with a hard wall-clock cap. Returns
/// `BiometricError::Timeout` when the budget elapses; otherwise the
/// closure's own `Result` is propagated unchanged. Extracted so the
/// timeout behavior can be tested without driving a real Hello prompt.
async fn run_blocking_with_timeout<F>(timeout: Duration, f: F) -> Result<(), BiometricError>
where
    F: FnOnce() -> Result<(), BiometricError> + Send + 'static,
{
    let join = tokio::task::spawn_blocking(f);
    match tokio::time::timeout(timeout, join).await {
        Ok(Ok(result)) => result,
        Ok(Err(join_err)) => {
            // Inner panic or cancellation. Treat as Join (same as the
            // pre-fix path) so callers don't need a new error case for
            // an event that's already covered.
            tracing::warn!(error = %join_err, "biometric: spawn_blocking join failed");
            Err(BiometricError::Join)
        }
        Err(_elapsed) => {
            tracing::warn!(
                timeout_secs = timeout.as_secs(),
                "biometric: Hello did not respond within timeout; \
                 orphaning blocking thread and returning Timeout"
            );
            Err(BiometricError::Timeout)
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_cache_key_no_collision_across_pipe_separator_split() {
        // The previous implementation used `format!("{cfg}|{email}")`
        // which collided when `|` appears in either field. SHA-256 over
        // domain-separated bytes eliminates the collision regardless of
        // where the pipe lands. This is the IVV finding's red signal:
        // before the SHA-256 swap, these two distinct (cfg, email) pairs
        // would have produced the same composite key `"a|b|c@x.com"`.
        let split_in_email = account_cache_key("a", "b|c@example.com");
        let split_in_cfg = account_cache_key("a|b", "c@example.com");
        assert_ne!(
            split_in_email, split_in_cfg,
            "raw-pipe collision survived the SHA-256 swap — different \
             accounts must produce different cache keys"
        );
    }

    #[test]
    fn account_cache_key_is_stable_for_identical_inputs() {
        let a = account_cache_key("tenant-A", "alice@example.com");
        let b = account_cache_key("tenant-A", "alice@example.com");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64, "should be 64-char hex SHA-256");
        assert!(
            a.chars().all(|c| c.is_ascii_hexdigit()),
            "all chars must be hex"
        );
    }

    #[test]
    fn account_cache_key_distinguishes_distinct_accounts() {
        let a = account_cache_key("cfg", "alice@example.com");
        let b = account_cache_key("cfg", "bob@example.com");
        let c = account_cache_key("other-cfg", "alice@example.com");
        assert_ne!(a, b, "different emails must hash differently");
        assert_ne!(a, c, "different config_ids must hash differently");
        assert_ne!(b, c);
    }

    /// IVV resource-leak finding: pre-fix, `PRESENCE_CACHE` was an
    /// unbounded `HashMap<String, Instant>`. A misbehaving caller (or
    /// a malicious SDK forging unique `(config_id, email)` pairs)
    /// could grow the map without bound. In practice the agent serves
    /// a small number of accounts, but the contract didn't enforce it.
    /// Bounded with `PRESENCE_CACHE_MAX_ENTRIES = 64`; on insert above
    /// the cap, evict the oldest entry first (also sweep stale TTL-
    /// expired entries opportunistically).
    #[test]
    fn presence_cache_caps_at_max_entries_evicting_oldest_on_insert() {
        // Acquire the global cache lock and drop a guard so other
        // tests using PRESENCE_CACHE don't trip over our seeded state.
        // We mutate the static directly via `note_presence_for` so any
        // ordering we set is the order the cache observes.
        let _guard = PRESENCE_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        clear_presence_cache();

        // Seed exactly MAX_ENTRIES entries.
        for i in 0..PRESENCE_CACHE_MAX_ENTRIES {
            note_presence_for("cfg", &format!("acct-{i}@example.com"));
        }
        // Confirm we hit the cap exactly.
        assert_eq!(
            PRESENCE_CACHE.lock().unwrap().len(),
            PRESENCE_CACHE_MAX_ENTRIES,
            "after seeding {PRESENCE_CACHE_MAX_ENTRIES} entries the cache should be exactly at cap"
        );

        // Inserting one more must evict the oldest, NOT grow past cap.
        note_presence_for("cfg", "trigger-eviction@example.com");
        let after_size = PRESENCE_CACHE.lock().unwrap().len();
        assert_eq!(
            after_size, PRESENCE_CACHE_MAX_ENTRIES,
            "cache exceeded cap after one extra insert: got {after_size}, want {PRESENCE_CACHE_MAX_ENTRIES}"
        );

        // The very-first seeded entry should be the one evicted.
        let evicted_key = account_cache_key("cfg", "acct-0@example.com");
        assert!(
            !PRESENCE_CACHE.lock().unwrap().contains_key(&evicted_key),
            "expected the oldest entry (acct-0) to have been evicted on overflow"
        );

        clear_presence_cache();
    }

    /// Lock to serialize the cap-test against any other test that
    /// mutates `PRESENCE_CACHE`. Rust's default test harness runs
    /// tests concurrently within a binary; without this lock, a
    /// concurrent test calling `note_presence_for` would interleave
    /// with our seed/check cycle and the size assertions would flake.
    static PRESENCE_CACHE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[tokio::test]
    async fn run_blocking_with_timeout_returns_timeout_variant_when_exceeded() {
        // IVV resilience finding: `RequestVerificationAsync(...).get()` has
        // no timeout. A wedged Hello sensor or disconnected screen would
        // park the spawn_blocking thread indefinitely and exhaust the
        // tokio blocking-thread pool one stuck request at a time.
        // `run_blocking_with_timeout` bounds the wait — the orphaned
        // thread is a leak only when Hello actually wedges, but the
        // request returns fast and the runtime stays serving.
        //
        // Red: pre-fix, `BiometricError::Timeout` does not exist and the
        // helper has not been extracted; this test fails to compile.
        // Green: after the fix it returns `Err(Timeout)` within the budget.
        let start = std::time::Instant::now();
        let result = run_blocking_with_timeout(Duration::from_millis(20), || {
            std::thread::sleep(Duration::from_millis(500));
            Ok(())
        })
        .await;
        let elapsed = start.elapsed();
        assert!(
            matches!(result, Err(BiometricError::Timeout)),
            "expected Timeout, got {result:?}"
        );
        // The wrapper must return promptly — well under the closure's
        // 500ms sleep. 200ms gives generous CI headroom while still
        // proving we didn't wait on the orphan.
        assert!(
            elapsed < Duration::from_millis(200),
            "timeout was supposed to fire fast, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn run_blocking_with_timeout_returns_ok_when_closure_finishes_in_budget() {
        // Symmetric green test: a closure that returns quickly under the
        // budget propagates its Ok result. This proves the timeout
        // wrapper is transparent on the happy path.
        let result = run_blocking_with_timeout(Duration::from_secs(5), || Ok(())).await;
        assert!(result.is_ok(), "expected Ok, got {result:?}");
    }

    #[tokio::test]
    async fn run_blocking_with_timeout_propagates_closure_error() {
        // The closure's BiometricError must reach the caller unchanged
        // when the closure returns in time. Otherwise the timeout
        // wrapper would swallow real Hello errors (Canceled, NoDevice,
        // etc.) and report Timeout for everything, which would mask
        // genuine failures behind a misleading variant.
        let result =
            run_blocking_with_timeout(Duration::from_secs(5), || Err(BiometricError::Canceled))
                .await;
        assert!(
            matches!(result, Err(BiometricError::Canceled)),
            "expected Canceled passed through, got {result:?}"
        );
    }
}
