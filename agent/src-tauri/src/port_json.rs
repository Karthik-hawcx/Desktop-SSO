// Port-conflict fallback manifest (Phase A.6 PR-4).
//
// Multi-user-on-one-machine scenarios (Fast User Switching, RDP, family
// PC) put two agent processes on the same Windows machine — each in
// its own Windows-user session, each per-user-isolated, but both
// trying to bind `127.0.0.1:4443`. The first user wins; the second
// hits `EADDRINUSE` and either fails or has to fall back.
//
// PR-4's design: the server tries `127.0.0.1:HAWCX_AGENT_PORT` (default
// 4443); on `AddrInUse`, it binds ephemeral `127.0.0.1:0` and lets the
// OS pick a free port. The chosen port lands in
// `%APPDATA%\Hawcx\agent\port.json` so dashboard / Tauri-IPC clients
// (which run in-process) and informed external clients can discover it.
//
// **Why no HMAC tag** (deviation from spec §11.3 wire format). The
// original spec had a `tag` field claimed to be `HMAC(per_user_secret,
// port)` to defeat port-redirect attacks. But the per-user secret was
// supposed to live in `KeyCredentialManager` — accessible only with
// Hello — and the SDK runs in a browser that has zero access to
// KeyCredentialManager. So the SDK could not compute the HMAC even if
// it wanted to. PR-4 drops the `tag` field; the real authentication
// is the agent's pinned TLS cert, which is the per-machine identity
// the SDK validates at handshake time. The cert's SHA-256 fingerprint
// is included in the manifest as a sanity check (SDK computes the
// same hash and refuses to read a port.json that points at a
// different agent identity), but the fingerprint isn't a secret —
// the SDK has access to the cert PEM via the same `%APPDATA%` path.
//
// **What changed with GA prereq #10.** The discovery-manifest stance
// holds for the file's *purpose* (telling consumers where the agent
// lives), but the file is now ALSO the channel by which the agent's
// per-session bearer token reaches its SDK consumers. The token is
// only useful to a caller that can already read this file from disk,
// so the trust model is unchanged: same-Windows-user file access is
// the gate. What the token adds: a token-aware agent can reject HTTP
// requests from callers that bypass the file (curl, scripts, browser
// extensions probing 127.0.0.1 without reading port.json). The TLS
// cert remains the per-machine identity; the bearer token is per-
// session and rotates on every agent restart. Together they layer
// machine-identity (cert) + session-witness (token) on top of the
// already-present loopback-bind + CORS-pin + Hello-gate stack.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Process-global record of the actual bound port, set once by
/// `server::run` after `bind_with_fallback` returns. Heartbeat and
/// `/v1/health` both read from here so a fallback-to-ephemeral
/// scenario reports the real port (e.g. `127.0.0.1:63031`) rather
/// than the configured-but-unbound port. `None` until the server
/// has bound — callers that read pre-bind get a graceful fallback.
static BOUND_PORT: OnceLock<u16> = OnceLock::new();

pub fn set_bound_port(port: u16) {
    let _ = BOUND_PORT.set(port);
}

pub fn bound_port() -> Option<u16> {
    BOUND_PORT.get().copied()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortManifest {
    /// Schema version. Bumped on breaking shape changes. Bumped to 2
    /// when the `bearer_token` field landed (GA prereq #10).
    pub schema_version: u32,
    /// Loopback port the agent bound. Always `127.0.0.1:port`; the
    /// caller is responsible for pre-pending the loopback address.
    pub port: u16,
    /// PID of the agent process. Useful for the dashboard to confirm
    /// the agent it talks to is the one whose port.json it just read.
    pub pid: u32,
    /// SHA-256 of the agent's TLS cert PEM bytes (`agent.pem` content).
    /// Hex-encoded, lowercase, no separators. Lets a reader confirm
    /// "this manifest was emitted by an agent whose cert I already
    /// trust" before opening the socket. Real authentication is done
    /// by the TLS handshake; this is a discovery sanity check.
    pub cert_sha256_hex: String,
    /// GA prereq #10 — per-session bearer token. 43 base64url chars
    /// (32 bytes of OS-CSPRNG entropy). The token rotates on every
    /// agent restart and is never persisted beyond this file. SDK
    /// consumers read it here and send it as
    /// `Authorization: Bearer <token>` on every `/v1/*` request
    /// (post-rollout — enforcement is currently off; see the
    /// file-header comment for the deploy plan). Optional in the
    /// serde shape with `#[serde(default)]` so a pre-#10 reader
    /// parsing a new manifest doesn't crash, and so a new reader
    /// parsing a legacy on-disk manifest sees `bearer_token = ""`
    /// (signals "no token available; agent is running pre-#10").
    /// The token is NOT a secret in the strong sense — anyone with
    /// file-read access to %APPDATA%\Hawcx\agent\port.json can read
    /// it. The Windows-user ACL on the keys dir + the file's
    /// per-user APPDATA location is the only barrier. That's
    /// adequate for the threat model (same-user processes are
    /// already trusted by DPAPI); the token's value is rejecting
    /// callers that bypass the file entirely (curl, browser
    /// extensions, npm scripts).
    #[serde(default)]
    pub bearer_token: String,
    /// Unix-millis the manifest was written.
    pub issued_at_ms: i64,
}

impl PortManifest {
    pub fn new(port: u16, cert_pem: &str, bearer_token: &str) -> Self {
        let mut h = Sha256::new();
        h.update(cert_pem.as_bytes());
        let digest = h.finalize();
        let cert_sha256_hex = digest.iter().fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{:02x}", b);
            s
        });
        let issued_at_ms = crate::crypto::now_ms();
        Self {
            schema_version: 2,
            port,
            pid: std::process::id(),
            cert_sha256_hex,
            bearer_token: bearer_token.to_string(),
            issued_at_ms,
        }
    }
}

#[derive(Debug, Error)]
pub enum PortJsonError {
    #[error("could not resolve %APPDATA%")]
    NoAppData,
    #[error("port.json I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("port.json JSON serialize failed: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Resolve the canonical port.json path. `%APPDATA%\Hawcx\agent\port.json`.
pub fn manifest_path() -> Option<PathBuf> {
    Some(
        dirs::config_dir()?
            .join("Hawcx")
            .join("agent")
            .join("port.json"),
    )
}

/// Atomic temp-file + rename write. A crash mid-write either keeps the
/// old manifest intact OR commits the new one whole. Same crash-safety
/// pattern as `settings::save()`.
pub fn write(manifest: &PortManifest) -> Result<(), PortJsonError> {
    let path = manifest_path().ok_or(PortJsonError::NoAppData)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(manifest)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &json)?;
    fs::rename(&tmp, &path)?;
    tracing::info!(
        port = manifest.port,
        path = %path.display(),
        "port.json manifest written"
    );
    Ok(())
}

/// Best-effort cleanup on graceful shutdown. Not strictly required —
/// stale port.json on next boot is harmless because the agent
/// overwrites at startup — but keeps `%APPDATA%` tidy. Failures are
/// logged at debug.
#[allow(dead_code)] // wired into the shutdown path in a follow-up panic-hook PR
pub fn remove_if_present() {
    let Some(path) = manifest_path() else {
        return;
    };
    if let Err(e) = fs::remove_file(&path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::debug!(error = %e, path = %path.display(), "port.json remove failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_sha256_is_stable_for_identical_input() {
        let m1 = PortManifest::new(4443, "PEM-CONTENT-A", "tok-A");
        let m2 = PortManifest::new(4443, "PEM-CONTENT-A", "tok-A");
        assert_eq!(m1.cert_sha256_hex, m2.cert_sha256_hex);
        assert_eq!(m1.cert_sha256_hex.len(), 64); // 256 bits hex
        assert!(m1
            .cert_sha256_hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && (c.is_ascii_digit() || c.is_ascii_lowercase())));
    }

    #[test]
    fn cert_sha256_differs_for_different_certs() {
        let m1 = PortManifest::new(4443, "PEM-A", "tok-A");
        let m2 = PortManifest::new(4443, "PEM-B", "tok-A");
        assert_ne!(m1.cert_sha256_hex, m2.cert_sha256_hex);
    }

    #[test]
    fn manifest_round_trips_via_json() {
        let m = PortManifest::new(49832, "PEM-X", "session-token-AABBCC");
        let json = serde_json::to_string(&m).unwrap();
        let back: PortManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.port, 49832);
        assert_eq!(back.cert_sha256_hex, m.cert_sha256_hex);
        assert_eq!(back.schema_version, 2);
        assert_eq!(back.bearer_token, "session-token-AABBCC");
    }

    #[test]
    fn bearer_token_round_trips_verbatim() {
        // The token is sent on the wire as-is (no parsing, no
        // normalization). Round-tripping through JSON must preserve
        // it byte-for-byte — base64url chars are JSON-safe, but a
        // future serde rename or default attribute could break this.
        let raw = "rdT2k_5Yc-xyZ9Aabbccddeeff112233445566778899AA";
        let m = PortManifest::new(4443, "PEM", raw);
        let json = serde_json::to_string(&m).unwrap();
        let back: PortManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.bearer_token, raw);
    }

    #[test]
    fn legacy_v1_manifest_parses_with_empty_bearer_token() {
        // Forward-compat: a new agent must be able to parse a legacy
        // v1 manifest (no `bearer_token` field). `#[serde(default)]`
        // on the field yields the empty string, which downstream
        // consumers treat as "no token available."
        let legacy = serde_json::json!({
            "schema_version": 1,
            "port": 4443,
            "pid": 1234,
            "cert_sha256_hex": "deadbeef",
            "issued_at_ms": 1_700_000_000_000_i64,
        });
        let back: PortManifest = serde_json::from_value(legacy).unwrap();
        assert_eq!(back.port, 4443);
        assert_eq!(back.schema_version, 1);
        assert_eq!(
            back.bearer_token, "",
            "missing bearer_token field must default to empty string for v1 compat"
        );
    }

    #[test]
    fn schema_version_bumped_to_2_for_token_carrying_manifest() {
        // Pin the property explicitly so a future refactor that adds
        // another field doesn't quietly drop the schema bump.
        let m = PortManifest::new(4443, "PEM", "x");
        assert_eq!(
            m.schema_version, 2,
            "PortManifest::new must emit schema_version=2 now that bearer_token is part of the wire shape"
        );
    }
}
