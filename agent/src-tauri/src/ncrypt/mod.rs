// Phase A.4 — Windows NCrypt wrapper for TPM-resident UAK keys.
//
// The Win32 NCrypt API (also called "Cryptography Next Generation" / CNG)
// exposes asymmetric crypto via a provider-and-key-handle model. On Windows
// 11 with TPM 2.0, the "Microsoft Platform Crypto Provider" backs key handles
// directly with the TPM — private key material never appears in any process
// memory. We use it for the User App Key (UAK), a P-256 ECDH key whose
// private side is created and used inside the TPM via NCryptSecretAgreement.
//
// All TPM-touching calls live behind the `NCryptBackend` trait so unit tests
// can use the in-memory MockBackend (which fires zero OS prompts).

use std::sync::Arc;

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum NCryptError {
    #[error("Microsoft Platform Crypto Provider unavailable on this device — TPM 2.0 required")]
    TpmRequired,
    #[error("NCrypt operation failed: 0x{hresult:08X} ({context})")]
    Hresult { hresult: i32, context: &'static str },
    #[error("user declined the Windows Hello prompt or device is locked out")]
    UserDeclined,
    #[error("malformed key material: {0}")]
    Malformed(&'static str),
    #[error("named key not found: {0}")]
    NotFound(String),
}

/// Public interface every NCrypt operation flows through. The mock impl
/// exists for unit tests; the real impl is installed at agent startup.
///
/// Phase A.4 (Hawcx_v1_Windows_Agent_Profile §3, §12) targets the
/// invariant "SS never leaves the TPM in scalar form". The trait shape
/// reflects that target: `secret_agreement` returns an opaque
/// `SecretHandle` and downstream keys are derived via `derive_hkdf`
/// against that handle, so the trait *itself* does not expose SS bytes.
/// SK0, SK1, SK2, HDS, and SS_tag are 32-byte HKDF outputs.
///
/// **Implementation deviation** — the real backend (`ncrypt::real`) does
/// extract SS into Rust heap inside `derive_hkdf` before zeroizing it,
/// because the Microsoft Platform Crypto Provider rejects
/// `BCRYPT_KDF_HKDF`. See the comment at the top of `ncrypt/real.rs`
/// and `docs/TECHNICAL-DESIGN.md` "Known deviation". The trait surface
/// is unchanged; the deviation is internal to one function body.
pub trait NCryptBackend: Send + Sync {
    /// Create a new persistent P-256 ECDH key bound to the TPM (or return
    /// the existing key if one already exists with this name). The real
    /// backend sets `NCRYPT_EXPORT_POLICY_PROPERTY = 0` so the private
    /// scalar is non-exportable. Idempotent.
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;

    /// Open an existing persistent key by name. Errors with `NotFound` if
    /// the key was deleted or never existed.
    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;

    /// Run ECDH against the TPM-resident UAK. `peer_public_sec1` is the
    /// uncompressed SEC1 P-256 point (`0x04 || x || y`, 65 bytes). Returns
    /// an opaque handle to the shared secret — the bytes are never
    /// exposed to agent code. May fire the OS Hello prompt under
    /// NCRYPT_UI_PROTECT_KEY_FLAG.
    fn secret_agreement(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
    ) -> Result<SecretHandle, NCryptError>;

    /// Derive a 32-byte symmetric key from the SS handle via
    /// HKDF-SHA256(salt, info). The TPM performs the derivation; SS
    /// itself is not extracted.
    fn derive_hkdf(
        &self,
        secret: &SecretHandle,
        salt: &[u8],
        info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError>;

    /// Export the UAK's public side as uncompressed SEC1 (65 bytes). No
    /// Hello required (public key only).
    #[allow(dead_code)] // Convenience for diagnostics; not on the hot path.
    fn export_uak_public(&self, uak: &UakHandle) -> Result<[u8; 65], NCryptError>;

    /// Permanently delete the persistent key. Idempotent — `Ok(())` even
    /// if the key did not exist.
    fn delete_uak(&self, name: &str) -> Result<(), NCryptError>;

    /// Generate an ephemeral P-256 keypair in the backend's process memory
    /// (NOT in the TPM). Used at enrollment to seed the recipe's hindex
    /// transcript: returns `(secret, sec1_uncompressed_public)`. The secret
    /// is dropped after one ECDH call.
    fn ephemeral_p256_keypair(&self) -> Result<(EphemeralSecret, [u8; 65]), NCryptError>;
}

/// Opaque handle to a TPM-derived shared secret. Real impl wraps an
/// `NCRYPT_SECRET_HANDLE`; mock impl wraps the SS bytes (the bytes are
/// inaccessible from outside the module — only `derive_hkdf` consumes
/// them, and only via the trait).
pub struct SecretHandle(pub(crate) SecretHandleInner);

pub(crate) enum SecretHandleInner {
    #[cfg(windows)]
    Real(real::RealSecret),
    Mock(mock::MockSecret),
}

/// Opaque handle to an NCrypt key. The Real impl wraps an HCRYPTKEY-like
/// resource handle; the Mock impl wraps a private key directly.
pub struct UakHandle(pub(crate) UakHandleInner);

pub(crate) enum UakHandleInner {
    #[cfg(windows)]
    Real(real::RealKey),
    Mock(mock::MockKey),
}

/// Opaque ephemeral keypair secret, used once for ECDH at enrollment.
pub struct EphemeralSecret(#[allow(dead_code)] pub(crate) EphemeralSecretInner);

pub(crate) enum EphemeralSecretInner {
    /// Held briefly so the backend's caller can drop the secret. The field
    /// itself is never read post-drop — its presence enforces that the
    /// secret outlives the matching public key on the wire.
    #[cfg(windows)]
    #[allow(dead_code)]
    Real(p256::SecretKey),
    #[allow(dead_code)]
    Mock(p256::SecretKey),
}

/// Process-wide backend, installed at startup. `default_backend()` panics
/// if nothing was installed; `install_default(...)` panics if called twice.
static BACKEND: std::sync::OnceLock<Arc<dyn NCryptBackend>> = std::sync::OnceLock::new();

#[allow(dead_code)] // wired in main.rs at Task 5
pub fn install_default(backend: Arc<dyn NCryptBackend>) {
    BACKEND
        .set(backend)
        .map_err(|_| ())
        .expect("ncrypt::install_default called twice");
}

/// Process-wide check for whether a usable NCrypt backend is installed.
/// Returns false on TPM-less Windows where `RealBackend::new()` failed at
/// startup. Handlers check this before dispatching to the A.4 path so the
/// agent can return a clean `502 TPM_REQUIRED` instead of silently
/// proceeding against an in-memory mock that would lose state on restart.
pub fn is_available() -> bool {
    BACKEND.get().is_some()
}

#[allow(dead_code)] // wired in setup_handler dispatch at Task 12
pub fn default_backend() -> Arc<dyn NCryptBackend> {
    BACKEND
        .get()
        .cloned()
        .expect("ncrypt::install_default has not been called yet")
}

/// Non-panicking variant. Returns `None` when no backend is installed
/// (TPM-less Windows). Used by code paths that would otherwise be a no-op
/// when there's no TPM, e.g. `delete_tpm_key`.
pub fn try_default_backend() -> Option<Arc<dyn NCryptBackend>> {
    BACKEND.get().cloned()
}

pub mod mock;
#[cfg(windows)]
pub mod real;
