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
pub trait NCryptBackend: Send + Sync {
    /// Create a new persistent P-256 ECDH key bound to the TPM (or return
    /// the existing key if one already exists with this name). Idempotent.
    fn create_or_open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;

    /// Open an existing persistent key by name. Errors with `NotFound` if
    /// the key was deleted or never existed.
    fn open_uak(&self, name: &str) -> Result<UakHandle, NCryptError>;

    /// Run ECDH against the TPM-resident UAK. `peer_public_sec1` is the
    /// uncompressed SEC1 P-256 point (`0x04 || x || y`, 65 bytes). Returns
    /// the raw 32-byte shared secret extracted via NCRYPT_KDF_RAW_SECRET.
    /// May fire the OS Windows Hello prompt under
    /// NCRYPT_UI_PROTECT_KEY_FLAG.
    fn ecdh(
        &self,
        uak: &UakHandle,
        peer_public_sec1: &[u8],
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

#[allow(dead_code)] // wired in setup_handler dispatch at Task 12
pub fn default_backend() -> Arc<dyn NCryptBackend> {
    BACKEND
        .get()
        .cloned()
        .expect("ncrypt::install_default has not been called yet")
}

pub mod mock;
#[cfg(windows)]
pub mod real;
