// Real Win32 NCrypt backend — Task 4 fills this in. For now, RealBackend::new()
// returns Err(TpmRequired) so main.rs falls back to MockBackend during the
// scaffolding phase. This whole file gets replaced in Task 4.

use zeroize::Zeroizing;

use super::{
    EphemeralSecret, EphemeralSecretInner, NCryptBackend, NCryptError, UakHandle, UakHandleInner,
};

pub struct RealBackend;

impl RealBackend {
    pub fn new() -> Result<Self, NCryptError> {
        // Stub: returns TpmRequired so the agent boots with MockBackend.
        // Task 4 implements the real provider open.
        Err(NCryptError::TpmRequired)
    }
}

pub(crate) struct RealKey {
    #[allow(dead_code)]
    pub(crate) handle: usize, // placeholder; Task 4 swaps for NCRYPT_KEY_HANDLE
}

impl NCryptBackend for RealBackend {
    fn create_or_open_uak(&self, _name: &str) -> Result<UakHandle, NCryptError> {
        Err(NCryptError::TpmRequired)
    }

    fn open_uak(&self, _name: &str) -> Result<UakHandle, NCryptError> {
        Err(NCryptError::TpmRequired)
    }

    fn ecdh(
        &self,
        _uak: &UakHandle,
        _peer_public_sec1: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NCryptError> {
        Err(NCryptError::TpmRequired)
    }

    fn export_uak_public(&self, _uak: &UakHandle) -> Result<[u8; 65], NCryptError> {
        Err(NCryptError::TpmRequired)
    }

    fn delete_uak(&self, _name: &str) -> Result<(), NCryptError> {
        Err(NCryptError::TpmRequired)
    }

    fn ephemeral_p256_keypair(&self) -> Result<(EphemeralSecret, [u8; 65]), NCryptError> {
        let _ = (UakHandleInner::Mock as fn(_) -> _, EphemeralSecretInner::Mock as fn(_) -> _);
        Err(NCryptError::TpmRequired)
    }
}
