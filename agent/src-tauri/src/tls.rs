// Self-signed TLS material for the loopback HTTPS listener.
// Persists cert+key under %APPDATA%\Hawcx\agent\certs\ on first run; reuses
// thereafter. Cert is valid 10 years for POC convenience (spec §4.4.1).

use std::path::{Path, PathBuf};

use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use thiserror::Error;

const CERT_FILENAME: &str = "agent.pem";
const KEY_FILENAME: &str = "agent.key";

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("could not resolve %APPDATA% / config directory")]
    NoConfigDir,

    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("certificate generation failed: {0}")]
    Generation(#[from] rcgen::Error),
}

pub struct TlsMaterial {
    pub cert_pem: String,
    pub key_pem: String,
    /// Absolute path to the persisted cert PEM. Surfaced for DEMO.md's cert-trust step.
    #[allow(dead_code)]
    pub cert_path: PathBuf,
    /// Absolute path to the persisted private key PEM. Surfaced for diagnostics.
    #[allow(dead_code)]
    pub key_path: PathBuf,
}

/// Load existing TLS material if present, else generate a fresh self-signed
/// cert and persist it. Idempotent across restarts.
pub fn load_or_generate() -> Result<TlsMaterial, TlsError> {
    let dir = certs_dir()?;
    std::fs::create_dir_all(&dir).map_err(|e| TlsError::Io {
        path: dir.clone(),
        source: e,
    })?;

    let cert_path = dir.join(CERT_FILENAME);
    let key_path = dir.join(KEY_FILENAME);

    if cert_path.exists() && key_path.exists() {
        let cert_pem = read_file(&cert_path)?;
        let key_pem = read_file(&key_path)?;
        tracing::info!(cert = %cert_path.display(), "Loaded existing TLS material");
        return Ok(TlsMaterial {
            cert_pem,
            key_pem,
            cert_path,
            key_path,
        });
    }

    let (cert_pem, key_pem) = generate_self_signed()?;
    write_file(&cert_path, &cert_pem)?;
    write_file(&key_path, &key_pem)?;
    tracing::info!(cert = %cert_path.display(), "Generated new TLS material");

    Ok(TlsMaterial {
        cert_pem,
        key_pem,
        cert_path,
        key_path,
    })
}

fn generate_self_signed() -> Result<(String, String), TlsError> {
    let mut params = CertificateParams::new(vec!["localhost".to_string()])?;
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into()?),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
    ];
    // 10-year validity for POC convenience.
    let not_before = time::OffsetDateTime::now_utc();
    let not_after = not_before + time::Duration::days(365 * 10);
    params.not_before = not_before;
    params.not_after = not_after;

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn certs_dir() -> Result<PathBuf, TlsError> {
    let base = dirs::config_dir().ok_or(TlsError::NoConfigDir)?;
    Ok(base.join("Hawcx").join("agent").join("certs"))
}

fn read_file(path: &Path) -> Result<String, TlsError> {
    std::fs::read_to_string(path).map_err(|e| TlsError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

fn write_file(path: &Path, contents: &str) -> Result<(), TlsError> {
    std::fs::write(path, contents).map_err(|e| TlsError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}
