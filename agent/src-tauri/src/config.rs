// Configuration loaded from environment variables at startup. No file-based
// config in the POC. See spec §4.9.

use std::env;

use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("required environment variable {0} is unset")]
    Missing(&'static str),

    #[error("environment variable {var} has invalid value: {reason}")]
    Invalid { var: &'static str, reason: String },
}

pub struct Config {
    /// Hawcx-tenant API base URL, e.g. `https://hx-dev-eks-api.hawcx.com/v1`.
    /// Maps to the Web SDK's `apiBase` and the OAuth client's `baseUrl`.
    pub base_url: Url,
    /// Hawcx Config ID — public identifier (NOT a secret) tying this
    /// installation to a project in the Hawcx admin console. Maps to the
    /// Web SDK's `configId`.
    #[allow(dead_code)]
    pub config_id: String,
    pub agent_port: u16,
    /// Phase A.4 — when true, enrollments via /v1/setup_device_full route
    /// through the new NCrypt TPM-resident UAK path (zka_a4). When false,
    /// the existing A.3.1 in-memory X25519 path runs. Records enrolled
    /// under A.4 keep working at challenge time regardless of this flag,
    /// thanks to record-shape dispatch on `tpm_key_handle_name`.
    #[allow(dead_code)] // Wired into setup_handler dispatch in Task 12
    pub tpm_resident_uak: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let base_url =
            env::var("HAWCX_BASE_URL").unwrap_or_else(|_| "https://api.hawcx.com".to_string());
        let base_url = Url::parse(&base_url).map_err(|e| ConfigError::Invalid {
            var: "HAWCX_BASE_URL",
            reason: e.to_string(),
        })?;

        let config_id =
            env::var("HAWCX_CONFIG_ID").map_err(|_| ConfigError::Missing("HAWCX_CONFIG_ID"))?;
        if config_id.trim().is_empty() {
            return Err(ConfigError::Invalid {
                var: "HAWCX_CONFIG_ID",
                reason: "must not be empty".into(),
            });
        }

        let agent_port: u16 = env::var("HAWCX_AGENT_PORT")
            .unwrap_or_else(|_| "4443".to_string())
            .parse()
            .map_err(|e: std::num::ParseIntError| ConfigError::Invalid {
                var: "HAWCX_AGENT_PORT",
                reason: e.to_string(),
            })?;

        // Phase A.4 PR 2 — default ON. The A.4 path (TPM-resident UAK
        // via NCrypt) is now the primary flow. Operators on TPM-less
        // Windows boxes can opt out with `HAWCX_TPM_RESIDENT_UAK=0`
        // (or `false` / `no`) to fall back to the A.3.1 in-memory
        // X25519 path. Records already enrolled under A.3.1 keep
        // working at challenge time regardless — dispatch in
        // setup_handler/challenge_handler is on record shape
        // (`tpm_key_handle_name`), not the toggle.
        let tpm_resident_uak = !matches!(
            env::var("HAWCX_TPM_RESIDENT_UAK").ok().as_deref(),
            Some("0") | Some("false") | Some("FALSE") | Some("no") | Some("NO")
        );

        Ok(Self {
            base_url,
            config_id,
            agent_port,
            tpm_resident_uak,
        })
    }
}
