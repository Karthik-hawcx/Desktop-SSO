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
    /// Dark-merge toggle for the Hello-gated dashboard window (PR-1).
    /// Read from `HAWCX_AGENT_DASHBOARD_ENABLED`; truthy values
    /// (`1`, `true`, `yes`, case-insensitive) enable. Default off.
    /// PR-2 flips the default to on; PR-3 retires the flag.
    pub dashboard_enabled: bool,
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

        let dashboard_enabled = env::var("HAWCX_AGENT_DASHBOARD_ENABLED")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        Ok(Self {
            base_url,
            config_id,
            agent_port,
            dashboard_enabled,
        })
    }
}
