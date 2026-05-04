// Public types for the Hawcx Desktop Auth wrapper.
// Option B: the wrapper is a presence-gate only. The actual ZKA / OTP flow
// runs through @hawcx/core; the wrapper merely fires Windows Hello before
// auth.start() to add a desktop-biometric step in front of the SDK.

export interface PresenceResult {
  /** True if Hello was used; false if the agent was unavailable and skipped. */
  agent_used: boolean;
  /** Whether the user successfully passed Hello, or cancelled, or was unavailable. */
  outcome: 'verified' | 'cancelled' | 'agent_unavailable' | 'agent_error';
  /** Free-text describing the outcome — surface for diagnostics. */
  detail?: string;
}

export interface AgentHealthResponse {
  status: 'ready' | string;
  version: string;
  supported_methods: string[];
}

export interface AgentPresenceSuccess {
  status: 'verified';
}

export interface AgentErrorResponse {
  error: string;
  message: string;
}

/** One enrolled Hawcx account on this Windows user. Drives the picker UI. */
export interface AccountSummary {
  config_id: string;
  email: string;
  algorithm: string;
  enrolled_at_ms: number;
  expires_at_ms: number;
  /**
   * Phase A.4 hardening — Unix-millis at the most recent successful
   * `challenge_handler` for this `(config_id, email)`. Powers the
   * "X minutes ago" suffix in the tray picker. Zero-or-negative
   * values mean "no usage data" — surface as "—" in UIs.
   */
  last_used_at_ms: number;
}

export interface ListAccountsResponse {
  accounts: AccountSummary[];
}

export const AGENT_BASE_URL = 'https://127.0.0.1:4443';
export const AGENT_HEALTH_TIMEOUT_MS = 500;
