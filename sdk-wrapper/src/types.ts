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
  /**
   * Phase A.6 PR-2 — agent self-integrity check + restricted-mode signal.
   * Mirrors the Rust `HealthResponse::restricted` field. When `true`, the
   * agent is reachable but every Hello-gated handler refuses with
   * `503 INTEGRITY_FAILED`. Callers should surface a "Hawcx Agent in
   * restricted mode — check Event Log" banner rather than treating the
   * agent as offline. Optional + defaulted to false for back-compat with
   * pre-PR-39 agent builds that never set the field.
   */
  restricted?: boolean;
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
  /**
   * Phase A.6 — on-disk schema version of the underlying DeviceRecord.
   * Mirrors the Rust `AccountSummary::schema_version` field. Pickers
   * can refuse to enumerate / surface a row whose `schema_version`
   * exceeds what the SDK / agent build understands. Pre-A.6 sidecars
   * default to 1; the agent sets this to its
   * `DeviceRecord::SUPPORTED_SCHEMA_VERSION` on every new enrollment.
   */
  schema_version: number;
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
  /**
   * Phase A.4 — copy of the wrapped record's `tpm_key_handle_name`.
   * Empty for A.3.1 records, non-empty for A.4 records. Lets a UI
   * distinguish phase without firing Hello to load the encrypted
   * blob. The string is the deterministic SHA-256 of
   * `(config_id, email)` per `zka_a4::compute_uak_name`; non-secret
   * per the SECURITY-ARCHITECTURE.md §11.5 audit.
   *
   * Note: records enrolled before this field landed in the .meta
   * sidecar may show empty here even though they're A.4 records on
   * disk — see the dashboard's phase-pill backfill comment.
   */
  tpm_key_handle_name: string;
}

export interface ListAccountsResponse {
  accounts: AccountSummary[];
}

export const AGENT_BASE_URL = 'https://127.0.0.1:4443';
export const AGENT_HEALTH_TIMEOUT_MS = 500;
