// Thin HTTP client for the localhost Hawcx Desktop Agent.
// Caches the health probe for the page lifetime — the agent's presence
// doesn't change mid-session.

import {
  AGENT_BASE_URL,
  AGENT_HEALTH_TIMEOUT_MS,
  AgentErrorResponse,
  AgentHealthResponse,
  AgentPresenceSuccess,
  ListAccountsResponse,
} from './types.js';

let healthCache: Promise<AgentHealthResponse | null> | null = null;

export class AgentUnreachableError extends Error {
  constructor() {
    super('Hawcx desktop agent is not running');
    this.name = 'AgentUnreachableError';
  }
}

export class AgentRejectedError extends Error {
  constructor(public readonly httpStatus: number, public readonly body: AgentErrorResponse) {
    super(`Agent rejected request: ${body.error}`);
    this.name = 'AgentRejectedError';
  }
}

/** Probe the agent. Returns null if unreachable. Cached for the page lifetime. */
export async function probeAgent(): Promise<AgentHealthResponse | null> {
  if (!healthCache) {
    healthCache = doProbe();
  }
  return healthCache;
}

async function doProbe(): Promise<AgentHealthResponse | null> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), AGENT_HEALTH_TIMEOUT_MS);
  try {
    const resp = await fetch(`${AGENT_BASE_URL}/v1/health`, {
      method: 'GET',
      signal: ctrl.signal,
      mode: 'cors',
      credentials: 'omit',
    });
    if (!resp.ok) return null;
    return (await resp.json()) as AgentHealthResponse;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fire a Windows Hello prompt via the agent. Returns when the user has
 * approved (Verified). Throws AgentRejectedError on cancellation/unavailability,
 * AgentUnreachableError if the agent has gone away mid-session.
 *
 * If `account` is provided, the agent's presence cache is scoped to
 * `(config_id, email)` — verifying as alice does not satisfy a subsequent
 * verification as bob within the TTL. Without `account`, the call shares
 * the universal cache with other un-scoped callers.
 */
export interface PresenceAccount {
  config_id: string;
  email: string;
}

export async function presenceCheck(
  reason?: string,
  account?: PresenceAccount
): Promise<AgentPresenceSuccess> {
  const body: Record<string, unknown> = { reason };
  if (account && account.config_id && account.email) {
    body.config_id = account.config_id;
    body.email = account.email;
  }
  const resp = await postJson('/v1/presence_check', body);
  return resp as AgentPresenceSuccess;
}

export interface SdkSetupResponse {
  keyset: string;
  hindex: string;
  sk2: string;
}

/**
 * Run the agent-side ZKA setup. Hello prompt fires; on success the agent
 * persists a DPAPI-encrypted DeviceRecord under the current Windows user
 * for `(config_id, email)`. The returned keyset/hindex/sk2 are what would
 * normally be sent to the Hawcx IDP as a `request_challenge` action — we
 * don't send them yet (Phase A.2), but the local record is what makes the
 * account appear in `listAccounts()`.
 */
export async function sdkSetupDevice(req: {
  email: string;
  config_id: string;
  domain: string;
  algorithm: string;
}): Promise<SdkSetupResponse> {
  const resp = await postJson('/v1/sdk_setup_device', req);
  return resp as SdkSetupResponse;
}

/**
 * List every enrolled Hawcx account on this Windows user. No Hello prompt;
 * the response only carries identifiers and timestamps, never secret bytes.
 */
export async function listAccounts(): Promise<ListAccountsResponse> {
  let resp: Response;
  try {
    resp = await fetch(`${AGENT_BASE_URL}/v1/list_accounts`, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
    });
  } catch {
    throw new AgentUnreachableError();
  }
  const json = await resp.json().catch(() => null);
  if (!resp.ok) {
    throw new AgentRejectedError(
      resp.status,
      (json as AgentErrorResponse) ?? {
        error: 'UNKNOWN',
        message: `HTTP ${resp.status}`,
      }
    );
  }
  return json as ListAccountsResponse;
}

async function postJson(path: string, body: unknown): Promise<unknown> {
  let resp: Response;
  try {
    resp = await fetch(`${AGENT_BASE_URL}${path}`, {
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch {
    throw new AgentUnreachableError();
  }

  const json = await resp.json().catch(() => null);
  if (!resp.ok) {
    throw new AgentRejectedError(
      resp.status,
      (json as AgentErrorResponse) ?? {
        error: 'UNKNOWN',
        message: `HTTP ${resp.status}`,
      }
    );
  }
  return json;
}
