// AgentCryptoStorage — Phase A.3.
// Same wire-shape as the vendored fork's RemoteCryptoStorage, but living
// in the wrapper package so consumers don't have to import from a forked
// SDK. Consumers pass it into createHawcxAuth({ cryptoStorage: ... }).

import { AGENT_BASE_URL } from './types.js';

export interface AgentCryptoStorageOptions {
  agentBaseUrl?: string;
  configId: string;
}

export interface JwkX25519 {
  kty: string;
  crv: string;
  x: string;
}

/**
 * Wire error from the agent. Carries the HTTP status + the agent's
 * machine-readable `error` code so callers can pattern-match on specific
 * failure modes (e.g. `errorCode === 'CONFLICT'` → suggest delete-first,
 * `errorCode === 'INTEGRITY_FAILED'` → suggest agent reinstall).
 */
export class AgentWireError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly errorCode: string | null
  ) {
    super(message);
    this.name = 'AgentWireError';
  }
}

/**
 * Thrown when `createAndPersistUak` collides with an existing record for
 * the same `(config_id, email)`. The agent's `/v1/uak_create` returns
 * `409 CONFLICT` on retry rather than silently overwriting (PR #39 / IVV
 * #6 idempotency gate). Callers should treat this as "already enrolled —
 * call deleteUak() first if you genuinely want to re-enroll" rather than
 * a hard failure.
 */
export class AgentConflictError extends AgentWireError {
  constructor(message: string) {
    super(message, 409, 'CONFLICT');
    this.name = 'AgentConflictError';
  }
}

export class AgentCryptoStorage {
  public readonly isRemote = true;
  private readonly agentBaseUrl: string;
  private readonly configId: string;

  private constructor(opts: AgentCryptoStorageOptions) {
    this.agentBaseUrl = opts.agentBaseUrl ?? AGENT_BASE_URL;
    this.configId = opts.configId;
  }

  /**
   * Probe the agent and return a configured AgentCryptoStorage if it's
   * reachable, else null. Caller is responsible for falling back to the
   * SDK's default CryptoStorage when this returns null.
   */
  static async createOrFallback(
    opts: AgentCryptoStorageOptions
  ): Promise<AgentCryptoStorage | null> {
    const ac = new AgentCryptoStorage(opts);
    if (await ac.isReachable()) return ac;
    return null;
  }

  async isReachable(): Promise<boolean> {
    try {
      const r = await fetch(`${this.agentBaseUrl}/v1/health`, {
        method: 'GET',
        mode: 'cors',
        credentials: 'omit',
      });
      return r.ok;
    } catch {
      return false;
    }
  }

  async init(): Promise<void> {}
  isPersistent(): boolean {
    return true;
  }

  /**
   * Create + persist a fresh UAK for `(config_id, email)`. Idempotent —
   * throws `AgentConflictError` (HTTP 409, code `CONFLICT`) if a record
   * already exists for this account rather than silently overwriting
   * (PR #39 / IVV #6). Callers wanting to re-enroll should call
   * `deleteUak(email)` first.
   */
  async createAndPersistUak(
    email: string,
    domain: string
  ): Promise<{ public_jwk: JwkX25519 }> {
    return this._post('/v1/uak_create', {
      config_id: this.configId,
      email,
      domain,
    });
  }

  async lookupUak(
    email: string
  ): Promise<{ exists: boolean; public_jwk?: JwkX25519 }> {
    return this._post('/v1/uak_lookup', { config_id: this.configId, email });
  }

  async deriveSk0Sk2(
    email: string,
    peerPublicJwk: JwkX25519,
    salt0: Uint8Array,
    salt1: Uint8Array
  ): Promise<{ sk0: Uint8Array; sk2: Uint8Array; ss_bits: Uint8Array }> {
    const resp = await this._post('/v1/uak_derive', {
      config_id: this.configId,
      email,
      peer_public_jwk: peerPublicJwk,
      salt0: b64uEncode(salt0),
      salt1: b64uEncode(salt1),
    });
    return {
      sk0: b64uDecode(resp.sk0),
      sk2: b64uDecode(resp.sk2),
      ss_bits: b64uDecode(resp.ss_bits),
    };
  }

  async deleteUak(email: string): Promise<void> {
    await this._post('/v1/uak_delete', { config_id: this.configId, email });
  }

  private async _post(path: string, body: unknown): Promise<any> {
    const resp = await fetch(`${this.agentBaseUrl}${path}`, {
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!resp.ok) {
      const detail = (await resp.json().catch(() => ({}))) as {
        error?: string;
        message?: string;
      };
      const message =
        `Hawcx Agent ${path} failed: HTTP ${resp.status} ${detail.error ?? ''} ${detail.message ?? ''}`.trim();
      // Specific typed errors for codes callers commonly want to branch on.
      // /v1/uak_create returns 409 CONFLICT on the idempotency gate (PR #39
      // / IVV #6); callers that want to surface "already enrolled — call
      // deleteUak() first" can `instanceof AgentConflictError`.
      if (resp.status === 409 && detail.error === 'CONFLICT') {
        throw new AgentConflictError(message);
      }
      throw new AgentWireError(message, resp.status, detail.error ?? null);
    }
    return resp.json();
  }
}

function b64uEncode(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDecode(s: string): Uint8Array {
  const pad = s.length % 4;
  const padded = pad ? s + '='.repeat(4 - pad) : s;
  const decoded = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
  return out;
}
