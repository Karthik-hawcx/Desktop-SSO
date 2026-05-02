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
      const detail = await resp.json().catch(() => ({}));
      throw new Error(
        `Hawcx Agent ${path} failed: HTTP ${resp.status} ${detail.error ?? ''} ${detail.message ?? ''}`.trim()
      );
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
