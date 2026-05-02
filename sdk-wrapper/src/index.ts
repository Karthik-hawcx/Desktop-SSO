// HawcxDesktopPresence — Option-B presence gate.
//
// The wrapper does NOT drive the Hawcx auth flow. That responsibility stays
// with @hawcx/core (the public Web SDK). The wrapper's only job is:
//
//   1. Detect whether a Hawcx Desktop Agent is running on this machine.
//   2. If so, fire Windows Hello as a presence pre-gate.
//   3. Surface a typed result so the demo can decide whether to call
//      `auth.start(email)` afterward.
//
// When the agent eventually replaces the Web SDK end-to-end (Phase A of the
// roadmap), this module will gain authenticate() / enrollment methods. For
// now it stays narrow.

import {
  AgentRejectedError,
  AgentUnreachableError,
  listAccounts as listAccountsApi,
  presenceCheck,
  probeAgent,
  sdkSetupDevice,
} from './agent-client.js';
import { AccountSummary, PresenceResult } from './types.js';

export type { AccountSummary, PresenceResult } from './types.js';
export { AgentCryptoStorage } from './crypto-storage.js';
export type { AgentCryptoStorageOptions, JwkX25519 } from './crypto-storage.js';

export class HawcxDesktopPresence {
  private constructor() {}

  static create(): HawcxDesktopPresence {
    return new HawcxDesktopPresence();
  }

  /** True if a Hawcx Desktop Agent is running and reachable on localhost. */
  async isAvailable(): Promise<boolean> {
    return (await probeAgent()) !== null;
  }

  /**
   * Return every enrolled Hawcx account on this Windows user. Drives the
   * "Sign in with Hawcx — Choose an account" picker UX. Returns an empty
   * array if the agent is unavailable or no accounts are enrolled.
   *
   * No Hello prompt fires for this call — it's metadata only. Hello fires
   * later when the user actually picks an account and we sign a challenge.
   */
  async listAccounts(): Promise<AccountSummary[]> {
    const ready = await probeAgent();
    if (!ready) return [];
    try {
      const resp = await listAccountsApi();
      return resp.accounts;
    } catch (err) {
      if (err instanceof AgentUnreachableError) return [];
      throw err;
    }
  }

  /**
   * Enroll the current device locally so it shows up in `listAccounts()` /
   * the picker on next page load. Fires Windows Hello, generates a fresh
   * X25519 + Ed25519 keyset, wraps with AES-GCM-256, and persists the
   * DeviceRecord behind DPAPI under `(configId, email)`.
   *
   * NOTE: this only writes the local record — it does NOT yet register the
   * keys with the Hawcx IDP. The IDP integration arrives in Phase A.2 once
   * the SDK fork lets us route `request_challenge` through the agent.
   */
  async enrollLocalDevice(opts: {
    configId: string;
    email: string;
    domain: string;
    algorithm?: string;
  }): Promise<void> {
    await sdkSetupDevice({
      email: opts.email,
      config_id: opts.configId,
      domain: opts.domain,
      algorithm: opts.algorithm ?? 'X25519+Ed25519+AES-GCM-256+HKDF-SHA256',
    });
  }

  /**
   * Fire a Windows Hello prompt via the agent.
   *
   * If the agent is unavailable, returns `{ outcome: 'agent_unavailable' }`
   * and the caller should proceed without a desktop biometric gate.
   *
   * If the user cancels Hello, returns `{ outcome: 'cancelled' }` and the
   * caller MUST stop — do not fall through to the SDK auth flow on a
   * cancellation, since that would defeat the purpose of the gate.
   *
   * `account` (optional): when supplied, the agent's presence cache is
   * scoped to `(config_id, email)` so that a fresh Hello fires when the
   * user switches accounts within the cache TTL. Omit it for screens that
   * don't have an account yet (e.g. the very first email-entry step).
   */
  async gate(
    reason?: string,
    account?: { configId: string; email: string }
  ): Promise<PresenceResult> {
    const ready = await probeAgent();
    if (!ready) {
      return { agent_used: false, outcome: 'agent_unavailable' };
    }

    try {
      const acct = account
        ? { config_id: account.configId, email: account.email }
        : undefined;
      await presenceCheck(reason, acct);
      return { agent_used: true, outcome: 'verified' };
    } catch (err) {
      if (err instanceof AgentRejectedError) {
        if (err.body.error === 'HELLO_DECLINED') {
          return {
            agent_used: true,
            outcome: 'cancelled',
            detail: err.body.message,
          };
        }
        return {
          agent_used: true,
          outcome: 'agent_error',
          detail: `${err.body.error}: ${err.body.message}`,
        };
      }
      if (err instanceof AgentUnreachableError) {
        return { agent_used: false, outcome: 'agent_unavailable' };
      }
      return {
        agent_used: true,
        outcome: 'agent_error',
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }
}
