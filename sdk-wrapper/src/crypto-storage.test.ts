import { describe, it, expect, vi, afterEach } from 'vitest';
import { AgentCryptoStorage } from './crypto-storage.js';

describe('AgentCryptoStorage.createOrFallback', () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  it('returns an AgentCryptoStorage when health probe succeeds', async () => {
    globalThis.fetch = vi.fn(async () => new Response('{"status":"ready"}', { status: 200 })) as any;
    const ac = await AgentCryptoStorage.createOrFallback({
      agentBaseUrl: 'https://127.0.0.1:4443',
      configId: 'tenant-A',
    });
    expect(ac).not.toBeNull();
    expect(ac!.isRemote).toBe(true);
  });

  it('returns null when fetch rejects', async () => {
    globalThis.fetch = vi.fn(async () => {
      throw new Error('econnrefused');
    }) as any;
    const ac = await AgentCryptoStorage.createOrFallback({
      agentBaseUrl: 'https://127.0.0.1:4443',
      configId: 'tenant-A',
    });
    expect(ac).toBeNull();
  });

  it('returns null when health endpoint reports non-200', async () => {
    globalThis.fetch = vi.fn(async () => new Response('{}', { status: 503 })) as any;
    const ac = await AgentCryptoStorage.createOrFallback({
      agentBaseUrl: 'https://127.0.0.1:4443',
      configId: 'tenant-A',
    });
    expect(ac).toBeNull();
  });
});
