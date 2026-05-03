/**
 * CryptoStorage - Device crypto record storage
 *
 * This module provides storage for device crypto records and UAK key pairs.
 * It uses the infrastructure StorageManager internally but provides a
 * higher-level API specific to device bootstrap and ZKP operations.
 */
import { toBase64 } from "./zkp.js";
const DB_NAME = "HawcxAuthDB";
const DB_VERSION = 1;
const CRYPTO_STORE = "cryptoV1Store";
const KEY_STORE = "keyStore";
/**
 * In-memory fallback store when IndexedDB is unavailable
 */
class MemoryCryptoStores {
    records = new Map();
    keyPairs = new Map();
}
/**
 * CryptoStorage - Handles device crypto record persistence
 *
 * Uses IndexedDB with in-memory fallback for environments where
 * IndexedDB is not available (e.g., Node.js, some private browsing modes).
 */
export class CryptoStorage {
    dbPromise = null;
    memory = new MemoryCryptoStores();
    _isPersistent = null;
    async init() {
        if (this.dbPromise) {
            await this.dbPromise;
            return;
        }
        this.dbPromise = this.openDatabase();
        const db = await this.dbPromise;
        this._isPersistent = db !== null;
    }
    /**
     * Returns true if storage is backed by IndexedDB (persistent across sessions).
     * Returns false if using in-memory fallback (will not persist).
     * Must call init() first or this will return null.
     */
    isPersistent() {
        return this._isPersistent;
    }
    async saveDeviceRecord(record) {
        const db = await this.ensureDb();
        if (!db) {
            console.warn("[CryptoStorage] IndexedDB unavailable - storing device record in memory (will not persist)");
            // Normalize key for case-insensitive lookup
            const normalizedKey = this.normalizeKey(record.key);
            this.memory.records.set(normalizedKey, { ...record, key: normalizedKey });
            return;
        }
        await new Promise((resolve, reject) => {
            const tx = db.transaction(CRYPTO_STORE, "readwrite");
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(CRYPTO_STORE);
            // Normalize key for case-insensitive lookup
            const normalizedKey = this.normalizeKey(record.key);
            try {
                store.put({ ...record, key: normalizedKey });
            }
            catch (e) {
                // Safari can throw synchronously when storing certain objects
                console.error("[CryptoStorage] Failed to store device record:", { store: CRYPTO_STORE, key: normalizedKey }, e);
                reject(e);
            }
        });
    }
    async saveUakKeyPair(key, keyPair) {
        const normalizedKey = this.normalizeKey(key);
        const db = await this.ensureDb();
        if (!db) {
            console.warn("[CryptoStorage] IndexedDB unavailable - storing UAK in memory (will not persist across sessions)");
            this.memory.keyPairs.set(normalizedKey, keyPair);
            return;
        }
        await new Promise((resolve, reject) => {
            const tx = db.transaction(KEY_STORE, "readwrite");
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(KEY_STORE);
            const record = { key: normalizedKey, keyPair };
            try {
                store.put(record);
            }
            catch (e) {
                // Safari can throw synchronously when storing CryptoKey objects
                console.error("[CryptoStorage] Failed to store UAK keypair:", e);
                reject(e);
            }
        });
    }
    /**
     * Check if a device record exists for the given key.
     * Used to determine if we should attempt ZKP authentication mode.
     */
    async hasDeviceRecord(key) {
        await this.init();
        const normalizedKey = this.normalizeKey(key);
        const db = await this.ensureDb();
        if (!db) {
            return this.memory.records.has(normalizedKey);
        }
        return new Promise((resolve, reject) => {
            const tx = db.transaction(CRYPTO_STORE, "readonly");
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(CRYPTO_STORE);
            const request = store.get(normalizedKey);
            request.onsuccess = () => resolve(request.result !== undefined);
            request.onerror = () => reject(request.error);
        });
    }
    /**
     * Get a device record by key.
     * Returns null if not found.
     */
    async getDeviceRecord(key) {
        await this.init();
        const normalizedKey = this.normalizeKey(key);
        const db = await this.ensureDb();
        if (!db) {
            return this.memory.records.get(normalizedKey) ?? null;
        }
        return new Promise((resolve, reject) => {
            const tx = db.transaction(CRYPTO_STORE, "readonly");
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(CRYPTO_STORE);
            const request = store.get(normalizedKey);
            request.onsuccess = () => resolve(request.result ?? null);
            request.onerror = () => reject(request.error);
        });
    }
    /**
     * Get a UAK key pair by key.
     * Returns null if not found.
     */
    async getUakKeyPair(key) {
        await this.init();
        const normalizedKey = this.normalizeKey(key);
        const db = await this.ensureDb();
        if (!db) {
            return this.memory.keyPairs.get(normalizedKey) ?? null;
        }
        return new Promise((resolve, reject) => {
            const tx = db.transaction(KEY_STORE, "readonly");
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(KEY_STORE);
            const request = store.get(normalizedKey);
            request.onsuccess = () => {
                const result = request.result;
                resolve(result?.keyPair ?? null);
            };
            request.onerror = () => reject(request.error);
        });
    }
    /**
     * Delete a device record by key.
     * Does not throw if record doesn't exist.
     */
    async deleteDeviceRecord(key) {
        await this.init();
        const normalizedKey = this.normalizeKey(key);
        const db = await this.ensureDb();
        if (!db) {
            this.memory.records.delete(normalizedKey);
            return;
        }
        return new Promise((resolve, reject) => {
            const tx = db.transaction(CRYPTO_STORE, "readwrite");
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(CRYPTO_STORE);
            store.delete(normalizedKey);
        });
    }
    /**
     * Delete a UAK key pair by key.
     * Does not throw if key pair doesn't exist.
     */
    async deleteUakKeyPair(key) {
        await this.init();
        const normalizedKey = this.normalizeKey(key);
        const db = await this.ensureDb();
        if (!db) {
            this.memory.keyPairs.delete(normalizedKey);
            return;
        }
        return new Promise((resolve, reject) => {
            const tx = db.transaction(KEY_STORE, "readwrite");
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
            const store = tx.objectStore(KEY_STORE);
            store.delete(normalizedKey);
        });
    }
    /**
     * Clear all crypto data for a given identifier (userid + configId).
     * Removes both the device record and associated UAK keys.
     */
    async clearAllForIdentifier(userid, configId) {
        const recordKey = `${userid}+${configId}`;
        const uakKey = `${recordKey}:uak`;
        await Promise.all([
            this.deleteDeviceRecord(recordKey),
            this.deleteUakKeyPair(uakKey),
        ]);
    }
    /**
     * Normalize key for case-insensitive email handling
     * Extracts userid from key format "userid+configId" and lowercases it
     */
    normalizeKey(key) {
        // Key format is "userid+configId" - normalize userid (email) to lowercase
        const plusIndex = key.indexOf("+");
        if (plusIndex === -1) {
            return key.toLowerCase();
        }
        const userid = key.substring(0, plusIndex).toLowerCase();
        const rest = key.substring(plusIndex);
        return userid + rest;
    }
    async ensureDb() {
        if (!this.dbPromise) {
            await this.init();
        }
        else {
            await this.dbPromise;
        }
        return this.dbPromise ?? null;
    }
    openDatabase() {
        if (typeof indexedDB === "undefined") {
            return Promise.resolve(null);
        }
        return new Promise((resolve, reject) => {
            const request = indexedDB.open(DB_NAME, DB_VERSION);
            request.onerror = () => reject(request.error ?? new Error("IndexedDB open error"));
            request.onsuccess = () => resolve(request.result);
            request.onupgradeneeded = () => {
                const db = request.result;
                if (!db.objectStoreNames.contains(CRYPTO_STORE)) {
                    db.createObjectStore(CRYPTO_STORE, { keyPath: "key" });
                }
                if (!db.objectStoreNames.contains(KEY_STORE)) {
                    db.createObjectStore(KEY_STORE, { keyPath: "key" });
                }
            };
        });
    }
}
export function encodeBytes(bytes) {
    const array = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return toBase64(array);
}

// ---------------------------------------------------------------------------
// Phase A.3 — RemoteCryptoStorage proxies the SDK's UAK lifecycle and
// X25519+HKDF derivation onto the local Hawcx Desktop Agent over loopback
// HTTPS. The UAK private bytes never leave the agent (TPM-wrapped on
// Windows; DPAPI fallback). The SDK-side DeviceRecord (encrypted keyset
// blob from the IDP) still lives in IndexedDB — we delegate to a nested
// CryptoStorage for that.
// ---------------------------------------------------------------------------

export class RemoteCryptoStorage {
    constructor({ agentBaseUrl, configId }) {
        this.agentBaseUrl = agentBaseUrl;
        this.configId = configId;
        this.isRemote = true;
        this._localForDeviceRecord = new CryptoStorage();
    }

    async init() {
        return this._localForDeviceRecord.init();
    }

    isPersistent() {
        return this._localForDeviceRecord.isPersistent();
    }

    async saveDeviceRecord(record) {
        return this._localForDeviceRecord.saveDeviceRecord(record);
    }

    async getDeviceRecord(key) {
        return this._localForDeviceRecord.getDeviceRecord(key);
    }

    async saveUakKeyPair(_key, _keyPair) {
        throw new Error(
            "RemoteCryptoStorage: UAK keypair lifecycle is owned by the agent. " +
                "Call createAndPersistUak instead."
        );
    }

    async getUakKeyPair(key) {
        const email = this._emailFromKey(key);
        const resp = await this._post("/v1/uak_lookup", {
            config_id: this.configId,
            email,
        });
        if (!resp.exists) return null;
        return { remote: true, configId: this.configId, email, public_jwk: resp.public_jwk };
    }

    async deleteUakKeyPair(key) {
        const email = this._emailFromKey(key);
        await this._post("/v1/uak_delete", { config_id: this.configId, email });
    }

    async createAndPersistUak(key, domain) {
        const email = this._emailFromKey(key);
        return this._post("/v1/uak_create", {
            config_id: this.configId,
            email,
            domain: domain ?? "",
        });
    }

    async deriveSk0Sk2(key, peerPublicJwk, salt0, salt1) {
        const email = this._emailFromKey(key);
        const resp = await this._post("/v1/uak_derive", {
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

    async clearAllForIdentifier(identifier, configId) {
        if (typeof this._localForDeviceRecord.clearAllForIdentifier === "function") {
            await this._localForDeviceRecord.clearAllForIdentifier(identifier, configId);
        }
        const cfg = configId ?? this.configId;
        // _emailFromKey on a bare identifier returns it unchanged (no "+"
        // and no ":uak" suffix), so the agent receives the actual email —
        // matching what create/lookup/derive store under via the SDK's
        // composite key path.
        const email = this._emailFromKey(String(identifier).trim().toLowerCase());
        try {
            await this._post("/v1/uak_delete", { config_id: cfg, email });
        } catch (e) {
            console.warn("[RemoteCryptoStorage] uak_delete during clearAllForIdentifier failed:", e);
        }
    }

    /**
     * Phase A.3.1 — agent runs full setup_device end-to-end. Returns the
     * tuple the SDK forwards into the IDP's `request_challenge` action.
     */
    async executeSetup(setup, config) {
        const resp = await this._post("/v1/setup_device_full", {
            config_id: this.configId,
            email: this._canonEmail(config.userIdentifier),
            domain: setup.domain,
            algorithm: setup.algorithm,
        });
        return {
            type: "request_challenge",
            keyset: resp.keyset,
            hindex: resp.hindex,
            sk2: resp.sk2,
        };
    }

    /**
     * Phase A.3.1 / A.4 — agent signs the IDP's challenge.
     *
     * For A.3.1 records the agent unwraps the stored Ed25519 secret with
     * its DPAPI/TPM-bound wrap key. For A.4 records (TPM-resident UAK)
     * the agent re-derives SS via NCryptSecretAgreement and unwraps
     * d_client from combinedprs, XORs with d_server (carried in the
     * trailing 32 bytes of combinedsalt that the IDP returns at challenge
     * time), and signs.
     */
    async executeChallenge(challenge, config) {
        const resp = await this._post("/v1/device_challenge_full", {
            config_id: this.configId,
            email: this._canonEmail(config.userIdentifier),
            challenge: challenge.challenge,
            combinedsalt: challenge.combinedsalt,
            domain: challenge.domain,
        });
        return {
            type: "submit_signature",
            keyId: challenge.keyId,
            signature: resp.signature,
            mapp: resp.mapp,
        };
    }

    /**
     * Phase A.3.1 — read cached IDP-replay tuple from the agent's plaintext
     * meta sidecar. No Hello (the keyset/hindex/sk2 are non-secret per
     * protocol — sent to the IDP on every login).
     */
    async loadCachedCredentials(identifier) {
        const resp = await this._post("/v1/uak_lookup", {
            config_id: this.configId,
            email: this._canonEmail(identifier),
        });
        if (!resp.exists || !resp.keyset) return undefined;
        return { keyset: resp.keyset, hindex: resp.hindex, sk2: resp.sk2 };
    }

    // trim+lowercase before _emailFromKey so a stray space or mixed case at
    // enrollment doesn't strand the agent-side record on sign-out (which
    // routes through clearAllForIdentifier and already trim+lowercases).
    _canonEmail(input) {
        return this._emailFromKey(String(input).trim().toLowerCase());
    }

    async isReachable() {
        try {
            const r = await fetch(`${this.agentBaseUrl}/v1/health`, {
                method: "GET",
                mode: "cors",
                credentials: "omit",
            });
            return r.ok;
        } catch {
            return false;
        }
    }

    _emailFromKey(key) {
        // Phase A.3 — the SDK passes a composite key like
        // `${user}+${configId}:uak` (from buildUakKey in device-handler.js).
        // The agent's request body has separate config_id and email fields,
        // so we extract just the user portion. Otherwise the agent stores
        // the entire composite as the "email" and it shows up in the
        // picker as `alice+abc...:uak`.
        //
        // Emails can contain "+" (e.g. "selva+1@hawcx.com"). The composite
        // produced by buildUakKey ALWAYS ends with `:uak`, so use that as
        // the disambiguator: only strip-and-split when the input has the
        // ":uak" suffix. A bare identifier (no suffix) is returned as-is
        // even when it contains "+", so plus-addressed emails round-trip
        // unchanged through clearAllForIdentifier.
        const s = String(key);
        if (!s.endsWith(":uak")) return s;
        const noSuffix = s.slice(0, -4);
        const lastPlus = noSuffix.lastIndexOf("+");
        if (lastPlus === -1) return noSuffix;
        return noSuffix.slice(0, lastPlus);
    }

    async _post(path, body) {
        const resp = await fetch(`${this.agentBaseUrl}${path}`, {
            method: "POST",
            mode: "cors",
            credentials: "omit",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
        });
        if (!resp.ok) {
            const detail = await resp.json().catch(() => ({}));
            // Attach machine-readable status + agent error code to the
            // thrown Error so callers can branch on specific failures
            // (e.g. UAK_LOST → trigger re-enrollment instead of aborting).
            const err = new Error(
                `Hawcx Agent ${path} failed: HTTP ${resp.status} ${detail.error ?? ""} ${detail.message ?? ""}`.trim()
            );
            err.status = resp.status;
            err.errorCode = detail.error ?? null;
            throw err;
        }
        return resp.json();
    }
}

function b64uEncode(bytes) {
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64uDecode(s) {
    const pad = s.length % 4;
    const padded = pad ? s + "=".repeat(4 - pad) : s;
    const decoded = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(decoded.length);
    for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
    return out;
}

/**
 * Factory: returns a RemoteCryptoStorage when the agent is reachable, else
 * the original IndexedDB-backed CryptoStorage.
 */
export async function createCryptoStorage(opts = {}) {
    const { agentBaseUrl, configId } = opts;
    if (agentBaseUrl) {
        const remote = new RemoteCryptoStorage({ agentBaseUrl, configId });
        if (await remote.isReachable()) return remote;
    }
    return new CryptoStorage();
}
