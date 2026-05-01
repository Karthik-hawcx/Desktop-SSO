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
