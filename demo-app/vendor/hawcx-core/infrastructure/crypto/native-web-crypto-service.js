/**
 * NativeWebCryptoService
 * Web Crypto API implementation for v1 crypto flow with X25519/ECDH P-256, HKDF, multi-layer wrapping
 */
import { formatAlgorithmString } from "./utils.js";
/**
 * Error thrown during cryptographic operations
 */
export class CryptoError extends Error {
    constructor(message) {
        super(message);
        this.name = "CryptoError";
    }
}
export class NativeWebCryptoService {
    _algorithmInfo = null;
    _isSafari;
    constructor() {
        this._isSafari = this._detectSafari();
    }
    /**
     * Detect Safari browser (including iOS browsers)
     * Safari has IndexedDB issues with X25519 CryptoKeys
     */
    _detectSafari() {
        if (typeof navigator === "undefined")
            return false;
        const ua = navigator.userAgent.toLowerCase();
        const isSafari = /^((?!chrome|android).)*safari/i.test(navigator.userAgent) ||
            (ua.includes("safari") && !ua.includes("chrome")) ||
            // @ts-expect-error - standalone is Safari-specific
            typeof navigator.standalone !== "undefined";
        const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent);
        return isSafari || isIOS;
    }
    /**
     * Version property - identifies this crypto service implementation
     */
    get version() {
        return "v1";
    }
    /**
     * Sign a challenge with Ed25519 private key
     */
    async signChallenge(privateKey, challenge) {
        try {
            const sig = await crypto.subtle.sign("Ed25519", privateKey, challenge);
            return new Uint8Array(sig);
        }
        catch (e) {
            throw new CryptoError(e.message);
        }
    }
    /**
     * Encrypt keyset using AES-GCM (v1 crypto flow)
     */
    async encryptKeyset(symkey, keysetData) {
        try {
            const iv = this.randomBytes(12);
            const keysetPlain = new Uint8Array(96);
            keysetPlain.set(keysetData.r2, 0);
            keysetPlain.set(keysetData.publicKey, 32);
            keysetPlain.set(keysetData.aHash, 64);
            const key = await crypto.subtle.importKey("raw", symkey, { name: "AES-GCM" }, false, ["encrypt"]);
            const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, key, keysetPlain);
            const ciphertext = new Uint8Array(ct);
            const combined = new Uint8Array([...iv, ...ciphertext]);
            const keysetB64 = this.toBase64(combined);
            const hindexBytes = this.randomBytes(64);
            const hindex = this.toHex(hindexBytes);
            return {
                keysetB64,
                hindex,
            };
        }
        catch (e) {
            throw new CryptoError(`Keyset encryption failed: ${e.message}`);
        }
    }
    /**
     * Hash hindex using SHA-256
     */
    async hashHindex(hindex) {
        try {
            const hindexBytes = new TextEncoder().encode(hindex);
            const digest = await crypto.subtle.digest("SHA-256", hindexBytes);
            const h2indexBytes = new Uint8Array(digest);
            return this.toHex(h2indexBytes);
        }
        catch (e) {
            throw new CryptoError(`Hindex hashing failed: ${e.message}`);
        }
    }
    /**
     * Hash public key bytes using SHA-256
     */
    async hashPublicKey(publicKeyBytes) {
        try {
            const digest = await crypto.subtle.digest("SHA-256", publicKeyBytes);
            return new Uint8Array(digest);
        }
        catch (e) {
            throw new CryptoError(`Public key hashing failed: ${e.message}`);
        }
    }
    /**
     * Convert bytes to base64 string
     */
    toBase64(bytes) {
        let str = "";
        bytes.forEach((b) => {
            str += String.fromCharCode(b);
        });
        return btoa(str);
    }
    /**
     * Convert bytes to hex string
     */
    toHex(bytes) {
        return Array.from(bytes)
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
    }
    /**
     * Generate cryptographically secure random bytes
     */
    randomBytes(length) {
        const arr = new Uint8Array(length);
        crypto.getRandomValues(arr);
        return arr;
    }
    /**
     * Export raw public key from CryptoKey
     */
    async exportRawPublicKey(publicKey) {
        try {
            const buf = await crypto.subtle.exportKey("raw", publicKey);
            return new Uint8Array(buf);
        }
        catch (e) {
            throw new CryptoError(e.message);
        }
    }
    // ===== V1 Methods (Native Web Crypto) =====
    /**
     * Detect available algorithm by actually testing IndexedDB storage
     * More reliable than user agent detection - tests actual capability
     * Safari: Will fail to store X25519 in IndexedDB, so we use ECDH P-256
     * Other browsers: X25519 stores successfully, so we use it (faster, smaller keys)
     */
    async detectAlgorithm() {
        if (this._algorithmInfo) {
            return this._algorithmInfo;
        }
        // Try X25519 first (faster, smaller keys)
        try {
            // Step 1: Check if X25519 is supported
            const testKeyPair = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveKey", "deriveBits"]));
            // Step 2: Test if X25519 can actually be stored in IndexedDB
            // This detects Safari's IndexedDB bug where X25519 generation succeeds but storage fails
            const canStoreX25519 = await this._testX25519Storage(testKeyPair);
            if (canStoreX25519) {
                // X25519 works - use it
                this._algorithmInfo = {
                    dhAlgorithm: "X25519",
                    dhCurve: "X25519",
                    signAlgorithm: "Ed25519",
                    algorithmString: formatAlgorithmString("X25519", "X25519", "Ed25519"),
                };
                return this._algorithmInfo;
            }
            // Storage failed - must be Safari-like behavior, fall through to ECDH P-256
        }
        catch (e) {
            // X25519 not supported or generation failed - fall through to ECDH P-256
            // This is expected behavior for capability detection - we'll fall back to ECDH P-256
            if (typeof console !== "undefined" && console.debug) {
                console.debug("[detectAlgorithm] X25519 generation/test failed (expected on Safari):", e.message);
            }
        }
        // Use ECDH P-256 (works reliably in Safari IndexedDB)
        this._algorithmInfo = {
            dhAlgorithm: "ECDH",
            dhCurve: "P-256",
            signAlgorithm: "Ed25519",
            algorithmString: formatAlgorithmString("ECDH", "P-256", "Ed25519"),
        };
        return this._algorithmInfo;
    }
    /**
     * Test if X25519 CryptoKeys can actually be stored in IndexedDB
     * Safari allows X25519 generation but fails on IndexedDB storage
     * More reliable than user agent detection - tests actual capability
     */
    async _testX25519Storage(testKeyPair) {
        // If IndexedDB not available, we can't persist CryptoKeys - fall back to ECDH P-256
        // (though both algorithms have the same persistence issue, at least ECDH P-256 is more compatible)
        if (typeof globalThis.indexedDB === "undefined") {
            console.warn("[detectAlgorithm] IndexedDB unavailable - device credentials will not persist across sessions");
            return false;
        }
        const testDbName = "HawcxTestDB";
        const testStoreName = "testStore";
        const testKey = "x25519-test";
        return new Promise((resolve) => {
            // Open test database and create store if needed
            const request = indexedDB.open(testDbName, 1);
            request.onerror = () => resolve(false);
            request.onupgradeneeded = (event) => {
                const db = event.target.result;
                if (!db.objectStoreNames.contains(testStoreName)) {
                    db.createObjectStore(testStoreName, { keyPath: "key" });
                }
            };
            request.onsuccess = () => {
                const db = request.result;
                this._performStorageTest(db, testStoreName, testKey, testKeyPair, testDbName, resolve);
            };
        });
    }
    /**
     * Perform the actual storage test
     */
    _performStorageTest(db, storeName, testKey, testKeyPair, testDbName, resolve) {
        const tx = db.transaction([storeName], "readwrite");
        const store = tx.objectStore(storeName);
        // Try to store X25519 keyPair with same structure as Ed25519
        const testData = { key: testKey, keyPair: testKeyPair };
        // Wrap in try-catch to handle synchronous errors (Safari throws immediately)
        try {
            const req = store.put(testData);
            req.onerror = () => {
                // Storage failed - X25519 can't be stored (Safari-like behavior)
                db.close();
                this._cleanupTestDB(testDbName);
                resolve(false);
            };
            req.onsuccess = () => {
                // Wait for transaction to complete, then verify
                tx.oncomplete = () => {
                    this._verifyStorage(db, storeName, testKey, testDbName, resolve);
                };
                tx.onerror = () => {
                    // Transaction error - storage failed
                    db.close();
                    this._cleanupTestDB(testDbName);
                    resolve(false);
                };
            };
        }
        catch (error) {
            // Synchronous error thrown (Safari behavior) - X25519 can't be stored
            if (typeof console !== "undefined" && console.debug) {
                console.debug("[detectAlgorithm] X25519 storage test failed (expected on Safari):", error.message);
            }
            db.close();
            this._cleanupTestDB(testDbName);
            resolve(false);
        }
    }
    /**
     * Verify that the stored key can be retrieved
     */
    _verifyStorage(db, storeName, testKey, testDbName, resolve) {
        const verifyTx = db.transaction([storeName], "readonly");
        const verifyStore = verifyTx.objectStore(storeName);
        const verifyReq = verifyStore.get(testKey);
        verifyReq.onsuccess = () => {
            const result = verifyReq.result;
            db.close();
            this._cleanupTestDB(testDbName);
            // Success only if we can retrieve the keyPair with privateKey
            resolve(result?.keyPair?.privateKey !== undefined);
        };
        verifyReq.onerror = () => {
            db.close();
            this._cleanupTestDB(testDbName);
            resolve(false);
        };
    }
    /**
     * Clean up test database
     */
    _cleanupTestDB(testDbName) {
        const deleteReq = indexedDB.deleteDatabase(testDbName);
        deleteReq.onerror = () => {
            // Ignore cleanup errors
        };
    }
    /**
     * Generate non-extractable User App Key (UAK)
     * Returns full keyPair (like Ed25519) for Safari-safe storage
     */
    async generateUAK(algorithm, curve) {
        try {
            // Return CryptoKeyPair EXACTLY like Ed25519 generateKeyPair does
            const keyPair = await crypto.subtle.generateKey({
                name: algorithm,
                namedCurve: curve === "X25519" ? undefined : curve,
            }, false, // NON-EXTRACTABLE (same as Ed25519)
            ["deriveKey", "deriveBits"]);
            // Return full keyPair for storage (EXACTLY like Ed25519)
            return keyPair; // { privateKey, publicKey }
        }
        catch (e) {
            throw new CryptoError(`UAK generation failed: ${e.message}`);
        }
    }
    /**
     * Generate ephemeral peer key pair for DH key exchange
     */
    async generatePeerKeyPair(algorithm, curve) {
        try {
            const keyPair = await crypto.subtle.generateKey({
                name: algorithm,
                namedCurve: curve === "X25519" ? undefined : curve,
            }, true, // Extractable (will be discarded)
            ["deriveKey", "deriveBits"]);
            return keyPair;
        }
        catch (e) {
            throw new CryptoError(`Peer key pair generation failed: ${e.message}`);
        }
    }
    /**
     * Derive shared secret using Diffie-Hellman
     */
    async deriveSharedSecret(uak, peerPublicKey) {
        try {
            // Determine algorithm from peer public key (should be ECDH or X25519)
            const algorithm = peerPublicKey.algorithm.name;
            return await crypto.subtle.deriveKey({
                name: algorithm,
                public: peerPublicKey,
            }, uak, { name: "HKDF", length: 256 }, false, // NON-EXTRACTABLE
            ["deriveKey", "deriveBits"]);
        }
        catch (e) {
            throw new CryptoError(`Shared secret derivation failed: ${e.message}`);
        }
    }
    /**
     * Derive shared secret bits for use in HKDF
     */
    async deriveSharedSecretBits(uak, peerPublicKey, length = 256) {
        try {
            const algorithm = peerPublicKey.algorithm.name;
            return await crypto.subtle.deriveBits({
                name: algorithm,
                public: peerPublicKey,
            }, uak, length);
        }
        catch (e) {
            throw new CryptoError(`Shared secret bits derivation failed: ${e.message}`);
        }
    }
    /**
     * Derive key using HKDF
     */
    async deriveHKDFKey(sharedSecret, salt, info, length = 256) {
        try {
            return await crypto.subtle.deriveKey({
                name: "HKDF",
                salt: salt,
                info: info,
                hash: "SHA-256",
            }, sharedSecret, { name: "AES-GCM", length: length }, false, // NON-EXTRACTABLE
            ["wrapKey", "unwrapKey", "encrypt", "decrypt"]);
        }
        catch (e) {
            throw new CryptoError(`HKDF key derivation failed: ${e.message}`);
        }
    }
    /**
     * Derive bits using HKDF
     */
    async deriveHKDFBits(sharedSecret, salt, info, length = 256) {
        try {
            return await crypto.subtle.deriveBits({
                name: "HKDF",
                salt: salt,
                info: info,
                hash: "SHA-256",
            }, sharedSecret, length);
        }
        catch (e) {
            throw new CryptoError(`HKDF bits derivation failed: ${e.message}`);
        }
    }
    /**
     * Wrap a CryptoKey using AES-GCM
     */
    async wrapKey(format, key, wrappingKey, iv) {
        try {
            return await crypto.subtle.wrapKey(format, key, wrappingKey, {
                name: "AES-GCM",
                iv: iv,
            });
        }
        catch (e) {
            throw new CryptoError(`Key wrapping failed: ${e.message}`);
        }
    }
    /**
     * Unwrap a CryptoKey using AES-GCM
     */
    async unwrapKey(format, wrappedKey, unwrappingKey, iv, unwrappedKeyAlgorithm, extractable, keyUsages) {
        try {
            return await crypto.subtle.unwrapKey(format, wrappedKey, unwrappingKey, { name: "AES-GCM", iv: iv }, unwrappedKeyAlgorithm, extractable, keyUsages);
        }
        catch (e) {
            throw new CryptoError(`Key unwrapping failed: ${e.message}`);
        }
    }
    /**
     * Generate device fingerprint
     */
    async generateDeviceFingerprint(hds, bui, osType) {
        try {
            const enc = new TextEncoder();
            const combined = new Uint8Array(hds.length + enc.encode(bui).length + enc.encode(osType).length);
            let offset = 0;
            combined.set(hds, offset);
            offset += hds.length;
            const buiBytes = enc.encode(bui);
            combined.set(buiBytes, offset);
            offset += buiBytes.length;
            const osBytes = enc.encode(osType);
            combined.set(osBytes, offset);
            const digest = await crypto.subtle.digest("SHA-256", combined);
            return new Uint8Array(digest);
        }
        catch (e) {
            throw new CryptoError(`Device fingerprint generation failed: ${e.message}`);
        }
    }
    /**
     * Generate Hash-Index H(I)
     */
    async generateHashIndex(salt1, salt2, sk2Bits, combinedprs, peerPublicKeyJWK, ssBits, userid, domainName, dfp) {
        try {
            const enc = new TextEncoder();
            // Normalize userid to lowercase for case-insensitive email handling
            // "Example@hawcx.com" and "example@hawcx.com" should produce the same H(I)
            const normalizedUserid = userid?.toLowerCase() || "";
            // Convert all components to Uint8Array for concatenation
            const salt1Bytes = Uint8Array.from(salt1);
            const salt2Bytes = Uint8Array.from(salt2);
            const sk2Bytes = new Uint8Array(sk2Bits);
            const combinedprsBytes = new Uint8Array(combinedprs);
            const peerPublicKeyStr = JSON.stringify(peerPublicKeyJWK);
            const peerPublicKeyBytes = enc.encode(peerPublicKeyStr);
            const ssBytes = new Uint8Array(ssBits);
            const useridBytes = enc.encode(normalizedUserid);
            const domainBytes = enc.encode(domainName);
            const dfpBytes = Uint8Array.from(dfp);
            // Calculate total length
            const totalLength = salt1Bytes.length +
                salt2Bytes.length +
                sk2Bytes.length +
                combinedprsBytes.length +
                peerPublicKeyBytes.length +
                ssBytes.length +
                useridBytes.length +
                domainBytes.length +
                dfpBytes.length;
            // Concatenate all components
            const combined = new Uint8Array(totalLength);
            let offset = 0;
            combined.set(salt1Bytes, offset);
            offset += salt1Bytes.length;
            combined.set(salt2Bytes, offset);
            offset += salt2Bytes.length;
            combined.set(sk2Bytes, offset);
            offset += sk2Bytes.length;
            combined.set(combinedprsBytes, offset);
            offset += combinedprsBytes.length;
            combined.set(peerPublicKeyBytes, offset);
            offset += peerPublicKeyBytes.length;
            combined.set(ssBytes, offset);
            offset += ssBytes.length;
            combined.set(useridBytes, offset);
            offset += useridBytes.length;
            combined.set(domainBytes, offset);
            offset += domainBytes.length;
            combined.set(dfpBytes, offset);
            // Hash the combined data
            const digest = await crypto.subtle.digest("SHA-256", combined);
            return new Uint8Array(digest);
        }
        catch (e) {
            throw new CryptoError(`Hash-Index generation failed: ${e.message}`);
        }
    }
    /**
     * Get Safari detection result (for testing purposes)
     */
    get isSafari() {
        return this._isSafari;
    }
}
