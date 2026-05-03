/**
 * Device Handler
 *
 * SDK-internal handler for device_challenge and setup_device steps.
 *
 * - setup_device: Enrollment flow - generate keypair, send keyset, get challenge
 * - device_challenge: Verification flow - sign challenge with existing key
 *
 * Both steps are SDK-internal and never exposed to users.
 */
import { CryptoStorage, encodeBytes, } from "../crypto/crypto-storage.js";
import { fromBase64, generateZkpMaterials, normalizeUserIdentifier, } from "../crypto/zkp.js";
import { NativeWebCryptoService } from "../infrastructure/crypto/native-web-crypto-service.js";
import { SUPPORTED_ALGORITHMS, SUPPORTED_CRYPTO_VERSIONS, } from "../protocol/index.js";
const DEVICE_CREDENTIAL_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
/**
 * Build the storage key for UAK key pairs.
 * Format: "userid+configId:uak"
 */
function buildUakKey(configId, userIdentifier) {
    const normalizedUser = normalizeUserIdentifier(userIdentifier);
    return `${normalizedUser}+${configId}:uak`;
}
/**
 * Handle a device_challenge prompt by signing the challenge.
 *
 * @param challenge - The device challenge prompt from the server
 * @param config - Handler configuration
 * @returns Either a submit_signature action or an error prompt
 */
export async function handleDeviceChallenge(challenge, config) {
    // Phase A.3 — honor an injected cryptoStorage (RemoteCryptoStorage)
    // when provided by the caller. Falls back to a local IndexedDB-backed
    // CryptoStorage otherwise.
    const cryptoStorage = (config && config.cryptoStorage) || new CryptoStorage();
    // Phase A.3.1 — when the storage exposes executeChallenge, the agent
    // signs the challenge with its stored Ed25519 secret. Skip the
    // in-browser deriveSharedSecret + decrypt + sign chain entirely.
    if (cryptoStorage.isRemote && typeof cryptoStorage.executeChallenge === "function") {
        try {
            const action = await cryptoStorage.executeChallenge(challenge, config);
            return { success: true, action };
        } catch (e) {
            // 412 UAK_LOST: the agent's DeviceRecord refers to a TPM-resident
            // UAK that no longer exists (TPM cleared, Windows feature update,
            // record copied across machines). Surface this as the same
            // "key_not_found" the SDK already produces when its IndexedDB
            // record is missing — the IDP's response is to re-trigger
            // setup_device under a fresh OTP, which gives the user a clean
            // recovery path rather than a hard abort.
            if (e && e.errorCode === "UAK_LOST") {
                return {
                    success: false,
                    error: {
                        type: "error",
                        code: "key_not_found",
                        action: "abort",
                        message:
                            "Hawcx Desktop Agent: TPM-resident UAK is gone (TPM cleared or record copied). Re-enrollment required.",
                        retryable: false,
                    },
                };
            }
            return {
                success: false,
                error: {
                    type: "error",
                    code: "internal_error",
                    action: "abort",
                    message: `Hawcx Desktop Agent device_challenge_full failed: ${e?.message ?? e}`,
                    retryable: false,
                },
            };
        }
    }
    try {
        // Initialize storage
        await cryptoStorage.init();
        const recordKey = buildRecordKey(config.configId, config.userIdentifier);
        const uakKey = buildUakKey(config.configId, config.userIdentifier);
        const record = await cryptoStorage.getDeviceRecord(recordKey);
        const uakPair = await cryptoStorage.getUakKeyPair(uakKey);
        if (!record || !uakPair) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "key_not_found",
                    action: "abort",
                    message: "Device key not found for this account.",
                    retryable: false,
                },
            };
        }
        // Check credential expiry
        if (record.expiresAt && record.expiresAt < Date.now()) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "credentials_expired",
                    action: "abort",
                    message: "Device credentials have expired.",
                    retryable: false,
                },
            };
        }
        // Validate server-requested algorithm before proceeding
        if (!SUPPORTED_ALGORITHMS.includes(challenge.algorithm)) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "unsupported_algorithm",
                    action: "abort",
                    message: `Unsupported algorithm: ${challenge.algorithm}. Please update the SDK.`,
                    retryable: false,
                },
            };
        }
        // Validate response encoding before proceeding
        if (challenge.responseEncoding !== "base64") {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "unsupported_encoding",
                    action: "abort",
                    message: `Unsupported response encoding: ${challenge.responseEncoding}. Please update the SDK.`,
                    retryable: false,
                },
            };
        }
        // Check if crypto is supported
        if (typeof crypto === "undefined" || !crypto.subtle) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "internal_error",
                    action: "abort",
                    message: "Web Crypto API is not available in this environment",
                    retryable: false,
                },
            };
        }
        const cryptoService = new NativeWebCryptoService();
        const peerPublicKey = await crypto.subtle.importKey("jwk", record.peerPublicKeyJWK, resolveDhImportParams(record.algorithmType), true, []);

        // Phase A.3 — when storage is remote, the UAK private key lives in
        // the agent. Get ss_bits via uak_derive (Hello fires here) and
        // import it as an HKDF CryptoKey so the rest of the existing derive
        // chain (sk1 → decrypt combinedsalt → extract salt0 → sk0 → unwrap
        // Ed25519) works unchanged. The sk0/sk2 fields in the response are
        // unused on this path; we only need ss_bits.
        let ss;
        if (cryptoStorage.isRemote) {
            // Salt arguments to uak_derive don't matter for this path —
            // the SDK rederives sk0 locally with its own salt0 once it
            // decrypts combinedsalt.
            const dummySalt = new Uint8Array(32);
            const derived = await cryptoStorage.deriveSk0Sk2(
                uakKey,
                record.peerPublicKeyJWK,
                dummySalt,
                dummySalt
            );
            ss = await crypto.subtle.importKey(
                "raw",
                derived.ss_bits,
                { name: "HKDF" },
                false,
                ["deriveBits", "deriveKey"]
            );
        } else {
            ss = await cryptoService.deriveSharedSecret(uakPair.privateKey, peerPublicKey);
        }
        const combinedprsBytes = fromBase64(record.combinedprs);
        const combinedprsHash = await crypto.subtle.digest("SHA-256", new Uint8Array(combinedprsBytes));
        const combinedprsHashBytes = new Uint8Array(combinedprsHash);
        const enc = new TextEncoder();
        const sk1 = await cryptoService.deriveHKDFKey(ss, combinedprsHashBytes, enc.encode("Symmetrickey1"), 256);
        const combinedsaltB64 = challenge.combinedsalt;
        if (!combinedsaltB64) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "invalid_challenge",
                    action: "abort",
                    message: "Missing combinedsalt in device challenge",
                    retryable: false,
                },
            };
        }
        const combinedsaltBytes = fromBase64(combinedsaltB64);
        if (combinedsaltBytes.length < 12) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "invalid_challenge",
                    action: "abort",
                    message: "Invalid combinedsalt format",
                    retryable: false,
                },
            };
        }
        const iv1 = combinedsaltBytes.slice(0, 12);
        const encryptedSalt0AndInfo = combinedsaltBytes.slice(12);
        const salt0AndInfoBytes = await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv1 }, sk1, encryptedSalt0AndInfo);
        // Extract salt0 from decrypted payload. The payload may also contain
        // an info string appended during enrollment (legacy), but we ignore it —
        // AES-GCM decryption with SK1 (derived from non-extractable UAK) already
        // proves device identity, and Ed25519 challenge-response proves key possession.
        const salt0AndInfo = new Uint8Array(salt0AndInfoBytes);
        const salt0 = salt0AndInfo.slice(0, 32);
        const sk0 = await cryptoService.deriveHKDFKey(ss, salt0, enc.encode("Symmetrickey0"), 256);
        const iv0 = fromBase64(record.iv0);
        const ed25519PrivateKey = await cryptoService.unwrapKey("jwk", combinedprsBytes.buffer, sk0, iv0, { name: "Ed25519" }, false, ["sign"]);
        if (challenge.challengeEncoding !== "base64") {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "invalid_challenge",
                    action: "abort",
                    message: "Unsupported challenge encoding",
                    retryable: false,
                },
            };
        }
        const challengeBytes = fromBase64(challenge.challenge);
        const domainBytes = new TextEncoder().encode(challenge.domain);
        const message = new Uint8Array(challengeBytes.length + domainBytes.length);
        message.set(challengeBytes, 0);
        message.set(domainBytes, challengeBytes.length);
        const signature = await cryptoService.signChallenge(ed25519PrivateKey, message);
        // Encode signature as base64
        const signatureBase64 = bytesToBase64(signature);
        // MAPP is the signed message payload (base64)
        const mapp = bytesToBase64(message);
        return {
            success: true,
            action: {
                type: "submit_signature",
                keyId: challenge.keyId,
                signature: signatureBase64,
                mapp,
            },
        };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : "Unknown signing error";
        return {
            success: false,
            error: {
                type: "error",
                code: "invalid_signature",
                action: "abort",
                message: `Failed to sign device challenge: ${message}`,
                retryable: false,
            },
        };
    }
}
/**
 * Check if the SDK can handle a device challenge for the given user.
 */
export async function canHandleDeviceChallenge(configId, userIdentifier, _keyId) {
    const cryptoStorage = new CryptoStorage();
    try {
        await cryptoStorage.init();
        const recordKey = buildRecordKey(configId, userIdentifier);
        const uakKey = buildUakKey(configId, userIdentifier);
        const record = await cryptoStorage.getDeviceRecord(recordKey);
        const keyPair = await cryptoStorage.getUakKeyPair(uakKey);
        if (!record || !keyPair)
            return false;
        if (record.expiresAt && record.expiresAt < Date.now())
            return false;
        return true;
    }
    catch {
        return false;
    }
}
/**
 * Build the storage key for device records.
 * Format: "userid+configId"
 */
function buildRecordKey(configId, userIdentifier) {
    const normalizedUser = normalizeUserIdentifier(userIdentifier);
    return `${normalizedUser}+${configId}`;
}
/**
 * Handle a setup_device prompt by generating ZKP materials and returning
 * a request_challenge action.
 *
 * This is the enrollment flow - generates a new keypair and sends the keyset
 * to the server to get a challenge to sign.
 *
 * @param setup - The setup_device prompt from the server
 * @param config - Handler configuration
 * @returns Either a request_challenge action or an error prompt
 */
export async function handleSetupDevice(setup, config) {
    // Phase A.3 — honor an injected cryptoStorage (RemoteCryptoStorage)
    // when provided by the caller. Falls back to a local IndexedDB-backed
    // CryptoStorage otherwise.
    const cryptoStorage = (config && config.cryptoStorage) || new CryptoStorage();
    // Phase A.3.1 — when the storage exposes executeSetup, the agent owns
    // the full setup_device flow. Skip the in-browser generateZkpMaterials
    // path entirely and forward the agent's response straight into the
    // SDK's send pipeline.
    if (cryptoStorage.isRemote && typeof cryptoStorage.executeSetup === "function") {
        try {
            const action = await cryptoStorage.executeSetup(setup, config);
            return { success: true, action };
        } catch (e) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "internal_error",
                    action: "abort",
                    message: `Hawcx Desktop Agent setup_device_full failed: ${e?.message ?? e}`,
                    retryable: false,
                },
            };
        }
    }
    const normalizedUser = normalizeUserIdentifier(config.userIdentifier);
    try {
        // Check if crypto is supported
        if (typeof crypto === "undefined" || !crypto.subtle) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "internal_error",
                    action: "abort",
                    message: "Web Crypto API is not available in this environment",
                    retryable: false,
                },
            };
        }
        // Initialize storage and verify it's persistent
        await cryptoStorage.init();
        // Fail early if storage won't persist across sessions
        // This prevents the confusing situation where enrollment "succeeds" but credentials
        // are lost on next page load (private browsing, no IndexedDB, etc.)
        if (!cryptoStorage.isPersistent()) {
            console.warn("[handleSetupDevice] Storage is not persistent (IndexedDB unavailable). " +
                "Device trust requires persistent storage.");
            return {
                success: false,
                error: {
                    type: "error",
                    code: "storage_unavailable",
                    action: "abort",
                    message: "Device enrollment requires persistent storage. " +
                        "This may be unavailable in private browsing mode.",
                    retryable: false,
                },
            };
        }
        // Validate server-requested algorithm before proceeding
        if (!SUPPORTED_ALGORITHMS.includes(setup.algorithm)) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "unsupported_algorithm",
                    action: "abort",
                    message: `Unsupported algorithm: ${setup.algorithm}. Please update the SDK.`,
                    retryable: false,
                },
            };
        }
        // Validate setup protocol version against supported crypto versions
        if (!SUPPORTED_CRYPTO_VERSIONS.includes(setup.version)) {
            return {
                success: false,
                error: {
                    type: "error",
                    code: "unsupported_version",
                    action: "abort",
                    message: `Unsupported setup version: ${setup.version}. Please update the SDK.`,
                    retryable: false,
                },
            };
        }
        // Generate ZKP materials (keyset, hindex, wrapped keys)
        const materials = await generateZkpMaterials(normalizedUser, setup.domain, cryptoStorage);
        const uakKey = buildUakKey(config.configId, normalizedUser);
        // Phase A.3: when CryptoStorage is remote, the agent persists the UAK
        // during the prior createAndPersistUak step inside generateZkpMaterials.
        // Skip the SDK-side save to avoid the throw + atomicity cleanup that
        // would tear down the agent's record. Verification is handled remotely
        // — the agent's uak_lookup will report exists=true post-create.
        if (!cryptoStorage.isRemote) {
            await cryptoStorage.saveUakKeyPair(uakKey, materials.uakKeyPair);
            const verifyUak = await cryptoStorage.getUakKeyPair(uakKey);
            if (!verifyUak || !verifyUak.privateKey) {
                console.warn("[handleSetupDevice] UAK keypair failed to persist in IndexedDB. " +
                    "Device trust will not work across sessions. " +
                    "This can happen in private browsing mode or when CryptoKey storage is not supported.");
                return {
                    success: false,
                    error: {
                        type: "error",
                        code: "storage_error",
                        action: "abort",
                        message: "Failed to persist device credentials. This may be due to private browsing mode or browser restrictions.",
                        retryable: false,
                    },
                };
            }
        }
        // Store the device record for potential login flow (sk2 needed for decryption)
        const recordKey = buildRecordKey(config.configId, normalizedUser);
        const record = {
            key: recordKey,
            userid: normalizedUser,
            configId: config.configId,
            algorithmType: materials.algorithmType,
            keyset: materials.keyset,
            hindex: materials.hindex,
            salt1: encodeBytes(materials.salt1),
            salt2: encodeBytes(materials.salt2),
            combinedprs: encodeBytes(materials.combinedprs),
            peerPublicKeyJWK: materials.peerPublicKeyJWK,
            iv0: encodeBytes(materials.iv0),
            timestamp: Date.now(),
            expiresAt: Date.now() + DEVICE_CREDENTIAL_LIFETIME_MS,
            schemaVersion: 1,
            cryptoSuite: materials.algorithmType,
        };
        // Save device record with cleanup on failure to maintain atomicity
        try {
            await cryptoStorage.saveDeviceRecord(record);
        }
        catch (saveError) {
            // Clean up UAK to avoid partial state - atomicity. Phase A.3:
            // when remote, the agent's UAK is canonical and survives partial
            // failures here — uak_create is idempotent on retry.
            if (!cryptoStorage.isRemote) {
                try {
                    await cryptoStorage.deleteUakKeyPair(uakKey);
                }
                catch (cleanupError) {
                    console.error("[handleSetupDevice] Failed to clean up UAK after device record save error:", cleanupError);
                }
            }
            console.error("[handleSetupDevice] Device record save failed:", saveError);
            return {
                success: false,
                error: {
                    type: "error",
                    code: "storage_error",
                    action: "abort",
                    message: "Failed to save device record.",
                    retryable: false,
                },
            };
        }
        // Verify device record was actually persisted (handles silent failures)
        const verifyRecord = await cryptoStorage.getDeviceRecord(recordKey);
        if (!verifyRecord) {
            // Clean up UAK to avoid partial state - atomicity. Phase A.3:
            // when remote, the agent's UAK is canonical and survives partial
            // failures here — uak_create is idempotent on retry.
            if (!cryptoStorage.isRemote) {
                try {
                    await cryptoStorage.deleteUakKeyPair(uakKey);
                }
                catch (cleanupError) {
                    console.error("[handleSetupDevice] Failed to clean up UAK after device record verification failure:", cleanupError);
                }
            }
            console.warn("[handleSetupDevice] Device record failed to persist in IndexedDB.");
            return {
                success: false,
                error: {
                    type: "error",
                    code: "storage_error",
                    action: "abort",
                    message: "Failed to persist device record.",
                    retryable: false,
                },
            };
        }
        console.debug("[handleSetupDevice] Device credentials persisted successfully");
        // Return the request_challenge action
        return {
            success: true,
            action: {
                type: "request_challenge",
                keyset: materials.keyset,
                hindex: materials.hindex,
                sk2: encodeBytes(materials.sk2Bits),
            },
        };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : "Unknown enrollment error";
        return {
            success: false,
            error: {
                type: "error",
                code: "internal_error",
                action: "abort",
                message: `Failed to setup device: ${message}`,
                retryable: false,
            },
        };
    }
}
// ============================================================================
// Helpers
// ============================================================================
function bytesToBase64(bytes) {
    // Use browser's btoa for base64 encoding
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}
function resolveDhImportParams(algorithmType) {
    const normalized = algorithmType.toLowerCase();
    if (normalized.includes("x25519")) {
        return { name: "X25519" };
    }
    return { name: "ECDH", namedCurve: "P-256" };
}
