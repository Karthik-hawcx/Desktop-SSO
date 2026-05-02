/**
 * ZKP (Zero-Knowledge Proof) crypto utilities for device bootstrap
 * Re-exports from infrastructure layer and adds ZKP-specific functionality
 */
// Re-export from infrastructure
export { getDeviceInfo, buildInfoString, formatAlgorithmString, } from "../infrastructure/crypto/utils.js";
// Import what we need from infrastructure
import { NativeWebCryptoService } from "../infrastructure/crypto/native-web-crypto-service.js";
// Create a shared crypto service instance for ZKP operations
const cryptoService = new NativeWebCryptoService();

/**
 * Phase A.3 — match `buildUakKey` from internal/device-handler.js exactly.
 * The SDK's UAK key is a single string that round-trips through
 * `RemoteCryptoStorage._emailFromKey` to the agent. All call sites
 * (createAndPersistUak / deriveSk0Sk2 / device-handler's saveUakKeyPair /
 * getUakKeyPair / clearAllForIdentifier) must produce the identical
 * string or the agent stores under one key and looks up under another.
 */
function buildRemoteUakKey(configId, normalizedUserid) {
    return `${normalizedUserid}+${configId}:uak`;
}
/**
 * Generate device fingerprint
 */
export async function generateDeviceFingerprint(hds, bui, osType) {
    return cryptoService.generateDeviceFingerprint(hds, bui, osType);
}
/**
 * Convert bytes to base64
 */
export function toBase64(bytes) {
    return cryptoService.toBase64(bytes);
}
/**
 * Convert bytes to hex string
 */
export function toHex(bytes) {
    return cryptoService.toHex(bytes);
}
/**
 * Convert base64 to hex string
 */
export function base64ToHex(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return toHex(bytes);
}
/**
 * Convert base64 to bytes
 */
export function fromBase64(str) {
    return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
}
/**
 * Normalize user identifiers (email) to lowercase for consistency.
 */
export function normalizeUserIdentifier(userid) {
    if (!userid) {
        return userid;
    }
    return userid.includes("@") ? userid.toLowerCase() : userid;
}
/**
 * Generate random bytes
 */
export function randomBytes(length) {
    return cryptoService.randomBytes(length);
}
/**
 * Detect available algorithm (X25519 or ECDH P-256)
 */
export async function detectAlgorithm() {
    return cryptoService.detectAlgorithm();
}
export async function generateZkpMaterials(userid, domain, cryptoStorage) {
    const normalizedUserid = normalizeUserIdentifier(userid);
    const algorithmInfo = await cryptoService.detectAlgorithm();
    const { getDeviceInfo } = await import("../infrastructure/crypto/utils.js");
    const deviceInfo = getDeviceInfo();
    const enc = new TextEncoder();

    const isRemote = !!(cryptoStorage && cryptoStorage.isRemote);

    // Step 1: Generate UAK. When remote, the agent owns the keypair and
    // performs the X25519 ECDH inside uak_derive — the SDK never sees the
    // private bytes. uakPair stays as a placeholder so downstream callers
    // (device-handler.js) that are already gated on isRemote don't crash.
    let uakPair;
    if (isRemote) {
        const uakKey = buildRemoteUakKey(cryptoStorage.configId, normalizedUserid);
        const created = await cryptoStorage.createAndPersistUak(uakKey, domain);
        uakPair = { __remote: true, public_jwk: created.public_jwk };
    } else {
        uakPair = await cryptoService.generateUAK(algorithmInfo.dhAlgorithm, algorithmInfo.dhCurve);
    }

    // Step 2: Generate ephemeral peer key pair
    const peerKeyPair = await cryptoService.generatePeerKeyPair(algorithmInfo.dhAlgorithm, algorithmInfo.dhCurve);
    const peerPublicKeyJWK = await crypto.subtle.exportKey("jwk", peerKeyPair.publicKey);

    // Step 4 (out-of-order): Generate salts. Needed before sk0/sk2 derive.
    const salt0 = cryptoService.randomBytes(32);
    const salt1 = cryptoService.randomBytes(32);
    const salt2 = cryptoService.randomBytes(32);

    // Step 3+5: Derive shared secret + sk0 + sk2. Remote and local paths
    // produce byte-identical sk0/sk2/ss_bits — the agent's derive_sk0_sk2
    // helper uses the same HKDF info strings WebCrypto uses here.
    let ss;       // HKDF CryptoKey — required by the unconditional sk1 derive below
    let ssBits;   // raw 32 bytes — fed into generateHashIndex
    let sk0;      // CryptoKey for AES-GCM wrap
    let sk2;      // CryptoKey for AES-GCM wrap
    let sk2Bits;  // raw 32 bytes
    let hdsBits;  // raw 32 bytes
    if (isRemote) {
        const uakKey = buildRemoteUakKey(cryptoStorage.configId, normalizedUserid);
        const derived = await cryptoStorage.deriveSk0Sk2(uakKey, peerPublicKeyJWK, salt0, salt1);
        ssBits = derived.ss_bits.buffer.slice(
            derived.ss_bits.byteOffset,
            derived.ss_bits.byteOffset + derived.ss_bits.byteLength
        );
        sk2Bits = derived.sk2.buffer.slice(
            derived.sk2.byteOffset,
            derived.sk2.byteOffset + derived.sk2.byteLength
        );
        // Mirror local deriveHKDFKey usages exactly: cryptoService.wrapKey
        // calls crypto.subtle.wrapKey natively, which requires "wrapKey" in
        // the wrapping key's usages (not just "encrypt"). Same for unwrap.
        sk0 = await crypto.subtle.importKey(
            "raw",
            derived.sk0,
            { name: "AES-GCM", length: 256 },
            false,
            ["wrapKey", "unwrapKey", "encrypt", "decrypt"]
        );
        sk2 = await crypto.subtle.importKey(
            "raw",
            derived.sk2,
            { name: "AES-GCM", length: 256 },
            false,
            ["wrapKey", "unwrapKey", "encrypt", "decrypt"]
        );
        // ss as HKDF CryptoKey — needed by the unconditional sk1 derive at
        // line ~163 (cryptoService.deriveHKDFKey(ss, …)) and by the local
        // hdsBits derive that follows.
        ss = await crypto.subtle.importKey(
            "raw",
            derived.ss_bits,
            { name: "HKDF" },
            false,
            ["deriveBits", "deriveKey"]
        );
        // hdsBits = HKDF(ss, salt2, "HDS", 32) — done locally with raw ss.
        hdsBits = await crypto.subtle.deriveBits(
            { name: "HKDF", hash: "SHA-256", salt: salt2, info: enc.encode("HDS") },
            ss,
            256
        );
    } else {
        ss = await cryptoService.deriveSharedSecret(uakPair.privateKey, peerKeyPair.publicKey);
        ssBits = await cryptoService.deriveSharedSecretBits(uakPair.privateKey, peerKeyPair.publicKey, 256);
        sk0 = await cryptoService.deriveHKDFKey(ss, salt0, enc.encode("Symmetrickey0"), 256);
        sk2 = await cryptoService.deriveHKDFKey(ss, salt1, enc.encode("Symmetrickey2"), 256);
        sk2Bits = await cryptoService.deriveHKDFBits(ss, salt1, enc.encode("Symmetrickey2"), 256);
        hdsBits = await cryptoService.deriveHKDFBits(ss, salt2, enc.encode("HDS"), 256);
    }
    const HDS = new Uint8Array(hdsBits);
    // Step 6: Generate Ed25519 signing key pair
    const signingPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const iv0 = cryptoService.randomBytes(12);
    const combinedprs = await cryptoService.wrapKey("jwk", signingPair.privateKey, sk0, iv0);
    const pusRawBytes = await cryptoService.exportRawPublicKey(signingPair.publicKey);
    // Step 7: Derive SK1 and wrap salt0||info
    const combinedprsHash = await crypto.subtle.digest("SHA-256", combinedprs);
    const combinedprsHashArray = new Uint8Array(combinedprsHash);
    const sk1 = await cryptoService.deriveHKDFKey(ss, combinedprsHashArray, enc.encode("Symmetrickey1"), 256);
    // Encrypt only salt0. Previously info string was appended (salt0 || info),
    // but login code uses slice(0, 32) so old enrolled devices still work.
    const iv1 = cryptoService.randomBytes(12);
    const encryptedSalt0 = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv1 }, sk1, salt0);
    const combinedsalt = new Uint8Array([
        ...iv1,
        ...new Uint8Array(encryptedSalt0),
    ]);
    // Step 8: Wrap Pus||combinedsalt with SK2
    const pusAndCombinedsalt = new Uint8Array(pusRawBytes.length + combinedsalt.length);
    pusAndCombinedsalt.set(pusRawBytes, 0);
    pusAndCombinedsalt.set(combinedsalt, pusRawBytes.length);
    const iv2 = cryptoService.randomBytes(12);
    const keyset = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv2 }, sk2, pusAndCombinedsalt);
    const keysetWithIV = new Uint8Array([...iv2, ...new Uint8Array(keyset)]);
    const keysetB64 = cryptoService.toBase64(keysetWithIV);
    // Step 9: Generate device fingerprint
    const dfp = await cryptoService.generateDeviceFingerprint(HDS, deviceInfo.bui, deviceInfo.osType);
    // Step 10: Generate Hash-Index H(I)
    const hi = await cryptoService.generateHashIndex(salt1, salt2, sk2Bits, combinedprs, peerPublicKeyJWK, ssBits, normalizedUserid, domain, dfp);
    const hiB64 = cryptoService.toBase64(hi);
    return {
        keyset: keysetB64,
        hindex: hiB64,
        uakKeyPair: uakPair,
        sk2,
        salt1,
        salt2,
        combinedprs: new Uint8Array(combinedprs),
        peerPublicKeyJWK,
        ssBits,
        sk2Bits,
        algorithmType: algorithmInfo.algorithmString,
        iv0,
        iv1,
        iv2,
    };
}
/**
 * Sign a base64-encoded challenge for ZKP.
 */
export async function signZkpChallenge(privateKey, challengeB64, domain) {
    const challengeBytes = fromBase64(challengeB64);
    const domainBytes = new TextEncoder().encode(domain);
    const mapp = new Uint8Array(challengeBytes.length + domainBytes.length);
    mapp.set(challengeBytes, 0);
    mapp.set(domainBytes, challengeBytes.length);
    const signature = await cryptoService.signChallenge(privateKey, mapp);
    const signatureB64 = cryptoService.toBase64(signature);
    const mappB64 = cryptoService.toBase64(mapp);
    return { signature: signatureB64, mapp: mappB64 };
}
