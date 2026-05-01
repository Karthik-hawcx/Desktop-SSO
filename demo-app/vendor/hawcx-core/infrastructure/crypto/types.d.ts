/**
 * Crypto Types
 * Type definitions for cryptographic operations
 */
/**
 * Algorithm detection result
 */
export interface AlgorithmInfo {
    /** DH algorithm name ("X25519" or "ECDH") */
    dhAlgorithm: string;
    /** DH curve name ("X25519" or "P-256") */
    dhCurve: string;
    /** Signing algorithm name ("Ed25519") */
    signAlgorithm: string;
    /** Formatted algorithm string for protocol */
    algorithmString: string;
}
/**
 * Keyset data structure for encryption
 */
export interface KeysetData {
    r2: Uint8Array;
    publicKey: Uint8Array;
    aHash: Uint8Array;
}
/**
 * Encrypted keyset result
 */
export interface EncryptedKeyset {
    keysetB64: string;
    hindex: string;
}
/**
 * Device information
 */
export interface DeviceInfo {
    /** Browser User Information (user agent) */
    bui: string;
    /** Operating system type */
    osType: string;
}
