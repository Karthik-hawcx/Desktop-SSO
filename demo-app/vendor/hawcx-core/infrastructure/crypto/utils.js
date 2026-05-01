/**
 * Crypto Utilities
 * Helper functions for crypto operations
 *
 * Ported from hawcx-wasm/core/crypto/utils.js
 */
/**
 * Get device information (BUI and OS type)
 */
export function getDeviceInfo() {
    const bui = typeof navigator !== "undefined" ? navigator.userAgent : "unknown";
    // Try navigator.userAgentData.platform first, fallback to navigator.platform
    let osType = "unknown";
    if (typeof navigator !== "undefined") {
        // @ts-expect-error - userAgentData is not in all TypeScript definitions
        if (navigator.userAgentData?.platform) {
            // @ts-expect-error - userAgentData is not in all TypeScript definitions
            osType = navigator.userAgentData.platform;
        }
        else if (navigator.platform) {
            osType = navigator.platform;
        }
    }
    return { bui, osType };
}
/**
 * Format algorithm string for info field
 */
export function formatAlgorithmString(dhAlgorithm, dhCurve, signAlgorithm) {
    // For X25519, use lowercase format
    if (dhAlgorithm === "X25519" && dhCurve === "X25519") {
        return "x25519+ed25519";
    }
    // For ECDH P-256, use formatted string
    if (dhAlgorithm === "ECDH" && dhCurve === "P-256") {
        return "ECDH P-256+Ed25519";
    }
    // Fallback: construct from components
    return `${dhAlgorithm} ${dhCurve}+${signAlgorithm}`;
}
/**
 * Build info string for wrapping
 * Format: useragent + os + algorithm + version (no separator)
 */
export function buildInfoString(useragent, os, algorithm, version) {
    return useragent + os + algorithm + version;
}
