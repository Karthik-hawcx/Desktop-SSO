/**
 * PKCE (Proof Key for Code Exchange) utilities for OAuth 2.1
 *
 * Implements RFC 7636 S256 method:
 * - code_verifier: high-entropy cryptographic random string (43-128 chars)
 * - code_challenge: BASE64URL(SHA256(code_verifier))
 */
/**
 * Generate a cryptographically secure PKCE code_verifier.
 * Uses unreserved characters as per RFC 7636: [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
 *
 * @param length - Length of verifier (default 43, min 43, max 128)
 * @returns Base64URL-safe random string
 */
export function generatePkceVerifier(length = 43) {
    // Clamp length to valid range
    const len = Math.max(43, Math.min(128, length));
    // Generate random bytes
    const randomBytes = crypto.getRandomValues(new Uint8Array(len));
    // Convert to base64url (unreserved chars only)
    return base64UrlEncode(randomBytes).slice(0, len);
}
/**
 * Compute PKCE code_challenge from code_verifier using S256 method.
 *
 * @param verifier - The code_verifier string
 * @returns Base64URL-encoded SHA256 hash of verifier
 */
export async function computePkceChallenge(verifier) {
    // Encode verifier as bytes
    const encoder = new TextEncoder();
    const data = encoder.encode(verifier);
    // Compute SHA-256 hash
    const hashBuffer = await crypto.subtle.digest("SHA-256", data);
    // Return base64url-encoded hash
    return base64UrlEncode(new Uint8Array(hashBuffer));
}
/**
 * Generate both PKCE verifier and challenge.
 *
 * @param length - Length of verifier (default 43)
 * @returns Object with { verifier, challenge }
 */
export async function generatePkce(length = 43) {
    const verifier = generatePkceVerifier(length);
    const challenge = await computePkceChallenge(verifier);
    return { verifier, challenge };
}
/**
 * Base64URL encode (RFC 4648 Section 5).
 * - Uses URL-safe alphabet: + -> -, / -> _
 * - No padding (=) characters
 */
function base64UrlEncode(bytes) {
    // Convert bytes to base64
    let base64 = "";
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let i = 0;
    const len = bytes.length;
    while (i < len) {
        const b1 = bytes[i++] ?? 0;
        const b2 = i < len ? bytes[i++] : 0;
        const b3 = i < len ? bytes[i++] : 0;
        base64 += chars[b1 >> 2];
        base64 += chars[((b1 & 3) << 4) | (b2 >> 4)];
        base64 += chars[((b2 & 15) << 2) | (b3 >> 6)];
        base64 += chars[b3 & 63];
    }
    // Handle padding based on input length
    const padLen = len % 3;
    if (padLen === 1) {
        base64 = base64.slice(0, -2);
    }
    else if (padLen === 2) {
        base64 = base64.slice(0, -1);
    }
    // Convert to URL-safe variant (no padding)
    return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
