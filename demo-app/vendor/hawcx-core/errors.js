export var AuthErrorCategory;
(function (AuthErrorCategory) {
    AuthErrorCategory["RETRYABLE"] = "retryable";
    AuthErrorCategory["USER_ACTION"] = "user_action";
    AuthErrorCategory["FATAL"] = "fatal";
})(AuthErrorCategory || (AuthErrorCategory = {}));
// ============================================================================
// Algorithm Negotiation Error Codes
// ============================================================================
/** Device was registered with a different DH algorithm than currently negotiated */
export const ALGORITHM_MISMATCH = "ALGORITHM_MISMATCH";
/** No common algorithm between client and server */
export const ALGORITHM_NEGOTIATION_FAILED = "ALGORITHM_NEGOTIATION_FAILED";
// ============================================================================
// Device Credential Recovery
// ============================================================================
const CLEAR_DEVICE_CREDENTIALS_ALWAYS = new Set([
    "ALGORITHM_MISMATCH",
    "KEY_NOT_FOUND",
]);
const CLEAR_DEVICE_CREDENTIALS_ON_FATAL = new Set([
    "ZKP_INVALID_PROOF",
    "INVALID_SIGNATURE",
    "SIGNATURE_INVALID",
    "INVALID_CHALLENGE",
    "KEY_MISMATCH",
    "DECRYPTION_FAILED",
    "DEVICE_TRUST_KEY_MISMATCH",
    "DEVICE_TRUST_DECRYPTION_FAILED",
]);
const FATAL_ACTIONS = new Set(["abort", "restart_flow"]);
export function shouldClearDeviceCredentials(errorCode, action) {
    const normalizedCode = errorCode.toUpperCase();
    const normalizedAction = action?.toLowerCase();
    if (CLEAR_DEVICE_CREDENTIALS_ALWAYS.has(normalizedCode)) {
        return true;
    }
    if (!CLEAR_DEVICE_CREDENTIALS_ON_FATAL.has(normalizedCode)) {
        return false;
    }
    if (!normalizedAction) {
        return true;
    }
    return FATAL_ACTIONS.has(normalizedAction);
}
/**
 * Check if an error code should trigger auto-recovery (clear device + retry).
 * This enables seamless recovery when a user switches browsers and their
 * stored device credentials use a different algorithm than what the new
 * browser supports.
 */
export function shouldAutoRecoverFromError(errorCode) {
    return errorCode === ALGORITHM_MISMATCH;
}
