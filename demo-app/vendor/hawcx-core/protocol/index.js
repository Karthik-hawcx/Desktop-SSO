/**
 * Hawcx Auth Protocol v2 Type Definitions
 *
 * Source of truth for wire request/response shapes.
 * Generate Swift/Kotlin/Dart types from this file.
 *
 * @version 2.0.0
 */
// ============================================================================
// Protocol Version
// ============================================================================
export const PROTOCOL_VERSION = 2;
export const SUPPORTED_ALGORITHMS = ["Ed25519"];
/**
 * Crypto versions this SDK supports for device enrollment.
 * Server picks the best mutual version (newest first).
 */
export const SUPPORTED_CRYPTO_VERSIONS = ["zkp_v1"];
/** @deprecated Use SUPPORTED_CRYPTO_VERSIONS instead */
export const SUPPORTED_SETUP_VERSION = "zkp_v1";
// ============================================================================
// Type Guards
// ============================================================================
export function isSelectMethodStep(s) {
    return s.type === "select_method";
}
export function isEnterCodeStep(s) {
    return s.type === "enter_code";
}
export function isEnterTotpStep(s) {
    return s.type === "enter_totp";
}
export function isSetupTotpStep(s) {
    return s.type === "setup_totp";
}
export function isSetupSmsStep(s) {
    return s.type === "setup_sms";
}
export function isSetupDeviceStep(s) {
    return s.type === "setup_device";
}
export function isDeviceChallengeStep(s) {
    return s.type === "device_challenge";
}
export function isRedirectStep(s) {
    return s.type === "redirect";
}
export function isAwaitApprovalStep(s) {
    return s.type === "await_approval";
}
export function isCompletedStep(s) {
    return s.type === "completed";
}
export function isErrorStep(s) {
    return s.type === "error";
}
