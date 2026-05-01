/**
 * @hawcx/core - Hawcx Auth SDK
 *
 * Protocol v2 implementation for passwordless authentication.
 */
// ============================================================================
// Client
// ============================================================================
export { createHawcxAuth } from "./client.js";
export { noopLogger, consoleLogger, 
// AuthState helpers
isIdle, isLoading, isAuthStep, isCompleted, isError, getStepType, getMethods, getAuthError, } from "./types.js";
// ============================================================================
// Protocol v2 Types
// ============================================================================
export { PROTOCOL_VERSION, 
// Step type guards
isSelectMethodStep, isEnterCodeStep, isEnterTotpStep, isSetupTotpStep, isSetupSmsStep, isDeviceChallengeStep, isRedirectStep, isAwaitApprovalStep, isCompletedStep, isErrorStep, } from "./types.js";
export { AuthErrorCategory } from "./errors.js";
// ============================================================================
// Crypto (public utilities only)
// ============================================================================
export { getDeviceInfo } from "./crypto/zkp.js";
