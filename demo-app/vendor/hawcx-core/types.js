/**
 * Hawcx SDK Types
 *
 * Defines client-side state types and re-exports protocol types.
 */
export { AuthErrorCategory } from "./errors.js";
// ============================================================================
// Re-export Protocol v2 Types
// ============================================================================
export { PROTOCOL_VERSION, 
// Type guards
isSelectMethodStep, isEnterCodeStep, isEnterTotpStep, isSetupTotpStep, isSetupSmsStep, isDeviceChallengeStep, isRedirectStep, isAwaitApprovalStep, isCompletedStep, isErrorStep, } from "./protocol/index.js";
// ============================================================================
// AuthState Helpers
// ============================================================================
/** Check if state is idle */
export function isIdle(state) {
    return state.status === "idle";
}
/** Check if state is loading */
export function isLoading(state) {
    return state.status === "loading";
}
/** Check if state has an active step (user action needed) */
export function isAuthStep(state) {
    return state.status === "step";
}
/** Check if state is completed (auth successful) */
export function isCompleted(state) {
    return state.status === "completed";
}
/** Check if state is error */
export function isError(state) {
    return state.status === "error";
}
/** Get step type from state, or null if not in step state */
export function getStepType(state) {
    return state.status === "step" ? state.step.type : null;
}
/** Get methods from state (for method selection), or empty array */
export function getMethods(state) {
    if (state.status === "step" && state.step.type === "select_method") {
        return state.step.methods;
    }
    return [];
}
/** Get error from state, or null if not in error state */
export function getAuthError(state) {
    return state.status === "error" ? state.error : null;
}
export const noopLogger = {};
export const consoleLogger = {
    debug: (message, data) => {
        if (typeof console !== "undefined" && console.debug) {
            console.debug(message, data);
        }
    },
    info: (message, data) => {
        if (typeof console !== "undefined" && console.info) {
            console.info(message, data);
        }
    },
    warn: (message, data) => {
        if (typeof console !== "undefined" && console.warn) {
            console.warn(message, data);
        }
    },
    error: (message, data) => {
        if (typeof console !== "undefined" && console.error) {
            console.error(message, data);
        }
    },
};
