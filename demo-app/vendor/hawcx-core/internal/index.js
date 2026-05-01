/**
 * Internal SDK handlers
 *
 * These handlers are SDK-internal and should not be exposed to app developers.
 * They automatically handle steps that don't require user interaction.
 */
export { handleDeviceChallenge, handleSetupDevice, canHandleDeviceChallenge, } from "./device-handler.js";
export { pollForApproval, createApprovalPoller, } from "./approval-poller.js";
