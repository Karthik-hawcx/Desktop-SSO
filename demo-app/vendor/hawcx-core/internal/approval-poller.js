/**
 * Approval Poller
 *
 * SDK-internal handler for await_approval steps.
 * Automatically polls for approval status until completion, error, or timeout.
 *
 * Features:
 * - Respects pollInterval from the server
 * - Stops polling when expiresAt is reached
 * - Supports cancellation via AbortController
 */
/**
 * Poll for approval status until completion, expiration, or cancellation.
 *
 * @param step - The await_approval step from the server
 * @param config - Polling configuration
 * @returns Result of the polling operation
 */
export async function pollForApproval(step, config) {
    const expiresAt = new Date(step.expiresAt).getTime();
    const pollIntervalMs = step.pollInterval * 1000;
    // Check if already expired
    if (Date.now() >= expiresAt) {
        const expiredResponse = buildExpiredResponse();
        config.onComplete(expiredResponse);
        return {
            completed: false,
            response: expiredResponse,
            reason: "expired",
        };
    }
    // Polling loop
    while (true) {
        if (config.signal?.aborted) {
            return {
                completed: false,
                reason: "cancelled",
            };
        }
        if (Date.now() >= expiresAt) {
            const expiredResponse = buildExpiredResponse();
            config.onComplete(expiredResponse);
            return {
                completed: false,
                response: expiredResponse,
                reason: "expired",
            };
        }
        try {
            const response = await config.sendPoll(config.signal);
            if (isTerminalStep(response.step)) {
                config.onComplete(response);
                return {
                    completed: response.step.type === "completed",
                    response,
                    reason: "completed",
                };
            }
            await sleep(pollIntervalMs, config.signal);
        }
        catch (error) {
            if (error instanceof Error && error.name === "AbortError") {
                return {
                    completed: false,
                    reason: "cancelled",
                };
            }
            config.onError(error instanceof Error ? error : new Error(String(error)));
            return {
                completed: false,
                error: error instanceof Error ? error : new Error(String(error)),
                reason: "error",
            };
        }
    }
}
/**
 * Create an AbortController-based poller that can be cancelled.
 */
export function createApprovalPoller(step, sendPoll) {
    const abortController = new AbortController();
    let resultPromise = null;
    return {
        start: () => {
            if (resultPromise) {
                return resultPromise;
            }
            resultPromise = new Promise((resolve) => {
                pollForApproval(step, {
                    sendPoll,
                    onComplete: () => { },
                    onError: () => { },
                    signal: abortController.signal,
                }).then(resolve);
            });
            return resultPromise;
        },
        cancel: () => {
            abortController.abort();
        },
    };
}
// ============================================================================
// Helpers
// ============================================================================
function isTerminalStep(step) {
    return step.type !== "await_approval";
}
function buildExpiredResponse() {
    return {
        protocolVersion: 2,
        session: "",
        step: {
            type: "error",
            code: "session_expired",
            action: "restart_flow",
            message: "Approval request expired",
            retryable: false,
        },
        meta: {
            traceId: "local-timeout",
            expiresAt: new Date().toISOString(),
        },
    };
}
function sleep(ms, signal) {
    return new Promise((resolve, reject) => {
        if (signal?.aborted) {
            reject(new DOMException("Aborted", "AbortError"));
            return;
        }
        const timeout = setTimeout(resolve, ms);
        signal?.addEventListener("abort", () => {
            clearTimeout(timeout);
            reject(new DOMException("Aborted", "AbortError"));
        }, { once: true });
    });
}
