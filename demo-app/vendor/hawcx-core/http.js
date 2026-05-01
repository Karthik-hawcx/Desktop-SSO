/**
 * HTTP Client for Hawcx Auth Protocol v2
 *
 * Single endpoint: POST /auth
 * All actions go through sendAction().
 */
import ky, { HTTPError } from "ky";
import { err, ok } from "neverthrow";
// Phase A.2 vendor patch: upstream did `import sdkPackage from "../package.json"`
// which works in Node but not in browsers (no `with { type: "json" }` attribute,
// and we didn't vendor the package.json). Only `name` and `version` are read
// (both feed outgoing request headers for telemetry), so a tiny inline constant
// is functionally equivalent.
const sdkPackage = { name: "@hawcx/core", version: "2.4.1" };
import { AuthErrorCategory } from "./errors.js";
import { PROTOCOL_VERSION, } from "./protocol/index.js";
import { noopLogger } from "./types.js";
/**
 * Detect operating system using modern APIs with fallback.
 *
 * Uses User-Agent Client Hints API (navigator.userAgentData) when available,
 * falls back to userAgent string parsing for broader compatibility.
 */
function detectOS() {
    if (typeof navigator === "undefined")
        return "unknown";
    // Modern: User-Agent Client Hints API (Chromium-based browsers)
    const userAgentData = navigator.userAgentData;
    if (userAgentData?.platform) {
        const platform = userAgentData.platform.toLowerCase();
        if (platform === "windows")
            return "Windows";
        if (platform === "macos")
            return "macOS";
        if (platform === "ios")
            return "iOS";
        if (platform === "android")
            return "Android";
        if (platform === "chromeos" || platform === "chrome os")
            return "ChromeOS";
        if (platform === "linux")
            return "Linux";
        if (platform && platform !== "unknown")
            return platform;
    }
    // Fallback: Parse userAgent string (all browsers)
    const ua = navigator.userAgent;
    if (!ua)
        return "unknown";
    if (/iPhone|iPad|iPod/.test(ua))
        return "iOS";
    if (/Android/.test(ua))
        return "Android";
    if (/CrOS/.test(ua))
        return "ChromeOS";
    if (/Mac OS X|Macintosh/.test(ua))
        return "macOS";
    if (/Windows/.test(ua))
        return "Windows";
    if (/Linux/.test(ua))
        return "Linux";
    return "unknown";
}
/**
 * HTTP client for Protocol v2.
 * Handles retries, timeouts, and error mapping.
 */
export class HttpClient {
    config;
    api;
    logger;
    constructor(config) {
        this.config = config;
        this.logger = config.logger ?? noopLogger;
        const apiBase = config.apiBase;
        if (!apiBase.startsWith("https://") &&
            !apiBase.startsWith("http://localhost") &&
            !apiBase.startsWith("http://127.0.0.1")) {
            throw new Error("apiBase must use HTTPS unless targeting localhost.");
        }
        this.api = ky.create({
            prefixUrl: apiBase,
            timeout: config.timeout ?? 10000,
            retry: {
                limit: 0,
                methods: ["post"],
                statusCodes: [408, 429, 500, 502, 503, 504],
            },
            fetch: config.fetch,
            headers: {
                "content-type": "application/json",
                accept: "application/json",
                "x-config-id": config.configId,
                "x-os": detectOS(),
                "x-hawcx-sdk": sdkPackage.name,
                "x-hawcx-sdk-version": sdkPackage.version,
                "x-hawcx-platform": "web",
                "x-hawcx-protocol-version": String(PROTOCOL_VERSION),
            },
            hooks: {
                beforeRequest: [
                    (request) => {
                        this.logger.debug?.("[HTTP] Request", {
                            url: request.url,
                            method: request.method,
                        });
                    },
                ],
                afterResponse: [
                    (_request, _options, response) => {
                        this.logger.debug?.("[HTTP] Response", {
                            status: response.status,
                            ok: response.ok,
                        });
                        return response;
                    },
                ],
            },
        });
    }
    /**
     * Send a Protocol v2 action to the /auth endpoint.
     */
    async sendAction(action, session, signal) {
        const request = {
            protocolVersion: PROTOCOL_VERSION,
            session,
            action: this.transformAction(action),
        };
        this.logger.debug?.("[HTTP] Sending action", {
            type: action.type,
            hasDeviceCredentials: action.type === "start"
                ? !!action.deviceCredentials
                : undefined,
        });
        try {
            const response = await this.api
                .post("auth", { json: request, signal })
                .json();
            if (response.protocolVersion !== PROTOCOL_VERSION) {
                return err({
                    code: "protocol_mismatch",
                    message: `Server requires protocol v${response.protocolVersion}, but this SDK supports v${PROTOCOL_VERSION}. Please update the SDK.`,
                    category: AuthErrorCategory.FATAL,
                });
            }
            return ok(this.transformResponse(response));
        }
        catch (error) {
            if (error instanceof DOMException && error.name === "AbortError") {
                return err({
                    code: "request_aborted",
                    message: "Request was cancelled.",
                    category: AuthErrorCategory.RETRYABLE,
                });
            }
            if (error instanceof HTTPError) {
                const status = error.response.status;
                try {
                    const payload = (await error.response.json());
                    return err(this.mapHttpError(status, payload));
                }
                catch {
                    return err(this.mapHttpError(status, undefined));
                }
            }
            return err(this.mapNetworkError(error));
        }
    }
    // ==========================================================================
    // Protocol Transformation
    // ==========================================================================
    /**
     * Transform SDK-friendly action field names to wire protocol names.
     * Keeps the developer API clean while matching backend expectations.
     */
    transformAction(action) {
        if (action.type === "select_method") {
            const { methodName, ...rest } = action;
            return { ...rest, methodId: methodName };
        }
        return action;
    }
    /**
     * Transform wire protocol response to SDK-friendly format.
     * Maps method.id -> method.name for cleaner developer API.
     */
    transformResponse(response) {
        if (response.step?.type === "select_method") {
            const step = response.step;
            const methods = step.methods;
            if (Array.isArray(methods)) {
                return {
                    ...response,
                    step: {
                        ...step,
                        methods: methods.map((m) => ({
                            ...m,
                            name: m.id ?? m.name,
                        })),
                    },
                };
            }
        }
        return response;
    }
    // ==========================================================================
    // Error Mapping
    // ==========================================================================
    mapNetworkError(error) {
        if (error instanceof Error && error.name === "TimeoutError") {
            return {
                code: "timeout",
                message: "Request timed out. Please try again.",
                category: AuthErrorCategory.RETRYABLE,
            };
        }
        if (typeof navigator !== "undefined" && navigator.onLine === false) {
            return {
                code: "offline",
                message: "Network unavailable. Please check your internet connection.",
                category: AuthErrorCategory.RETRYABLE,
            };
        }
        if (error instanceof Error) {
            const message = error.message.toLowerCase();
            if (message.includes("network") ||
                message.includes("fetch") ||
                message.includes("failed")) {
                return {
                    code: "network_error",
                    message: "Network error. Please check your connection.",
                    category: AuthErrorCategory.RETRYABLE,
                };
            }
        }
        return {
            code: "unknown_error",
            message: error instanceof Error ? error.message : "An unknown error occurred.",
            category: AuthErrorCategory.FATAL,
        };
    }
    mapHttpError(status, body) {
        const extracted = this.extractErrorDetails(body);
        if (status === 429) {
            return {
                code: extracted.code ?? "rate_limited",
                message: extracted.message ??
                    "Too many requests. Please wait a moment and try again.",
                category: AuthErrorCategory.RETRYABLE,
                details: { status, ...extracted.details },
            };
        }
        if (status === 401) {
            return {
                code: extracted.code ?? "session_expired",
                message: extracted.message ?? "Session expired. Please restart.",
                category: AuthErrorCategory.FATAL,
                details: { status, clearSession: true, ...extracted.details },
            };
        }
        if (status >= 500) {
            return {
                code: extracted.code ?? `http_${status}`,
                message: extracted.message ?? "Server error. Please try again.",
                category: AuthErrorCategory.RETRYABLE,
                details: { status, ...extracted.details },
            };
        }
        return {
            code: extracted.code ?? `http_${status}`,
            message: extracted.message ?? "Request failed.",
            category: AuthErrorCategory.USER_ACTION,
            details: { status, ...extracted.details },
        };
    }
    extractErrorDetails(body) {
        if (!body || typeof body !== "object")
            return {};
        const record = body;
        // Extract from Protocol v2 error step
        const step = record.step;
        if (step?.type === "error") {
            return {
                code: step.code,
                message: step.message,
                details: {
                    retryable: step.retryable,
                    attemptsRemaining: step.attemptsRemaining,
                    retryAt: step.retryAt,
                },
            };
        }
        // Fallback to common error formats
        const errorObj = record.error && typeof record.error === "object"
            ? record.error
            : undefined;
        const code = errorObj?.code ??
            record.error_code ??
            record.code;
        const message = errorObj?.message ??
            record.error_message ??
            record.message;
        return { code, message };
    }
}
