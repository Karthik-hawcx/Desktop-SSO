/**
 * Hawcx Client - Protocol v2 Implementation
 *
 * Simple state machine:
 *   idle → loading → step | completed | error
 *
 * SDK-internal steps (device_challenge) are handled automatically
 * and never exposed to the application.
 *
 * await_approval steps ARE exposed to the UI (for QR code display)
 * but polling is handled in the background automatically.
 */
import { CryptoStorage } from "./crypto/crypto-storage.js";
import { generatePkce } from "./crypto/pkce.js";
import { detectAlgorithm, fromBase64 } from "./crypto/zkp.js";
import { AuthErrorCategory, shouldClearDeviceCredentials } from "./errors.js";
import { HttpClient } from "./http.js";
import { SUPPORTED_CRYPTO_VERSIONS } from "./protocol/index.js";
import { NativeWebCryptoService } from "./infrastructure/crypto/native-web-crypto-service.js";
import { handleDeviceChallenge, handleSetupDevice, pollForApproval, } from "./internal/index.js";
import { isCompletedStep, isErrorStep } from "./protocol/index.js";
import { noopLogger } from "./types.js";
// ============================================================================
// Constants
// ============================================================================
const DEFAULT_API_BASE = "https://api.hawcx.com/v1";
// ============================================================================
// Client Implementation
// ============================================================================
class HawcxAuthImpl {
    http;
    logger;
    configId;
    cryptoStorage;
    state = { status: "idle" };
    session;
    currentIdentifier;
    stateListeners = new Set();
    completionListeners = new Set();
    // For cancelling ongoing polls
    pollAbortController = null;
    // Monotonic counter to detect stale responses from concurrent send() calls
    requestSeq = 0;
    // PKCE: Store verifier locally at flow start, use at completion
    pkceVerifier = null;
    // Device challenge fallback: track start context for replay
    currentFlowType = "signin";
    lastStartDevice;
    deviceChallengeRetried = false;
    notice;
    constructor(config) {
        this.configId = config.configId;
        this.logger = config.logger ?? noopLogger;
        // Phase A.3 — accept an injected cryptoStorage so the demo can wire
        // RemoteCryptoStorage / AgentCryptoStorage. Falls back to the
        // original IndexedDB-backed CryptoStorage when not provided.
        this.cryptoStorage = config && config.cryptoStorage
            ? config.cryptoStorage
            : new CryptoStorage();
        this.http = new HttpClient({
            apiBase: config.apiBase ?? DEFAULT_API_BASE,
            configId: config.configId,
            logger: config.logger,
            timeout: config.timeout,
            fetch: config.fetch,
        });
    }
    // ==========================================================================
    // Primary Method
    // ==========================================================================
    async send(action) {
        // Cancel any ongoing poll
        this.cancelPoll();
        // Track identifier for device challenges
        if (action.type === "start") {
            this.currentIdentifier = action.identifier;
        }
        const seq = ++this.requestSeq;
        this.setState({ status: "loading", session: this.session });
        const result = await this.http.sendAction(action, this.session);
        // Stale response — another send() was called while we awaited
        if (seq !== this.requestSeq) {
            return this.state;
        }
        if (result.isErr()) {
            if (result.error.details?.clearSession) {
                this.session = undefined;
            }
            return this.setState({
                status: "error",
                session: this.session,
                error: result.error,
            });
        }
        return this.handleResponse(result.value);
    }
    // ==========================================================================
    // Convenience Methods
    // ==========================================================================
    async start(identifier, flowType = "signin", device) {
        // Store start context for device challenge fallback replay
        this.currentFlowType = flowType;
        this.lastStartDevice = device;
        this.deviceChallengeRetried = false;
        // Generate PKCE at flow start - verifier stays local, challenge goes to server
        let pkce;
        try {
            pkce = await generatePkce();
        }
        catch (error) {
            this.logger.error?.("[Client] PKCE generation failed", { error });
            return this.setState({
                status: "error",
                session: this.session,
                error: {
                    code: "pkce_failed",
                    message: "Secure context required. Ensure the page is served over HTTPS.",
                    category: AuthErrorCategory.FATAL,
                },
            });
        }
        this.pkceVerifier = pkce.verifier;
        this.logger.debug?.("[Client] Generated PKCE", {
            challengeLength: pkce.challenge.length,
        });
        // For signin flows, try to load stored device credentials
        let deviceCredentials;
        this.logger.debug?.("[Client] Starting flow", { flowType, identifier });
        if (flowType === "signin") {
            deviceCredentials = await this.loadDeviceCredentials(identifier);
            this.logger.debug?.("[Client] Device credentials loaded", {
                found: !!deviceCredentials,
            });
        }
        return this.send({
            type: "start",
            flowType,
            identifier,
            device,
            deviceCredentials,
            codeChallenge: pkce.challenge,
            cryptoVersions: [...SUPPORTED_CRYPTO_VERSIONS],
        });
    }
    /**
     * Load device credentials from storage for automatic device trust.
     * Returns undefined if no credentials found or if loading fails.
     */
    async loadDeviceCredentials(identifier) {
        try {
            await this.cryptoStorage.init();
            // Phase A.3.1 — when the storage exposes loadCachedCredentials,
            // the agent already cached the IDP-replay tuple at setup time.
            // Skip the deriveSharedSecret / deriveHKDFBits chain entirely.
            if (
                this.cryptoStorage.isRemote &&
                typeof this.cryptoStorage.loadCachedCredentials === "function"
            ) {
                const cached = await this.cryptoStorage.loadCachedCredentials(identifier);
                if (cached) {
                    return {
                        keyset: cached.keyset,
                        hindex: cached.hindex,
                        sk2: cached.sk2,
                    };
                }
                // Fall through to the legacy A.3 derive-on-demand path if no
                // cached tuple (e.g. record was created before A.3.1 toggle).
            }
            const recordKey = `${identifier}+${this.configId}`;
            const uakKey = `${recordKey}:uak`;
            this.logger.debug?.("[Client] Looking up device credentials", {
                recordKey,
                uakKey,
            });
            const record = await this.cryptoStorage.getDeviceRecord(recordKey);
            const uakPair = await this.cryptoStorage.getUakKeyPair(uakKey);
            this.logger.debug?.("[Client] Device lookup result", {
                hasRecord: !!record,
                hasUakPair: !!uakPair,
                hasPrivateKey: !!uakPair?.privateKey,
            });
            if (!record && !uakPair) {
                this.logger.debug?.("[Client] No device credentials found", {
                    identifier,
                });
                return undefined;
            }
            if (!record) {
                this.logger.warn?.("[Client] UAK keypair found but device record missing", { identifier });
                return undefined;
            }
            if (!uakPair) {
                this.logger.warn?.("[Client] Device record found but UAK keypair missing", { identifier });
                return undefined;
            }
            // Phase A.3: when storage is remote, the UAK private key lives in
            // the agent and `uakPair` is a placeholder handle, not a CryptoKey.
            // The agent-backed derive path below replaces deriveSharedSecret.
            const isRemote = !!this.cryptoStorage.isRemote;
            if (!isRemote && !uakPair.privateKey) {
                this.logger.warn?.("[Client] UAK keypair has null privateKey", {
                    identifier,
                });
                return undefined;
            }
            // Check expiry
            if (record.expiresAt && record.expiresAt < Date.now()) {
                this.logger.debug?.("[Client] Device credentials expired", {
                    identifier,
                    expiresAt: record.expiresAt,
                });
                return undefined;
            }
            // Proactive algorithm mismatch detection — clear stale credentials
            // if the browser now supports a different algorithm than what was stored
            try {
                const currentAlgo = await detectAlgorithm();
                if (record.algorithmType !== currentAlgo.algorithmString) {
                    this.logger.warn?.("[Client] Algorithm mismatch — clearing stale credentials", {
                        identifier,
                        stored: record.algorithmType,
                        current: currentAlgo.algorithmString,
                    });
                    await this.cryptoStorage.clearAllForIdentifier(identifier, this.configId);
                    return undefined;
                }
            }
            catch (algoError) {
                this.logger.debug?.("[Client] Algorithm detection failed, falling through", { error: algoError });
            }
            this.logger.debug?.("[Client] Loaded device credentials", {
                identifier,
                algorithmType: record.algorithmType,
            });
            const cryptoService = new NativeWebCryptoService();
            const peerPublicKey = await crypto.subtle.importKey("jwk", record.peerPublicKeyJWK, resolveDhImportParams(record.algorithmType), true, []);
            const salt1 = fromBase64(record.salt1);
            let sk2Bits;
            if (isRemote) {
                // Get ss_bits from the agent (Hello fires on cache miss),
                // then derive sk2Bits locally with the stored salt1.
                const dummySalt = new Uint8Array(32);
                const derived = await this.cryptoStorage.deriveSk0Sk2(uakKey, record.peerPublicKeyJWK, dummySalt, dummySalt);
                const ssKey = await crypto.subtle.importKey("raw", derived.ss_bits, { name: "HKDF" }, false, ["deriveBits"]);
                sk2Bits = await crypto.subtle.deriveBits(
                    { name: "HKDF", hash: "SHA-256", salt: salt1, info: new TextEncoder().encode("Symmetrickey2") },
                    ssKey,
                    256
                );
            } else {
                const ss = await cryptoService.deriveSharedSecret(uakPair.privateKey, peerPublicKey);
                sk2Bits = await cryptoService.deriveHKDFBits(ss, salt1, new TextEncoder().encode("Symmetrickey2"), 256);
            }
            const sk2 = cryptoService.toBase64(new Uint8Array(sk2Bits));
            return {
                keyset: record.keyset,
                hindex: record.hindex,
                sk2,
            };
        }
        catch (error) {
            this.logger.warn?.("[Client] Failed to load device credentials", {
                identifier,
                error,
            });
            return undefined;
        }
    }
    async selectMethod(methodName) {
        if (!methodName) {
            this.logger.error?.("[Client] selectMethod called with empty methodName");
            throw new Error("selectMethod requires a methodName");
        }
        return this.send({ type: "select_method", methodName });
    }
    async submitCode(code) {
        return this.send({ type: "submit_code", code });
    }
    async submitTotp(code) {
        return this.send({ type: "submit_totp", code });
    }
    async submitPhone(phone) {
        return this.send({ type: "submit_phone", phone });
    }
    async resend() {
        return this.send({ type: "resend" });
    }
    async cancel() {
        return this.send({ type: "cancel" });
    }
    // ==========================================================================
    // State Access
    // ==========================================================================
    getState() {
        return this.state;
    }
    getCompletion() {
        if (this.state.status === "completed") {
            return {
                authCode: this.state.authCode,
                expiresAt: this.state.expiresAt,
                codeVerifier: this.pkceVerifier ?? undefined,
            };
        }
        return null;
    }
    getSessionId() {
        return this.session;
    }
    getConfigId() {
        return this.configId;
    }
    // ==========================================================================
    // Lifecycle
    // ==========================================================================
    reset() {
        this.cancelPoll();
        this.session = undefined;
        this.currentIdentifier = undefined;
        this.pkceVerifier = null;
        this.requestSeq = 0;
        this.deviceChallengeRetried = false;
        this.notice = undefined;
        this.setState({ status: "idle" });
    }
    signOut() {
        this.reset();
        this.notifyCompletionListeners(null);
    }
    // ==========================================================================
    // Subscriptions
    // ==========================================================================
    onStateChange(listener) {
        this.stateListeners.add(listener);
        return () => this.stateListeners.delete(listener);
    }
    onCompletion(listener) {
        this.completionListeners.add(listener);
        return () => this.completionListeners.delete(listener);
    }
    // ==========================================================================
    // Device Credentials
    // ==========================================================================
    async hasDeviceCredentials(identifier) {
        try {
            await this.cryptoStorage.init();
            const recordKey = `${identifier}+${this.configId}`;
            const uakKey = `${recordKey}:uak`;
            const record = await this.cryptoStorage.getDeviceRecord(recordKey);
            const keyPair = await this.cryptoStorage.getUakKeyPair(uakKey);
            return record !== null && keyPair !== null;
        }
        catch {
            return false;
        }
    }
    // ==========================================================================
    // Response Handling
    // ==========================================================================
    async handleResponse(response) {
        this.session = response.session;
        const authStep = response.step;
        // Handle SDK-internal steps automatically
        if (authStep.type === "setup_device") {
            return await this.handleSetupDeviceStep(authStep);
        }
        if (authStep.type === "device_challenge") {
            return await this.handleDeviceChallengeStep(authStep);
        }
        // await_approval is shown to users but polling starts in background
        if (authStep.type === "await_approval") {
            this.setState({
                status: "step",
                session: this.session,
                step: authStep,
            });
            this.startBackgroundPolling(authStep);
            return this.state;
        }
        // Handle terminal states
        if (isCompletedStep(authStep)) {
            return this.handleCompletedStep(authStep);
        }
        if (isErrorStep(authStep)) {
            return await this.handleErrorStep(authStep);
        }
        // User-facing step
        return this.setState({
            status: "step",
            session: this.session,
            step: authStep,
        });
    }
    // ==========================================================================
    // SDK-Internal Step Handlers
    // ==========================================================================
    async handleDeviceChallengeStep(challenge) {
        if (!this.currentIdentifier) {
            return this.setState({
                status: "error",
                session: this.session,
                error: {
                    code: "internal_error",
                    message: "No identifier set for device challenge",
                    category: AuthErrorCategory.FATAL,
                },
            });
        }
        this.logger.debug?.("[Client] Handling device challenge", {
            keyId: challenge.keyId,
        });
        const result = await handleDeviceChallenge(challenge, {
            configId: this.configId,
            userIdentifier: this.currentIdentifier,
            cryptoStorage: this.cryptoStorage,
        });
        if (result.success) {
            return this.send(result.action);
        }
        // Graceful fallback: device trust is an optimization, not a gate.
        // If challenge fails and we haven't retried yet, clear stale credentials
        // and replay the start flow (which will proceed without device trust).
        if (!this.deviceChallengeRetried && this.currentIdentifier) {
            this.deviceChallengeRetried = true;
            this.logger.warn?.("[Client] Device challenge failed, falling back to standard auth", { error: result.error.code });
            try {
                await this.cryptoStorage.clearAllForIdentifier(this.currentIdentifier, this.configId);
            }
            catch (clearError) {
                this.logger.warn?.("[Client] Failed to clear device credentials during fallback", { error: clearError });
            }
            this.notice = {
                code: "device_trust_reset",
                message: "Your device credentials were refreshed. " +
                    "Please verify your identity to re-establish device trust.",
            };
            this.session = undefined;
            return this.start(this.currentIdentifier, this.currentFlowType, this.lastStartDevice);
        }
        const errorResult = result;
        return await this.handleErrorStep(errorResult.error);
    }
    async handleSetupDeviceStep(setup) {
        if (!this.currentIdentifier) {
            return this.setState({
                status: "error",
                session: this.session,
                error: {
                    code: "internal_error",
                    message: "No identifier set for device setup",
                    category: AuthErrorCategory.FATAL,
                },
            });
        }
        this.logger.debug?.("[Client] Handling device setup", {
            domain: setup.domain,
            algorithm: setup.algorithm,
        });
        const result = await handleSetupDevice(setup, {
            configId: this.configId,
            userIdentifier: this.currentIdentifier,
            cryptoStorage: this.cryptoStorage,
        });
        if (result.success) {
            return this.send(result.action);
        }
        const errorResult = result;
        return await this.handleErrorStep(errorResult.error);
    }
    startBackgroundPolling(step) {
        this.logger.debug?.("[Client] Starting background polling", {
            expiresAt: step.expiresAt,
            pollInterval: step.pollInterval,
        });
        this.pollAbortController = new AbortController();
        const seq = this.requestSeq;
        pollForApproval(step, {
            sendPoll: async (signal) => {
                const pollResult = await this.http.sendAction({ type: "poll" }, this.session, signal);
                if (pollResult.isErr()) {
                    throw new Error(pollResult.error.message);
                }
                return pollResult.value;
            },
            onComplete: () => { },
            onError: (error) => {
                this.logger.error?.("[Client] Poll error", { error: error.message });
            },
            signal: this.pollAbortController.signal,
        }).then(async (result) => {
            this.pollAbortController = null;
            // Stale poll — a new send() was called while we were polling
            if (seq !== this.requestSeq) {
                return;
            }
            if (result.reason === "cancelled") {
                return;
            }
            if (result.reason === "error" || !result.response) {
                this.setState({
                    status: "error",
                    session: this.session,
                    error: {
                        code: "poll_failed",
                        message: result.error?.message ?? "Polling failed",
                        category: AuthErrorCategory.RETRYABLE,
                    },
                });
                return;
            }
            await this.handleResponse(result.response);
        });
    }
    // ==========================================================================
    // Terminal Step Handlers
    // ==========================================================================
    handleCompletedStep(step) {
        this.deviceChallengeRetried = false;
        this.notice = undefined;
        const newState = this.setState({
            status: "completed",
            session: this.session,
            authCode: step.authCode,
            expiresAt: step.expiresAt,
        });
        this.notifyCompletionListeners({
            authCode: step.authCode,
            expiresAt: step.expiresAt,
            codeVerifier: this.pkceVerifier ?? undefined,
        });
        return newState;
    }
    async handleErrorStep(step) {
        await this.maybeClearDeviceCredentials(step);
        const previousStep = step.retryable && this.state.status === "step"
            ? this.state.step
            : undefined;
        return this.setState({
            status: "error",
            session: this.session,
            error: {
                code: step.code,
                message: step.message,
                category: step.retryable
                    ? AuthErrorCategory.RETRYABLE
                    : AuthErrorCategory.FATAL,
                details: step.details,
            },
            previousStep,
        });
    }
    async maybeClearDeviceCredentials(step) {
        if (!this.currentIdentifier)
            return;
        const action = typeof step.action === "string" ? step.action : undefined;
        if (!shouldClearDeviceCredentials(step.code, action))
            return;
        try {
            await this.cryptoStorage.clearAllForIdentifier(this.currentIdentifier, this.configId);
            this.logger.warn?.("[Client] Cleared device credentials", {
                code: step.code,
                action,
            });
        }
        catch (error) {
            this.logger.warn?.("[Client] Failed to clear device credentials", {
                error,
            });
        }
    }
    // ==========================================================================
    // Internal Helpers
    // ==========================================================================
    setState(newState) {
        // Attach pending notice to states that the user will see
        if (this.notice &&
            (newState.status === "step" || newState.status === "loading") &&
            "session" in newState) {
            newState.notice = this.notice;
        }
        this.state = newState;
        this.notifyStateListeners(newState);
        return newState;
    }
    notifyStateListeners(state) {
        for (const listener of this.stateListeners) {
            try {
                listener(state);
            }
            catch (e) {
                this.logger.error?.("[Client] State listener error", { error: e });
            }
        }
    }
    notifyCompletionListeners(result) {
        for (const listener of this.completionListeners) {
            try {
                listener(result);
            }
            catch (e) {
                this.logger.error?.("[Client] Completion listener error", { error: e });
            }
        }
    }
    cancelPoll() {
        if (this.pollAbortController) {
            this.pollAbortController.abort();
            this.pollAbortController = null;
        }
    }
}
function resolveDhImportParams(algorithmType) {
    const normalized = algorithmType.toLowerCase();
    if (normalized.includes("x25519")) {
        return { name: "X25519" };
    }
    return { name: "ECDH", namedCurve: "P-256" };
}
// ============================================================================
// Factory
// ============================================================================
export function createHawcxAuth(config) {
    return new HawcxAuthImpl(config);
}
