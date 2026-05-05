# Hawcx Desktop Agent — Proof of Concept Specification

**Author:** Selva Kumaraswamy, CTO
**Audience:** Claude Code (autonomous coding agent)
**Owner:** SK / Hawcx Engineering
**Target ship date:** 2 days from kickoff
**Repository name:** `hawcx-desktop-agent-poc`

---

## 1. Purpose and Scope

### 1.1 The single claim this POC proves

> A user clicks "Sign in with Hawcx" on a web app running in Chrome on Windows. A Windows Hello biometric prompt appears within 1 second. After the user authenticates with fingerprint, face, or PIN, they are signed in to the web app — without typing a password, without a browser-mediated WebAuthn ceremony, and without any change to the web app's backend integration with Hawcx.

That is the entire scope. Anything not required to demonstrate this claim is **out of scope**.

### 1.2 Why this POC exists

Hawcx ships GA SDKs for Web, iOS, Android, React, and an OAuth client. The mobile SDKs already use device biometrics (Face ID, Touch ID, Android BiometricPrompt) as a presence gate in front of Hawcx's Zero Knowledge Authentication (ZKA) protocol. **There is currently no equivalent for desktop browsers** — desktop users fall back to email OTP for device verification, which is slower and lower-trust than the mobile experience.

This POC introduces a **native desktop agent** that fills that gap. It runs in the system tray, listens on localhost, triggers Windows Hello when the Web SDK requests authentication, and signs the resulting challenge with a device-bound Ed25519 key. The relying party's backend integration is unchanged.

### 1.3 Architectural commitments (non-negotiable)

These decisions are settled before this spec was written. Do not revisit them in the implementation:

1. **Tauri (Rust + WebView2)** for the agent, not Electron. Footprint and Rust's security story matter for a daemon.
2. **Windows-only for the POC.** macOS port is a separate effort.
3. **`UserConsentVerifier`** for the biometric prompt. Not WebAuthn APIs. Hawcx is **not** a passkey provider — see §1.4.
4. **Software Ed25519 keys** for the POC, encrypted at rest with Windows DPAPI. TPM-backed keys are a v2 enhancement; the signing interface must be designed so the implementation can be swapped without changing callers.
5. **Localhost loopback** (`https://127.0.0.1:4443`) for browser-to-agent communication, with a self-signed cert generated at first run.
6. **No changes to the Hawcx IDP backend.** The agent integrates against existing GA endpoints.
7. **Minimal Web SDK fork or wrapper** — the only frontend change is detecting the agent's presence and delegating the device-presence step to it.

### 1.4 Hawcx is not a passkey provider

The agent uses Windows Hello purely as a **user-presence gate**. It does NOT:
- Implement `WebAuthNAuthenticatorMakeCredential` / `GetAssertion`
- Register as a passkey provider
- Create FIDO2 credentials
- Appear in Windows 11's Settings → Passkeys

The cryptographic credential is a **Hawcx-controlled Ed25519 keypair**. Hello answers one question only: "Is the authorized human present right now?"

---

## 2. Out of Scope (explicit cuts)

The following are explicitly **not** part of this POC. Do not implement them. Do not stub them in ways that imply they exist.

- macOS support (separate effort)
- Linux support
- Multi-tenant logic — assume a single hardcoded Hawcx project/tenant
- TPM-backed key generation — software keys + DPAPI only
- DPoP proof generation — plain Ed25519 signatures over the challenge are sufficient for POC
- Behavioral biometrics telemetry collection
- Auto-update infrastructure
- Code signing / notarization / installer (MSI / EV cert)
- Tray UI beyond a single status item and a "Quit" option
- Settings panel, log viewer, account management UI
- Cross-device approval (desktop-approves-mobile, mobile-approves-desktop)
- Session refresh, logout flows beyond what is needed for a successful login demo
- Browser extension companion
- Support for browsers other than Chrome
- Windows 10 support — target Windows 11 22H2 or later
- Multiple user accounts on the same machine
- Key rotation logic
- Rate limiting, abuse protection, anti-replay beyond a single nonce check
- Production logging, telemetry, crash reporting

If a design decision requires invoking any of the above, **stop and ask** rather than guessing.

---

## 3. System Architecture

### 3.1 Components

```
┌─────────────────────────────────────────────────────────────┐
│  Demo Web App (Chrome on Windows)                           │
│  - Vanilla HTML + minimal JS                                │
│  - Loads modified/wrapped Hawcx Web SDK                     │
│  - One "Sign in with Hawcx" button                          │
│  - Displays user identity on success                        │
└────────────────────────┬────────────────────────────────────┘
                         │ Existing Hawcx Web SDK API
                         │ (authenticate, verifyEmailOtp, etc.)
                         │
                         │ NEW: probe + delegate to agent
                         │ via fetch('https://127.0.0.1:4443')
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  Hawcx Desktop Agent (Tauri, Rust)                          │
│  - System tray icon (no main window)                        │
│  - Localhost HTTPS server on 127.0.0.1:4443                 │
│    - Self-signed cert generated at first run                │
│  - Endpoints:                                               │
│      GET  /v1/health                                        │
│      POST /v1/enroll                                        │
│      POST /v1/authenticate                                  │
│  - Triggers Windows Hello via UserConsentVerifier           │
│  - Generates / loads Ed25519 keypair                        │
│  - Signs challenge, posts assertion to Hawcx IDP            │
└────────────────────────┬────────────────────────────────────┘
                         │ HTTPS to api.hawcx.com (or staging)
                         │ Existing Hawcx IDP endpoints
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  Hawcx IDP (existing, unchanged)                            │
│  - Device registration, challenge issuance, assertion       │
│    verification, OAuth authorization code minting           │
└─────────────────────────────────────────────────────────────┘
```

### 3.2 End-to-end flow (returning user, happy path)

```
1.  User opens demo app in Chrome → http://localhost:3000
2.  User enters email, clicks "Sign in with Hawcx"
3.  Web SDK wrapper calls GET https://127.0.0.1:4443/v1/health
    → Agent responds 200 OK with { "status": "ready", "version": "..." }
4.  Web SDK wrapper calls Hawcx IDP via existing authenticate(email)
    → IDP returns a challenge + correlation_id
    (For the POC, the wrapper itself can call the IDP directly; the
     existing SDK's authenticate() flow is extended to support agent
     delegation. See §6 for the SDK wrapper contract.)
5.  Web SDK wrapper calls POST https://127.0.0.1:4443/v1/authenticate
    with { email, challenge, correlation_id, project_api_key }
6.  Agent loads the user's Ed25519 keypair from DPAPI-encrypted local
    storage. If not present → returns 404, triggering enrollment flow.
7.  Agent calls Windows UserConsentVerifier.RequestVerificationAsync()
    → Hello prompt appears
8.  User authenticates with fingerprint / face / PIN
9.  Agent signs the challenge with Ed25519 private key
10. Agent POSTs the signed assertion to Hawcx IDP's existing
    assertion-verification endpoint
11. IDP validates signature, mints OAuth authorization code, returns it
    to the agent
12. Agent returns { "status": "success", "authorization_code": "..." }
    to the Web SDK wrapper over localhost
13. Web SDK wrapper hands the authorization_code to the demo app
14. Demo app POSTs the code to its own backend, which calls the existing
    Hawcx OAuth client to exchange the code for user claims
15. Demo app displays "Welcome, <email>"
```

**Target end-to-end latency from step 2 click to step 15 display: under 3 seconds.** Hello prompt should appear under 1 second.

### 3.3 First-run enrollment flow

If step 6 finds no local key for the user:

```
6a. Agent returns 404 with { "error": "DEVICE_NOT_REGISTERED" }
6b. Web SDK wrapper falls back to existing email-OTP device
    registration flow (verifyEmailOtp + verifyDevice from Hawcx Web SDK)
6c. After successful OTP verification, Web SDK wrapper calls
    POST https://127.0.0.1:4443/v1/enroll with { email,
    enrollment_token, project_api_key }
6d. Agent triggers Hello prompt (one-time, to confirm user presence
    during enrollment)
6e. Agent generates a fresh Ed25519 keypair
6f. Agent registers the public key with Hawcx IDP using the
    enrollment_token
6g. Agent encrypts the private key with DPAPI and stores it locally
6h. Agent returns { "status": "enrolled" }
6i. Web SDK wrapper retries the authenticate flow from step 5
```

For the POC, enrollment using the existing Hawcx email-OTP device-registration flow is acceptable. Do not invent a new enrollment protocol.

---

## 4. The Tauri Agent — Detailed Specification

### 4.1 Project layout

```
hawcx-desktop-agent-poc/
├── agent/                          # Tauri application
│   ├── src-tauri/
│   │   ├── Cargo.toml
│   │   ├── tauri.conf.json
│   │   ├── build.rs
│   │   └── src/
│   │       ├── main.rs             # Entry, tray setup
│   │       ├── server.rs           # Localhost HTTPS server
│   │       ├── handlers/
│   │       │   ├── mod.rs
│   │       │   ├── health.rs
│   │       │   ├── authenticate.rs
│   │       │   └── enroll.rs
│   │       ├── biometric.rs        # UserConsentVerifier wrapper
│   │       ├── crypto.rs           # Ed25519 keygen, sign, DPAPI
│   │       ├── storage.rs          # Local key persistence
│   │       ├── idp_client.rs       # Hawcx IDP HTTP client
│   │       ├── tls.rs              # Self-signed cert generation
│   │       ├── config.rs           # API key, IDP base URL
│   │       └── error.rs
│   ├── ui/                         # Empty / minimal — no main window
│   └── icons/
│       └── tray.ico
├── sdk-wrapper/                    # JS module the demo app loads
│   ├── package.json
│   ├── src/
│   │   ├── index.ts
│   │   ├── agent-client.ts         # Talks to localhost agent
│   │   └── types.ts
│   └── tsconfig.json
├── demo-app/                       # Static demo site
│   ├── index.html
│   ├── login.js
│   └── server.js                   # Tiny Express server for serving + OAuth exchange
├── docs/
│   ├── README.md
│   ├── DEMO.md                     # How to run the demo
│   └── ARCHITECTURE.md
└── .gitignore
```

### 4.2 Tauri configuration

- Tauri version: **2.x** (latest stable)
- `tauri.conf.json` settings:
  - `app.windows: []` — no main window
  - `app.trayIcon` configured with `icon = "icons/tray.ico"`
  - `bundle.targets: ["msi", "nsis"]` — but do NOT build installers for POC, run from `cargo tauri dev`
- Required Rust dependencies (in `Cargo.toml`):
  - `tauri = "2"` with `tray-icon` feature
  - `tokio = { version = "1", features = ["full"] }`
  - `axum = "0.7"` — localhost HTTPS server
  - `axum-server = { version = "0.7", features = ["tls-rustls"] }`
  - `rcgen = "0.13"` — self-signed cert generation
  - `ed25519-dalek = { version = "2", features = ["rand_core"] }`
  - `rand = "0.8"`
  - `serde = { version = "1", features = ["derive"] }`
  - `serde_json = "1"`
  - `reqwest = { version = "0.12", features = ["json", "rustls-tls"] }`
  - `windows = { version = "0.58", features = ["Security_Credentials_UI", "Foundation", "Win32_Security_Cryptography"] }` — for `UserConsentVerifier` and DPAPI
  - `thiserror = "1"`
  - `tracing = "0.1"`
  - `tracing-subscriber = "0.3"`
  - `dirs = "5"` — for `%APPDATA%` resolution

### 4.3 System tray behavior

- On launch: tray icon appears, no window opens
- Tray menu items:
  - "Hawcx Agent — Running" (disabled label)
  - Separator
  - "Quit"
- Tray tooltip on hover: `"Hawcx Agent v0.1.0 — Listening on 127.0.0.1:4443"`
- Clicking the tray icon: no action for POC (no settings window)

### 4.4 Localhost HTTPS server

#### 4.4.1 Bind address and TLS

- Binds to `127.0.0.1:4443` only. **Never** bind to `0.0.0.0`.
- TLS cert and key:
  - Generated with `rcgen` on first launch
  - Stored at `%APPDATA%\Hawcx\agent\certs\agent.pem` and `agent.key`
  - Self-signed, CN = `localhost`, SAN = `127.0.0.1, localhost`
  - Validity: 10 years (POC convenience)
- Cert installation into Chrome's trust store is the **user's responsibility for the demo**. Document the steps in `docs/DEMO.md`. For the demo, the user should import the cert into Windows' Trusted Root store, or Chrome will block the localhost call.

#### 4.4.2 CORS

- Allow only `http://localhost:3000` and `http://127.0.0.1:3000` for the demo app. Do not use `*`.
- Allowed methods: `GET, POST, OPTIONS`
- Allowed headers: `Content-Type, X-Hawcx-Project-Key`
- Pre-flight `OPTIONS` requests must be handled.

#### 4.4.3 Endpoints

##### `GET /v1/health`

- No body
- Response 200:
  ```json
  {
    "status": "ready",
    "version": "0.1.0",
    "supported_methods": ["authenticate", "enroll"]
  }
  ```

##### `POST /v1/enroll`

- Request body:
  ```json
  {
    "email": "user@example.com",
    "enrollment_token": "...",
    "project_api_key": "..."
  }
  ```
- Behavior:
  1. Trigger Hello via `UserConsentVerifier` with reason `"Enroll this device with Hawcx for {email}"`
  2. On success, generate fresh Ed25519 keypair
  3. POST public key + enrollment_token to Hawcx IDP enrollment endpoint
  4. On IDP success, encrypt private key with DPAPI (scope: `CRYPTPROTECT_LOCAL_MACHINE` = false → user-scope)
  5. Persist encrypted blob to `%APPDATA%\Hawcx\agent\keys\{sha256(email)}.key`
- Response 200:
  ```json
  { "status": "enrolled", "device_id": "..." }
  ```
- Response 401: Hello declined or failed
- Response 502: IDP rejected enrollment

##### `POST /v1/authenticate`

- Request body:
  ```json
  {
    "email": "user@example.com",
    "challenge": "base64url-encoded-bytes",
    "correlation_id": "uuid",
    "project_api_key": "..."
  }
  ```
- Behavior:
  1. Look up local encrypted keypair by `sha256(email)`. If not found → 404 `DEVICE_NOT_REGISTERED`.
  2. Decrypt private key with DPAPI
  3. Trigger Hello via `UserConsentVerifier` with reason `"Sign in to Hawcx as {email}"`
  4. On success, sign the challenge bytes with Ed25519 private key
  5. POST signed assertion to Hawcx IDP assertion endpoint
  6. Receive authorization_code from IDP
  7. Return code to caller
- Response 200:
  ```json
  {
    "status": "success",
    "authorization_code": "..."
  }
  ```
- Response 401: Hello declined
- Response 404: `{ "error": "DEVICE_NOT_REGISTERED" }`
- Response 502: IDP rejected the assertion

### 4.5 Biometric integration (`biometric.rs`)

Use the `windows` crate's `Security::Credentials::UI::UserConsentVerifier`:

```rust
// Pseudocode shape — implementation owns the details
use windows::Security::Credentials::UI::{UserConsentVerifier, UserConsentVerificationResult};

pub async fn verify_user_presence(reason: &str) -> Result<(), BiometricError> {
    let availability = UserConsentVerifier::CheckAvailabilityAsync()?.await?;
    // Check availability == Available before proceeding

    let result = UserConsentVerifier::RequestVerificationAsync(&reason.into())?.await?;
    match result {
        UserConsentVerificationResult::Verified => Ok(()),
        UserConsentVerificationResult::DeviceNotPresent => Err(BiometricError::NoDevice),
        UserConsentVerificationResult::NotConfiguredForUser => Err(BiometricError::NotConfigured),
        UserConsentVerificationResult::DisabledByPolicy => Err(BiometricError::DisabledByPolicy),
        UserConsentVerificationResult::DeviceBusy => Err(BiometricError::DeviceBusy),
        UserConsentVerificationResult::RetriesExhausted => Err(BiometricError::RetriesExhausted),
        UserConsentVerificationResult::Canceled => Err(BiometricError::Canceled),
        _ => Err(BiometricError::Unknown),
    }
}
```

The reason string is shown in the Hello dialog. Keep it short and human-readable.

### 4.6 Cryptography (`crypto.rs`)

- Use `ed25519-dalek` v2.
- Keypair generation: `SigningKey::generate(&mut OsRng)`
- Signing: `signing_key.sign(challenge_bytes)`
- Public key serialization: 32 bytes raw, base64url-encoded for transport
- Signature serialization: 64 bytes raw, base64url-encoded for transport

### 4.7 Local storage and DPAPI (`storage.rs`)

- Storage root: `%APPDATA%\Hawcx\agent\`
- Key file path: `%APPDATA%\Hawcx\agent\keys\{sha256_hex(email)}.key`
- Encryption: Windows DPAPI via `CryptProtectData` / `CryptUnprotectData` (from `windows::Win32::Security::Cryptography`)
  - Scope: user (not machine). Falls under the current Windows account's protection.
  - Entropy/optional secondary key: pass `None` for POC.
- File format: raw DPAPI ciphertext, no additional framing
- Set restrictive ACL on the keys directory: only the current user has read/write

**Interface design rule:** The keypair store must expose a trait like:

```rust
pub trait KeyStore {
    fn generate_and_store(&self, email: &str) -> Result<VerifyingKey, StoreError>;
    fn load(&self, email: &str) -> Result<SigningKey, StoreError>;
    fn exists(&self, email: &str) -> bool;
}
```

The DPAPI implementation lives behind this trait so a future `TpmKeyStore` can drop in without changing call sites.

### 4.8 IDP client (`idp_client.rs`)

- Base URL: read from config (default `https://api.hawcx.com` or whatever staging endpoint SK provides at kickoff)
- Endpoints called:
  - Device enrollment: `POST {base}/v1/devices/register` — payload TBD by IDP team, see §7
  - Assertion verification: `POST {base}/v1/auth/assertion` — payload TBD by IDP team, see §7
- HTTP client: `reqwest` with rustls
- Timeouts: 5 second connect, 10 second total
- Retries: none for POC

### 4.9 Configuration (`config.rs`)

For the POC, configuration loads from env vars at startup. No config file UI.

| Env var | Default | Purpose |
|---|---|---|
| `HAWCX_IDP_BASE_URL` | `https://api.hawcx.com` | Hawcx IDP base URL |
| `HAWCX_PROJECT_API_KEY` | (required, no default) | Project API key |
| `HAWCX_AGENT_PORT` | `4443` | Localhost bind port |
| `HAWCX_AGENT_LOG_LEVEL` | `info` | tracing filter |

If `HAWCX_PROJECT_API_KEY` is unset, the agent logs an error to stderr and exits with code 1.

### 4.10 Logging

- Use `tracing` + `tracing-subscriber`
- Log to stderr only for POC (no file logging)
- Format: compact, with timestamp + level + target + message
- Never log: private keys, decrypted key material, signature bytes, full challenges
- Safe to log: email addresses, correlation IDs, status codes, error variants, IDP request URLs (without auth headers)

---

## 5. The SDK Wrapper — Detailed Specification

### 5.1 Goal

A minimal JavaScript module the demo app imports that wraps the existing Hawcx Web SDK, adds agent detection, and delegates to the agent when present. The existing Web SDK behavior is preserved as the fallback path.

### 5.2 Module shape

```typescript
// sdk-wrapper/src/index.ts
export class HawcxDesktopAuth {
  static async init(apiKey: string, baseUrl?: string): Promise<HawcxDesktopAuth>;

  /** Probes localhost agent. Returns true if agent is running and ready. */
  async isAgentAvailable(): Promise<boolean>;

  /**
   * Authenticates the user.
   * - If agent is available and device is enrolled → uses Hello prompt
   * - If agent is available but device not enrolled → runs enrollment via
   *   existing email-OTP flow + agent enrollment endpoint
   * - If agent is unavailable → falls back to existing Hawcx Web SDK flow
   */
  async authenticate(email: string): Promise<AuthResult>;
}

export interface AuthResult {
  status: 'success' | 'failure';
  authorization_code?: string;
  error?: string;
  agent_used: boolean;  // true if Hello was used, false if browser fallback
}
```

### 5.3 Agent probe

- Calls `GET https://127.0.0.1:4443/v1/health` with a 500ms timeout
- Treats any non-200 response, network error, or timeout as "agent unavailable"
- Caches the result for the lifetime of the page (no repeated probes)

### 5.4 Delegation logic

```
authenticate(email):
  if isAgentAvailable() == false:
    return existingHawcxWebSdk.authenticate(email)

  agentResp = POST https://127.0.0.1:4443/v1/authenticate
              with { email, challenge, correlation_id, project_api_key }

  if agentResp.status === 'success':
    return { status: 'success', authorization_code, agent_used: true }

  if agentResp.error === 'DEVICE_NOT_REGISTERED':
    enrollmentResult = runEnrollmentFlow(email)
    if enrollmentResult.success:
      retry agent authenticate
    else:
      return { status: 'failure', error: ..., agent_used: false }

  // Other agent errors → fall back to browser flow
  return existingHawcxWebSdk.authenticate(email)
```

The challenge and correlation_id come from the existing Hawcx authenticate flow — the wrapper calls the IDP first to get a challenge, then hands it to the agent. Confirm the exact endpoint shape with the Hawcx IDP team at kickoff (§7).

### 5.5 Enrollment flow within the wrapper

Reuse the existing Hawcx Web SDK methods `verifyEmailOtp` and `verifyDevice` to obtain an enrollment token, then call the agent's `/v1/enroll` endpoint.

---

## 6. The Demo App — Detailed Specification

### 6.1 Stack

- Static `index.html` + `login.js`
- Express server (Node.js) for serving the static files and handling OAuth code exchange
- No frontend framework. Vanilla JS, ~50 lines.

### 6.2 UI

A single page with:
- Email input field
- "Sign in with Hawcx" button
- Status area below the button (text only)
- Welcome message area, hidden until success

No styling beyond browser defaults is required. Do not invest time in CSS for the POC.

### 6.3 Flow

1. User enters email, clicks button
2. JS calls `hawcxDesktop.authenticate(email)`
3. While in flight, status area shows: "Authenticating..." (and if agent is used, the Hello prompt is doing the visible work)
4. On success, JS POSTs `{ authorization_code }` to `/api/exchange` on the local Express server
5. Express server uses the existing `@hawcx/oauth-client` to call `oauth.exchangeCode(authCode, codeVerifier)`
6. Server returns `{ email, sub }` to the page
7. Page displays "Welcome, {email}"
8. Status area shows: "Authenticated via desktop agent" (or "via browser fallback" if agent was unavailable)

### 6.4 Server endpoints

- `GET /` → serves `index.html`
- `GET /login.js` → serves `login.js`
- `POST /api/exchange` → exchanges authorization_code via OAuth client, returns claims
- `GET /api/whoami` → optional, returns current session if any (cookie-based for POC)

---

## 7. Open questions to resolve at kickoff

These must be resolved with SK / the Hawcx IDP team in the first hour. Do **not** guess. Ask before coding.

1. **Exact IDP endpoint paths and payloads** for:
   - Issuing a challenge given an email + project API key
   - Registering a new device public key (after email-OTP enrollment)
   - Submitting a signed assertion and receiving an authorization code
2. **Whether the existing Hawcx Web SDK can be modified in place** or whether the wrapper should be a parallel module that calls IDP endpoints directly
3. **The staging/dev IDP base URL and a test project API key** for development
4. **Whether the existing `addDevice` / `verifyOTP` flows** can be triggered programmatically from the wrapper without UI prompts beyond OTP entry
5. **Expected challenge format** — opaque base64url bytes (preferred) vs structured JWT vs other
6. **Authorization code format** — confirm it's the same artifact `oauth.exchangeCode` already accepts

---

## 8. Acceptance Criteria

The POC is complete when **all** of the following are demonstrably true on a clean Windows 11 22H2+ machine:

### 8.1 Functional

- [ ] Running `cargo tauri dev` from the agent directory starts the agent with a tray icon and no main window
- [ ] `curl -k https://127.0.0.1:4443/v1/health` returns 200 with the expected JSON
- [ ] On first authentication attempt for a new email, the email-OTP enrollment flow runs to completion, ending with a Hello prompt and a stored encrypted key
- [ ] On subsequent authentications for the same email, only a Hello prompt is shown (no OTP)
- [ ] Successfully authenticating with Hello produces a valid OAuth authorization code that the demo backend successfully exchanges via `@hawcx/oauth-client`
- [ ] The demo page displays "Welcome, {email}" within 3 seconds of clicking "Sign in with Hawcx" (excluding Hello user-interaction time)
- [ ] If the agent is not running, `authenticate()` falls back to the existing Hawcx Web SDK flow without errors
- [ ] If the user cancels the Hello prompt, the agent returns 401 and the demo shows a clean "Authentication cancelled" message

### 8.2 Security

- [ ] The localhost server binds only to `127.0.0.1`, verified by `netstat -an | findstr 4443`
- [ ] The agent rejects requests with `Origin` headers other than `http://localhost:3000` or `http://127.0.0.1:3000`
- [ ] Private key files in `%APPDATA%\Hawcx\agent\keys\` are unreadable as plaintext (DPAPI-encrypted)
- [ ] No private key bytes, decrypted key material, or signature bytes appear in any log output
- [ ] The agent does not bind to any network interface beyond loopback

### 8.3 Demo readiness

- [ ] `docs/DEMO.md` contains step-by-step instructions for running the full demo on a fresh machine, including the cert-trust step
- [ ] A 60-second screen recording exists showing the end-to-end flow: open browser → enter email → Hello prompt → "Welcome" message
- [ ] The demo runs without code modifications on at least one Windows 11 machine other than the developer's

---

## 9. Day-by-Day Plan

### Day 1 — Morning (4 hours)
- Project scaffolding: Tauri app, tray icon, `cargo tauri dev` runs cleanly
- Localhost HTTPS server with self-signed cert, `/v1/health` endpoint working
- Cert-trust process documented and verified in Chrome

### Day 1 — Afternoon (4 hours)
- `UserConsentVerifier` integration, Hello prompt fires on demand
- Ed25519 keygen and signing
- DPAPI encrypt/decrypt round-trip working
- KeyStore trait with DPAPI implementation

### Day 2 — Morning (4 hours)
- IDP client implementation against the real Hawcx staging IDP (requires §7 answers)
- `/v1/enroll` and `/v1/authenticate` endpoints wired end-to-end
- Manual test: agent + curl can complete a full enroll + authenticate cycle

### Day 2 — Afternoon (4 hours)
- SDK wrapper module
- Demo app + Express server with OAuth code exchange
- End-to-end demo working in Chrome
- Record demo video, write `docs/DEMO.md`

If §7 answers are delayed, parallelize: build the agent's local-only flows (Hello, keygen, storage) while waiting on IDP details. Stub the IDP client behind a trait so the real implementation drops in cleanly.

---

## 10. Code style and conventions

- Rust: `cargo fmt` + `cargo clippy --all-targets -- -D warnings` must pass before any commit
- TypeScript: Prettier defaults, ESLint with `@typescript-eslint/recommended`
- Commit messages: imperative mood, scope-prefixed (e.g., `agent: add UserConsentVerifier wrapper`)
- One feature per commit where practical
- No `unwrap()` / `expect()` in non-test Rust code outside of `main.rs` startup

---

## 11. What "done" looks like to SK

A 60-second video where:

1. SK opens Chrome, types a Hawcx-protected demo URL
2. Enters email, clicks "Sign in with Hawcx"
3. Windows Hello prompt appears within ~1 second
4. SK taps fingerprint
5. Page shows "Welcome, sk@hawcx.com" within ~2 seconds of the tap
6. No password field anywhere in the flow
7. The Hawcx tray icon is visible the whole time, doing its job invisibly

That video is the deliverable. The code is the means.

---

## 12. Things Claude Code should explicitly ask SK about before coding

1. The §7 open questions
2. Whether to fork the existing public Hawcx Web SDK or build a thin parallel wrapper
3. Where the staging IDP credentials should be stored during development (env vars in shell? a `.env.local` file?)
4. Which email address and Hawcx project to use for the demo
5. Whether the demo should be recorded against staging or production IDP
6. Any internal Slack channel or doc to post progress updates to

When in doubt, **ask first, code second**. This POC is small enough that a half-day spent waiting for a clarification is cheaper than a day spent building the wrong thing.
