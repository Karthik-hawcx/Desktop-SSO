# SAML SSO on macOS with a mock Windows Hello — E2E harness

> **Dev-demo runbook:** exact run steps, all dev-demo credentials, and the
> July 2026 cross-repo deployment context live in [RUN-DEV-DEMO.md](RUN-DEV-DEMO.md).

This folder is a **self-contained harness to run the full "Sign in with Hawcx SAML"
round-trip on a Mac**, where the Windows-only desktop agent's **Windows Hello** prompt
is replaced by a **mock agent**. It lets us iterate on the SAML + desktop-agent UX
without a Windows box.

It proves, end-to-end and **hack-free**:

```
Customer SPA → Entra ID → (federated domain) → Hawcx hosted login UI
  → ✓ mock Windows Hello (presence gate)
  → email + OTP → Hawcx signs a SAML assertion → Entra → SPA gets an Entra id_token
```

> **What's mocked vs. real.** Only the **Windows Hello presence prompt** is mocked
> (auto-approved by the local mock agent). The device ZKP itself runs in the **browser
> SDK** (works on macOS), and the **entire backend is real** — the deployed `hx-auth`
> SAML IdP (`/v1/saml/sso` + `/v1/saml/complete`), the signed assertion, Entra
> federation, and the issued id_token. The agent's **TPM-bound key path is NOT mocked**
> (that's genuinely Windows-only); this harness exercises the Hello-gated UX + the SAML
> round-trip, not the TPM crypto.

---

## 1. Architecture

```
                         ┌─────────────────────────── your Mac ───────────────────────────┐
                         │                                                                  │
  ┌────────────┐  OIDC   │  ┌────────────────┐         ┌──────────────────────────────┐    │
  │ Customer   │ ───────────▶│ Microsoft Entra │  SAML   │ hx_hosted_login (LOCAL :5174)│    │
  │ SPA :5173  │◀───────────│ (tenant a22822c0)│◀───────▶│  SAML mode + presence gate   │    │
  │ (demo-spa) │ id_token │  └────────────────┘         └───────┬──────────────┬───────┘    │
  └────────────┘          │        ▲                            │ presence     │ /v1/auth   │
                          │        │ federated domain           ▼ (mock Hello) │ (config-id)│
                          │        │ hawcxpilot.hawcx.com  ┌───────────────┐    │            │
                          │        │                       │ mock agent    │    │            │
                          │        │                       │ 127.0.0.1:4443│    │            │
                          │        │                       └───────────────┘    │            │
                          └────────┼─────────────────────────────────────────────┼──────────┘
                                   │ SAML assertion (signed)                      │ HTTPS
                                   ▼                                              ▼
                         ┌──────────────────────────── deployed (hx-dev-demo-eks) ───────────────┐
                         │  hx-auth  /v1/saml/sso · /v1/saml/complete · /v1/auth  (REAL)     │
                         └──────────────────────────────────────────────────────────────────┘
```

**Legend:** local = SPA, hosted login, mock agent. mocked = Windows Hello prompt only.
real/deployed = Entra + hx-auth (SAML IdP, auth API, assertion signing) on `hx-dev-demo-eks`.

### Flow, step by step
1. SPA (`:5173`) → `loginRedirect` to Entra with `login_hint=user1@hawcxpilot.hawcx.com`.
2. Entra sees the domain `hawcxpilot.hawcx.com` is **federated** → redirects to Hawcx's
   `…/v1/saml/sso` (the IdP `passiveSignInUri`).
3. `/v1/saml/sso` stores the SAML request and 302s to the hosted login UI
   (`SAML_LOGIN_UI_URL`) with `saml_req_id` + `saml_callback` + `login_hint`.
   *(The E2E reroutes this to the LOCAL hosted login — see §6.)*
4. Hosted login (`:5174`, SAML mode):
   - fires the **presence gate** → mock agent `/v1/presence_check` → **mock Hello = approved**;
   - runs the `@hawcx` SDK against the deployed `/v1/auth` with the tenant's **config-id**
     and **`samlReqId`** (so hx-auth stamps `session.saml_req_id`);
   - email → **OTP `123456`** → device enrolled (browser crypto) → `auth_code`.
5. Hosted login redirects to `saml_callback` = deployed `/v1/saml/complete?...&auth_code=…`.
6. `/v1/saml/complete` re-checks the `saml_req_id` binding, builds the **signed SAML
   assertion**, auto-POSTs it to Entra's ACS (`login.microsoftonline.com/login.srf`).
7. Entra issues the **id_token** → back to the SPA (`#code=…`, exchanged by MSAL).

---

## 2. Components & files

| Component | Where | Role |
|---|---|---|
| **Mock agent** | `../mock-agent/mock-agent.mjs` (+ `cert.pem`/`key.pem`) | Loopback HTTPS `127.0.0.1:4443`. Serves `/v1/health`, `/v1/presence_check` (auto-approve = mock Hello), `/v1/list_accounts`. No TPM crypto. |
| **Customer SPA** | `demo-spa/index.html` | The relying-party app ("Sign in with Hawcx SAML"). MSAL OIDC → Entra. |
| **E2E test** | `e2e/tests/saml-mock-hello.spec.ts` | Drives the full round-trip headed, reroutes the login UI to local, asserts mock Hello + the Entra id_token. |
| **Hosted login UI** | **separate repo** `hx_hosted_login`, branch `saml-login-ui` | The Hawcx SAML/OIDC login UI. Runs locally on `:5174`. See §4. |

---

## 3. Prerequisites

- **Node 18+** and **Playwright browsers** (Chromium). `npx playwright install chromium` if missing.
- **Python 3** (to serve the SPA), or any static server on port 5173.
- **The `hx_hosted_login` repo** checked out on branch `saml-login-ui` (the local login UI).
- **Entra Security Defaults = OFF** on tenant `a22822c0` (else Entra forces MFA registration
  after the assertion and the token never returns). Entra admin → Identity → Overview →
  Properties → Manage security defaults → Disabled.
- **No Windows / TPM needed** — that's the whole point.

> **CodeArtifact note:** `npm install` in these repos may 401 against the private
> CodeArtifact registry if the token is expired. `@playwright/test` is on **public npm** —
> install it with `npm i --registry https://registry.npmjs.org/`. `hx_hosted_login`'s
> `@hawcx` deps are typically already in its `node_modules`; if not, refresh the token with
> `aws codeartifact login --tool npm --domain hawcx --domain-owner 975050144940 --repository npm-internal --region us-east-2`.

---

## 4. Changes made

### 4a. This repo (`hx_desktop_agent`, branch `mac-mock-hello`)
- **`mock-agent/mock-agent.mjs`** (new) — the mock Windows-Hello agent (see §2). Self-signed
  loopback cert for `127.0.0.1`.
- **`mac-saml-e2e/`** (new, this folder) — the customer SPA, the E2E test, and this doc.

### 4b. `hx_hosted_login` repo (branch `saml-login-ui`)
SAML mode itself already existed on that branch (`feat(saml): SP-initiated SAML mode`); these
are the additions that make the Mac/mock-Hello run work:

- **`src/desktop-presence.ts`** (new) — Option-B presence gate. `helloGate()` POSTs the agent's
  `/v1/presence_check` (Windows Hello; mock auto-approves on Mac); `useDesktopPresence()` fires
  it in SAML mode. **Non-blocking** — if no agent (real or mock) is reachable, it reports
  "unavailable" and sign-in proceeds via the browser SDK.
- **`src/useLoginContext.ts`** (modified) — added a **`VITE_SAML_CONFIG_ID` dev override**: when
  set, SAML mode skips the (not-yet-deployed) `GET /v1/saml/login-config` round-trip and uses the
  configured tenant directly. Lets the SAML flow run on a Mac against the deployed API without the
  login-config endpoint. **Unset in production** (then the real endpoint is used).
- **`src/App.tsx`** (modified) — calls `useDesktopPresence()` in SAML mode and renders a
  `data-testid="hello-status"` line ("✓ Verified with Windows Hello"). OIDC mode untouched.

> Production design (the non-mock path: a real `GET /v1/saml/login-config` on hx-auth, a deployed
> hosted login, etc.) is specified in
> `hx_hosted_login/docs/superpowers/specs/2026-06-25-saml-hosted-login-design.md`.

---

## 5. SAML credentials & identifiers

All values below are **dev/test identifiers** on the `hx-dev-demo-eks` dev cluster and a demo Entra
tenant. **No secrets are included** — the SAML signing private key lives in AWS Secrets Manager
(`hawcx/federation/saml/0b96b76b…`), never here; the OTP is a fixed *test* code.

### Hawcx tenant (the SAML IdP side)
| Field | Value |
|---|---|
| Project / tenant slug | `saml-demo` |
| `project_id` (tenant_id) | `0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| `config_id` (Kong `x-config-id`) | `8qaQNSoJmAUD915ewTDsNZJIuzqyxNLk` |
| Cluster | `hx-dev-demo-eks` (us-east-2, acct `975050144940`) |
| SAML `entity_id` | `https://dev-demo-api.hawcx.com/saml/0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| SAML `sso_url` | `https://dev-demo-api.hawcx.com/v1/saml/sso?tenant_id=0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| SAML metadata | `https://dev-demo-api.hawcx.com/v1/saml/metadata?project_id=0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| `name_id_source` | `email` (NameID = base64(email), persistent) |
| Public API base | `https://dev-demo-api.hawcx.com` |
| Fixed test OTP | `123456` (`AUTH_TEST_FIXED_OTP` on hx-dev-demo-eks) |

### Microsoft Entra (the SP side)
| Field | Value |
|---|---|
| Directory (tenant) ID | `a22822c0-6d5e-4ebd-89ce-e5585897bbae` ("Default Directory") |
| App registration | `Karthik-demo` |
| App (client) ID | `2593bbbb-84d8-48d7-905d-a831e7548c75` |
| SPA redirect URI | `http://localhost:5173` |
| Federated domain | `hawcxpilot.hawcx.com` (promoted to root + federated → saml-demo via `internalDomainFederation`) |
| `federatedIdpMfaBehavior` | `acceptIfMfaDoneByFederatedIdp` |

### Federated test user
| Field | Value |
|---|---|
| UPN / email | `user1@hawcxpilot.hawcx.com` |
| `onPremisesImmutableId` | `dXNlcjFAaGF3Y3hwaWxvdC5oYXdjeC5jb20=` (= base64 of the UPN; matches the assertion NameID) |
| Entra object id | `d3497764-712f-4974-950d-fafe17f667f9` |
| Password | none — federated; sign-in routes to Hawcx (OTP `123456`) |

### Local ports
| Port | Service |
|---|---|
| `5173` | Customer SPA (`demo-spa/`) — must match the Entra SPA redirect URI |
| `5174` | `hx_hosted_login` SAML mode (local Vite dev) |
| `4443` | Mock agent (loopback HTTPS) |

---

## 6. Setup & run

Start the **three local servers**, then run the test. (Each in its own terminal, or
backgrounded.)

```bash
# (0) one-time: install the E2E deps + browser
cd hx_desktop_agent/mac-saml-e2e/e2e
npm install --registry https://registry.npmjs.org/
npx playwright install chromium

# (1) mock agent  →  https://127.0.0.1:4443   (mock Windows Hello)
cd hx_desktop_agent/mock-agent && node mock-agent.mjs

# (2) Hawcx hosted login in SAML mode  →  http://localhost:5174/login/
#     (from the hx_hosted_login repo, branch saml-login-ui)
cd hx_hosted_login
VITE_SAML_CONFIG_ID=8qaQNSoJmAUD915ewTDsNZJIuzqyxNLk \
VITE_SAML_API_BASE=https://dev-demo-api.hawcx.com/v1 \
  npm run dev -- --port 5174 --strictPort

# (3) customer SPA  →  http://localhost:5173
cd hx_desktop_agent/mac-saml-e2e/demo-spa && python3 -m http.server 5173

# (4) run the E2E (headed by default; PW_HEADLESS=1 for headless)
cd hx_desktop_agent/mac-saml-e2e/e2e && npx playwright test
```

Expected tail:
```
[mock-hello-e2e] ✓ mock Windows Hello verified on hosted-login
[mock-hello-e2e] ✅ SUCCESS — SAML SSO via hx_hosted_login + mock Windows Hello → Entra id_token
  ✓  1 passed
```

### How the E2E reaches the LOCAL login UI
The deployed `/v1/saml/sso` 302s to `SAML_LOGIN_UI_URL`, which resolves to a **cluster-internal
DNS** (`hx-hosted-login-service.hx-hosted-login.svc`) a Mac browser can't reach. The test
therefore intercepts the `/v1/saml/sso` request, fetches it **without following redirects**, reads
the `Location` (the login-UI URL carrying `saml_req_id`/`saml_callback`/`login_hint`), and sends
the browser to the **local** `http://localhost:5174/login/` with those same params. `/v1/*` API
calls pass through to the deployed backend. The test also runs with `ignoreHTTPSErrors` so the mock
agent's self-signed `127.0.0.1` cert is accepted.

---

## 7. Manual run (no Playwright)
1. Start the three servers (steps 1–3 above).
2. Trust the mock agent cert once (or use a browser that lets you bypass): visit
   `https://127.0.0.1:4443/v1/health` and accept the self-signed cert.
3. Open `http://localhost:5173`, enter `user1@hawcxpilot.hawcx.com`, click **Sign in with Hawcx SAML**.
   - Because the deployed `SAML_LOGIN_UI_URL` points at an internal host, a *manual* run needs that
     env pointed at `http://localhost:5174/login` (a deploy) — the Playwright reroute is what makes
     the manual-equivalent work without redeploying. For pure manual testing, load the hosted login
     directly with a real `saml_req_id`/`saml_callback` (copy them from an `/v1/saml/sso` 302).

---

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `DNS_PROBE_FINISHED_NXDOMAIN` on `hx-hosted-login-service…svc` | The login-UI reroute didn't fire. Confirm the `/v1/saml/sso` intercept in the spec; the test must run, not a manual browser. |
| Stuck on "Let's keep your account secure" (Authenticator) | Entra **Security Defaults** is ON — disable it (§3). |
| `saml_session_mismatch` at `/complete` | The SDK didn't forward `samlReqId`. Ensure `hx_hosted_login` uses `@hawcx/core ≥ 3.2.0` and SAML mode passes `samlReqId` (it does on `saml-login-ui`). |
| `session_not_found` at `/complete` | Auth happened under the wrong tenant. Confirm `VITE_SAML_CONFIG_ID=8qaQNSoJ…` (saml-demo). |
| Hosted login shows "SAML is not configured" | The `VITE_SAML_CONFIG_ID` override isn't set, so it tried the undeployed `/v1/saml/login-config`. Set it. |
| OTP rejected | On hx-dev-demo-eks the fixed test OTP is `123456`. If it changed, check `AUTH_TEST_FIXED_OTP` on the `hx-auth` pod. |
| `hello-status` shows "Desktop agent not detected" | Mock agent isn't running / cert not accepted. Start `mock-agent.mjs`; the test sets `ignoreHTTPSErrors`. |
