# Running the SAML E2E against dev-demo — exact steps + credentials

_Last verified green: 2026-07-17 (headless 24.9s, headed 24.4s)._

This is the runbook for `e2e/tests/saml-signin.spec.ts` — the live relying-party
round-trip: **customer SPA → Microsoft Entra → (federated domain) → Hawcx
hosted login on dev-demo → OTP → signed SAML assertion → Entra → SPA gets an
Entra-issued id_token.**

## 1. Prerequisites

- Node 20+ and network access to `*.hawcx.com` + `login.microsoftonline.com`.
- No Hawcx desktop agent needs to run: the hosted login's Windows Hello gate
  fails open when no agent responds (browser-only flow). If a real/mock agent
  IS listening on `https://127.0.0.1:4443`, the gate is now **blocking** — a
  denied presence check will hold the sign-in and the test will time out, so
  stop the agent (or let the mock auto-approve) before running this spec.

```bash
cd mac-saml-e2e/e2e
npm install
npx playwright install chromium   # one-time browser download
```

## 2. Run it

```bash
npm run test:saml-signin            # headed — watch the flow in a Chromium window
npm run test:saml-signin:headless   # headless (CI-style)
```

No env vars are required — the defaults below are baked into the spec. To
point elsewhere, override with `E2E_SAML_BASE_URL`, `E2E_SAML_EMAIL`,
`E2E_SAML_OTP`, `E2E_SAML_ENTRA_TENANT`, `E2E_SAML_HOSTED_HOST`.

## 3. dev-demo parameters (the spec's defaults)

### Hawcx side (`hx-dev-demo-eks`, us-east-2)

| Item | Value |
|---|---|
| Tenant slug | `saml-demo` |
| `project_id` / `tenant_id` | `0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| `config_id` (Kong `x-config-id`) | `8qaQNSoJmAUD915ewTDsNZJIuzqyxNLk` |
| Public API base | `https://dev-demo-api.hawcx.com` |
| Hosted login | `https://dev-demo-api.hawcx.com/login/` (same-origin, trailing slash required) |
| SAML entity ID | `https://dev-demo-api.hawcx.com/saml/0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| SAML SSO URL | `https://dev-demo-api.hawcx.com/v1/saml/sso?tenant_id=0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| SAML metadata | `https://dev-demo-api.hawcx.com/v1/saml/metadata?project_id=0b96b76b-fcab-4e11-acfd-559f459eb7cb` |
| Signing key | AWS Secrets Manager `hawcx/federation/saml/0b96b76b-…` (private key never leaves SM) |
| SP registered under the IdP | `urn:federation:MicrosoftOnline` → ACS `https://login.microsoftonline.com/login.srf`, `name_id_source: email` |
| Fixed test OTP | `123456` (`AUTH_TEST_FIXED_OTP` + `AUTH_FORCE_CONSOLE_CHANNELS` on dev-demo — no real email is sent) |

### Microsoft Entra side

| Item | Value |
|---|---|
| Directory (tenant) ID | `a22822c0-6d5e-4ebd-89ce-e5585897bbae` ("Default Directory") |
| App registration | `Karthik-demo`, client `2593bbbb-84d8-48d7-905d-a831e7548c75` |
| Customer SPA (BASE_URL) | `https://hx-dev-demo-hosted.hawcx.com` |
| Federated domain | `hawcxpilot.hawcx.com` → `internalDomainFederation` points at the dev-demo SSO URL above |
| Test user | `user1@hawcxpilot.hawcx.com` (federated — no password; `onPremisesImmutableId` = base64 of the UPN) |

### Sanity checks before blaming the test

```bash
curl -s -o /dev/null -w "%{http_code}\n" "https://dev-demo-api.hawcx.com/v1/saml/metadata?project_id=0b96b76b-fcab-4e11-acfd-559f459eb7cb"   # expect 200 (XML)
curl -s -o /dev/null -w "%{http_code}\n" "https://dev-demo-api.hawcx.com/login/"   # expect 200
```

## 4. Context — what was deployed across the repos (July 16–17, 2026)

All four services were deployed to dev-demo under tag `…v20260717.104932`
(hx_auth also `…v20260716.124533`); the E2E passes against exactly this stack.

| Repo | Branch | What changed |
|---|---|---|
| **hx_auth** | deploy tags (lineage: main + invitations flag + TOB-14) | SAML env wired for dev-demo (`SAML_LOGIN_UI_URL=https://dev-demo-api.hawcx.com/login/`, `SAML_PUBLIC_BASE_URL`); `immutable_id` NameID source deployed (cherry-pick of `feat/saml-entra-immutable-id`) — not needed by this E2E (pilot maps via email) but available. |
| **hx_tenant_config** | `SAML` | Federation endpoint pair `GET/PATCH /projects/{id}/federation/saml`; `SamlSpConfig` grew `name_id_source` / `require_signed_requests` / `sp_certificate_pem`; PATCH accepts `entity_id`/`sso_url`/`service_providers{}`; new `GET /tenants/{id}/federation/scim` status endpoint. |
| **hawcx_admin_console** | `SAML` | "SAML" settings tab reworked to Model A (Hawcx-as-IdP): shows/edits IdP entity/SSO/cert (generate/regenerate keypair, download cert), registers Entra as SP (`service_providers[]`), SCIM token generate/rotate/disable, Test connection (metadata probe). |
| **hx_hosted_login** | `saml-agent-gate` | CSP `connect-src` now allows the loopback agent; the Windows Hello presence gate is **blocking** when an agent is present (retryable), browser-only when absent. |
| **hx_desktop_agent** (this repo) | `mac-mock-hello` | This E2E retargeted from dev (`test-again` tenant) to the dev-demo values above (`30f3a4d`). |

**Model note:** everything above is **Model A** — Hawcx is the SAML **IdP**,
Entra is the SP consuming our assertion. The SP/ACS role for hx_auth
(Model B, `enterprise_saml`) is designed but not built. Known open items:
agent SSO-gated enrollment (C9), Flow-1 embedded-SDK glue (C10), and the
leaver/deprovision wiring (Section D of the 2026-07-12 flows design).
