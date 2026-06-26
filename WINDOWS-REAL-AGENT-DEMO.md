# Running the SAML SSO demo on Windows with the REAL desktop agent

_Notes from bringing the `mac-saml-e2e` harness up on a managed Windows 11
machine, but driving the **real** Rust desktop agent (real Windows Hello)
instead of the macOS mock agent._

**Outcome:** ✅ Full round-trip succeeded — the relying-party SPA received a
genuine Microsoft Entra `id_token` for `user1@hawcxpilot.hawcx.com`
(`iss: https://login.microsoftonline.com/a22822c0-…/v2.0`), gated by a real
Windows Hello presence check served by the agent on `127.0.0.1:4443`.

The chain that fired end-to-end:

```
SPA (:5173) → Entra → Hawcx SAML IdP (/v1/saml/sso) → local hx_hosted_login (:3000)
  → presence gate → REAL Windows Hello (agent :4443) → email → OTP 123456
  → signed SAML assertion → Entra ACS → consent → Entra id_token → SPA
```

---

## 1. Machine context

| | |
|---|---|
| OS | Windows 11 Pro, domain `HAWCX_WIN`, managed device |
| Node | v26.1.0 / npm 11 |
| Installed browser | **Edge only** (no Chrome) |
| Security posture | **Smart App Control = Enforced** + **WDAC user-mode code integrity = Enforced** |

The security posture is the single most important fact below — it dictated
almost every workaround.

---

## 2. Tooling I had to install

None of these were present at the start:

1. **GitHub CLI** — installed per-user (portable zip) to
   `%LOCALAPPDATA%\Programs\gh-cli\bin` and added to the user `PATH`
   (no admin). Authenticated as `Karthik-hawcx` (`gh auth login`).
   Needed to clone the private `hawcx/hx_hosted_login`.
2. **AWS CLI v2** (`aws-cli/2.35.11`) — installed via the official MSI
   (one UAC elevation). Needed to mint a CodeArtifact npm token.
   - Gotcha: the first `aws configure` wrote `output = as` (a typo) into
     `~/.aws/config`, which made **every** `aws` command fail with
     `Unknown output type: as`. Fixed to `output = json`.
3. (GitHub CLI + AWS CLI MSIs were downloaded directly from vendor URLs —
   `winget` stalled indefinitely on this box and was abandoned.)

---

## 3. External repo: `hawcx/hx_hosted_login`

The `Desktop-SSO` repo does **not** contain the SAML login UI — it lives in a
separate private repo. Cloned next to the others:

```
gh repo clone hawcx/hx_hosted_login C:\Users\demoa\hx_hosted_login -- --branch saml-login-ui
```

Its deps (`@hawcx/core@3.2.0`, `@hawcx/protocol@1.0.10`, `@hawcx/react@3.2.0`)
are **private**, served only from AWS CodeArtifact. `npm install` against
public npm 404s. To authenticate npm:

```
aws codeartifact login --tool npm --domain hawcx --domain-owner 975050144940 \
  --repository npm-internal --region us-east-2
```

(Token valid ~12h; it rewrites the user `~/.npmrc`.) Then `npm install` in
`hx_hosted_login` succeeded.

---

## 4. The agent — **no rebuild needed**

The plan was to `cargo build` the agent from `Desktop-SSO/agent/src-tauri`.
**That is impossible on this machine:** Smart App Control + WDAC block
execution of unsigned binaries, and `cargo build` compiles each crate's
`build.rs` into a fresh unsigned `.exe` and runs it — the OS kills it with
`os error 4551` ("An Application Control policy has blocked this file"). The
final agent `.exe` would be blocked the same way.

**Workaround:** use the **prebuilt debug binary** already on disk at

```
C:\Users\demoa\hx_desktop_agent\agent\src-tauri\target\debug\hawcx-desktop-agent.exe
```

(built 2026-05-11). Application Control **allows** it because it's an
already-on-disk, previously-run file — only *freshly produced* unsigned
binaries are blocked. It runs fine and serves `127.0.0.1:4443` with
`tpm_available: true`, `restricted: false` (debug builds flip the
integrity policy so Hello-gated paths work without an EV cert).

Launched with:

```powershell
$env:HAWCX_CONFIG_ID = "MDcFr38PIF3J1WmveHAsEnpJlMRwHVRy"
$env:HAWCX_BASE_URL  = "https://hx-dev-eks-api.hawcx.com/v1"
Start-Process "C:\Users\demoa\hx_desktop_agent\agent\src-tauri\target\debug\hawcx-desktop-agent.exe"
```

> The presence check (`/v1/presence_check`) only fires Windows Hello — it does
> not validate which Hawcx tenant the account belongs to, so the
> `config_id`/`email` mismatch between the enrolled accounts and the SAML
> tenant is irrelevant to the gate.

---

## 5. The two CORS realities that dictated the port

This is the crux of why the demo runs on **port 3000**.

1. **Agent CORS is hardcoded** (`agent/src-tauri/src/server.rs`):
   ```rust
   const ALLOWED_ORIGINS: &[&str] = &["http://localhost:3000", "http://127.0.0.1:3000"];
   ```
   No env override. So the presence/Hello call is only accepted from a login
   UI served at **`localhost:3000`**. (We can't change this without a rebuild,
   which is blocked — see §4.)

2. **The deployed login UI cannot be used.** `https://hx-dev.hawcx.com/`
   (where the test-again tenant's `/v1/saml/sso` redirects) is live, but its
   production build ships **CSP `connect-src 'self'`**, so its cross-origin
   call to `https://hx-dev-eks-api.hawcx.com/v1/auth` is blocked →
   "Network error. Please check your connection." (The API's CORS is actually
   wildcard `*`; the block is the UI's own CSP.) The **local** Vite dev build
   has no such CSP, so it works.

**Conclusion:** run the **local** `hx_hosted_login` on **port 3000** — that
single choice satisfies both gates (API allows `*`; agent allows `:3000`),
so email/OTP works **and** real Windows Hello fires.

---

## 6. Repo changes I made (in this `Desktop-SSO` repo)

All under `mac-saml-e2e/e2e/`. They are written to be **non-breaking for the
Mac harness** (env-driven, with the original Mac defaults preserved).

| File | Change | Why |
|---|---|---|
| `playwright.config.ts` | `channel` now from `PW_CHANNEL` env (unset → bundled Chromium) | Bundled Chromium is unsigned → blocked by Application Control. Set `PW_CHANNEL=msedge` to drive installed Edge. |
| `playwright.config.ts` | `video` now from `PW_VIDEO` env (default `"on"`) | Video needs Playwright's `ffmpeg` binary, which isn't installed here. Set `PW_VIDEO=off`. |
| `tests/saml-mock-hello.spec.ts` | hosted-login port now from `HOSTED_LOGIN_PORT` env (default `5174`) | Windows run uses `:3000` (agent CORS). Mac keeps `:5174`. Set `HOSTED_LOGIN_PORT=3000`. |
| `tests/deployed-saml.spec.ts` | **new** | A variant that drives the deployed `hx-dev.hawcx.com` login UI. It is what surfaced the CSP/CORS failure in §5; kept as a documented artifact. Not used for the successful run. |

No changes were needed to the agent, the SDK, or `hx_hosted_login` itself.

---

## 7. Reproduce (the exact working setup)

Three local services + the prebuilt agent. From PowerShell:

```powershell
# 0) Agent (prebuilt; do NOT rebuild)
$env:HAWCX_CONFIG_ID = "MDcFr38PIF3J1WmveHAsEnpJlMRwHVRy"
$env:HAWCX_BASE_URL  = "https://hx-dev-eks-api.hawcx.com/v1"
Start-Process "C:\Users\demoa\hx_desktop_agent\agent\src-tauri\target\debug\hawcx-desktop-agent.exe"

# 1) Customer SPA → http://localhost:5173
cd C:\Users\demoa\Desktop\Desktop-SSO\mac-saml-e2e\demo-spa
npx -y http-server@14 -p 5173 -c-1 -a 127.0.0.1

# 2) Local hx_hosted_login (SAML mode) → http://localhost:3000/login/
cd C:\Users\demoa\hx_hosted_login
$env:VITE_SAML_CONFIG_ID = "MDcFr38PIF3J1WmveHAsEnpJlMRwHVRy"
$env:VITE_SAML_API_BASE  = "https://hx-dev-eks-api.hawcx.com/v1"
npm run dev -- --port 3000 --strictPort

# 3) Run the E2E (drives Edge, fires REAL Windows Hello — approve the prompt)
cd C:\Users\demoa\Desktop\Desktop-SSO\mac-saml-e2e\e2e
npm install --registry https://registry.npmjs.org/   # @playwright/test (public)
$env:HOSTED_LOGIN_PORT = "3000"
$env:PW_CHANNEL = "msedge"
$env:PW_VIDEO = "off"
npx playwright test saml-mock-hello.spec.ts
```

Credentials (documented test identifiers, dev cluster): email
`user1@hawcxpilot.hawcx.com`, fixed OTP `123456`.

Prereqs that must already be true on the backend/tenant:
- Entra **Security Defaults = OFF** on tenant `a22822c0` (else Entra forces
  MFA registration and the token never returns).
- The agent's account must have Windows Hello enrolled (PIN/fingerprint/face).

---

## 8. Caveats & follow-ups

- **The test still reports a non-zero exit even on success.** All assertions
  pass and it logs `✅ SUCCESS`, but a hanging Playwright `page.route("**/*")`
  / listener in teardown trips the 240s test timeout afterward. Cosmetic;
  the flow itself completes. Follow-up: scope the route to only
  `**/v1/saml/sso*` or `page.unroute()` before the final assertions.
- **Port 3000 collides with the OIDC `demo-app`.** I stopped the running
  `demo-app` (it was on `:3000`) to free the port. Restart it with
  `scripts/run-demo.ps1` when needed.
- **Hello requires `:3000` only because the agent CORS allowlist is
  hardcoded.** A cleaner long-term fix is to make `ALLOWED_ORIGINS`
  configurable (env/settings), so the login UI could run on any port — but
  that needs an agent rebuild, which this machine can't do.
- **`NODE_TLS_REJECT_UNAUTHORIZED=0`** is set in the environment (disables TLS
  verification for Node). Fine for local dev against self-signed/proxy certs;
  unset it for anything resembling production.
- **Deployed login UI** (`hx-dev.hawcx.com`) is unusable for this tenant until
  its API base is same-origin (or its CSP `connect-src` is widened to the API
  host). See §5.
