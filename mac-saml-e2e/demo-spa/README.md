# Customer demo SPA — "Sign in with Hawcx SAML"

A zero-build single-page app that plays the **customer/relying-party** in the SAML
demo. It speaks only OIDC (Auth Code + PKCE via MSAL) to **Microsoft Entra**; the
Hawcx hop is transparent. When the user signs in with a **federated-domain** email
(`@hawcxpilot.hawcx.com`), Entra routes the login to Hawcx and returns an
**Entra-issued ID token** to this app.

## Run
```bash
python3 -m http.server 5173      # then open http://localhost:5173
```
The port **must be 5173** — it matches the SPA redirect URI registered on the
Entra app registration (`Karthik-demo`).

## Config (top of `index.html`)
- `clientId`  : `2593bbbb-84d8-48d7-905d-a831e7548c75`  (Entra app reg "Karthik-demo")
- `tenantId`  : `a22822c0-6d5e-4ebd-89ce-e5585897bbae`  (Entra directory/tenant)
- `redirectUri`: `http://localhost:5173`
- `scopes`    : `openid profile email`

See `../README.md` for the full end-to-end setup (mock agent + hosted login + this SPA).
