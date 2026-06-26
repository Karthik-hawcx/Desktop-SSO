import { test, expect, type Page } from "@playwright/test";

/**
 * SAML SSO on a Mac via hx_hosted_login + a MOCK Windows Hello.
 *
 * Hack-free vs. the old saml-login spec: no localStorage config-id override and
 * no /v1/auth samlReqId injection. Instead:
 *   - hx_hosted_login runs locally (Vite :5174) in SAML mode; the @hawcx SDK
 *     (>=3.2.0) forwards `saml_req_id` natively and the config-id comes from
 *     VITE_SAML_CONFIG_ID (test-again) — both real code paths.
 *   - The mock agent (https://127.0.0.1:4443) stands in for the Windows-only
 *     daemon and auto-approves the presence check (= mock Windows Hello).
 *   - The deployed SAML login UI (hx-dev-eks-api.hawcx.com/login) is rerouted
 *     to the local hosted-login; /v1/* still hits the deployed backend.
 *
 * Prereqs (started outside the test):
 *   - SPA            : http://localhost:5173            (hawcx-saml-demo)
 *   - hosted login   : http://localhost:5174/login/     (VITE_SAML_CONFIG_ID=MDcFr38…, VITE_SAML_API_BASE=…/v1)
 *   - mock agent     : https://127.0.0.1:4443           (mock-agent.mjs)
 *   - Entra Security Defaults OFF on tenant a22822c0.
 */

test.use({ ignoreHTTPSErrors: true }); // accept the mock agent's self-signed 127.0.0.1 cert

const SPA_URL = "http://localhost:5173";
// Port the local hx_hosted_login dev server listens on. Mac mock-Hello harness
// uses 5174; the Windows real-agent run uses 3000 because the agent's CORS
// allowlist is hardcoded to localhost:3000 (so the presence/Hello call is only
// accepted from that origin). Override with HOSTED_LOGIN_PORT=3000.
const HOSTED_LOGIN_PORT = process.env.HOSTED_LOGIN_PORT || "5174";
const HOSTED_LOGIN_LOCAL = `http://localhost:${HOSTED_LOGIN_PORT}/login/`;
const SAML_LOGIN_HOST = "hx-dev-eks-api.hawcx.com"; // deployed SAML_LOGIN_UI_URL host
const TEST_EMAIL = "user1@hawcxpilot.hawcx.com";
const OTP = "123456";
const EXPECTED_ISS =
  "https://login.microsoftonline.com/a22822c0-6d5e-4ebd-89ce-e5585897bbae/v2.0";

function log(m: string) {
  console.log(`[mock-hello-e2e] ${new Date().toISOString().slice(11, 19)} ${m}`);
}
async function shot(p: Page, n: string) {
  await p.screenshot({ path: `artifacts/${n}.png`, fullPage: true }).catch(() => {});
}

test("SAML via hx_hosted_login + mock Windows Hello → Entra id_token", async ({ page }) => {
  // The deployed /v1/saml/sso 302s to the SAML login UI at a cluster-INTERNAL
  // DNS (hx-hosted-login-service.hx-hosted-login.svc) the Mac browser can't
  // resolve. So intercept the /v1/saml/sso request, fetch it WITHOUT following
  // redirects, read its Location (the login-UI URL carrying saml_req_id /
  // saml_callback / login_hint), and send the browser to the LOCAL hosted-login
  // with those same params instead. Everything else passes through.
  await page.route("**/*", async (route) => {
    let u: URL;
    try {
      u = new URL(route.request().url());
    } catch {
      return route.continue();
    }

    if (u.hostname === "hx-dev-eks-api.hawcx.com" && u.pathname === "/v1/saml/sso") {
      const resp = await route.fetch({ maxRedirects: 0 });
      const loc = resp.headers()["location"];
      if (loc) {
        const locUrl = new URL(loc, u.origin);
        const target = `${HOSTED_LOGIN_LOCAL}${locUrl.search}`;
        log(`/v1/saml/sso → reroute login UI to local (${locUrl.search.slice(0, 70)})`);
        return route.fulfill({ status: 302, headers: { location: target } });
      }
      return route.fulfill({ response: resp });
    }

    // Fallback: any direct hit on the login UI host/path → local.
    if (
      u.hostname.includes("hx-hosted-login") ||
      (u.hostname === "hx-dev-eks-api.hawcx.com" && u.pathname === "/login")
    ) {
      log(`reroute ${u.host}${u.pathname} → local`);
      return route.fulfill({ status: 302, headers: { location: `${HOSTED_LOGIN_LOCAL}${u.search}` } });
    }

    return route.continue();
  });

  page.on("framenavigated", (f) => {
    if (f === page.mainFrame()) log(`NAV ${f.url().slice(0, 100)}`);
  });
  page.on("console", (m) => {
    const t = m.text();
    if (/hello|saml|presence|agent|error|config/i.test(t)) log(`page: ${t}`);
  });

  // 1) SPA → "Sign in with Hawcx SAML"
  log("open SPA");
  await page.goto(SPA_URL);
  await expect(page.locator("#signin")).toBeVisible();
  await page.fill("#email", TEST_EMAIL);
  await page.click("#signin");
  await page.waitForURL((u) => u.host !== "localhost:5173", { timeout: 60_000 });
  log(`left SPA → ${page.url().slice(0, 70)}`);

  // 2) Microsoft — federation usually auto-redirects; fill email only if shown
  if (page.url().includes("login.microsoftonline.com")) {
    const email = page.locator('input[type="email"], input[name="loginfmt"]');
    if (await email.first().isVisible().catch(() => false)) {
      await email.first().fill(TEST_EMAIL);
      await page.locator('#idSIButton9, input[type="submit"]').first().click().catch(() => {});
      log("submitted email at Microsoft");
    }
    await page.waitForTimeout(2500);
  }

  // 3) Local hosted-login (rerouted) — SAML mode + mock Hello
  await page.waitForURL((u) => u.host === `localhost:${HOSTED_LOGIN_PORT}`, { timeout: 60_000 });
  await page.waitForLoadState("domcontentloaded").catch(() => {});
  log(`on local hosted-login: ${page.url().slice(0, 90)}`);
  await shot(page, "mh-03-hosted-login");

  // The mock Windows Hello must have fired + verified.
  await expect(page.locator('[data-testid="hello-status"]')).toContainText(/Windows Hello/i, {
    timeout: 15_000,
  });
  log("✓ mock Windows Hello verified on hosted-login");

  // email step (@hawcx SDK component)
  const emailField = page.locator('#identifier, input[type="email"], input[type="text"]').first();
  await expect(emailField).toBeVisible({ timeout: 20_000 });
  await emailField.fill(TEST_EMAIL);
  await page.getByRole("button", { name: /continue|sign in|next/i }).first().click();
  log("submitted email at hosted-login; waiting for OTP");

  // 4) OTP 123456
  await page.waitForTimeout(2500);
  await shot(page, "mh-04-otp");
  const strat = await fillOtp(page, OTP);
  log(`OTP strategy: ${strat}`);
  const verify = page.getByRole("button", { name: /verify|continue|submit|sign in/i });
  if (await verify.first().isVisible().catch(() => false)) {
    await verify.first().click().catch(() => {});
  }
  log("OTP submitted; waiting for assertion → Entra → SPA");

  // 5) Entra interstitials (consent / KMSI) → back to SPA
  const handleMsInterstitial = async () => {
    if (!page.url().includes("microsoftonline.com") && !page.url().includes("login.live.com")) return;
    const candidates = [
      'input[type="submit"][value="Accept"]',
      'button:has-text("Accept")',
      'input[type="submit"][value="Yes"]',
      'button:has-text("Yes")',
      "#idSIButton9",
      'button:has-text("Continue")',
    ];
    for (const sel of candidates) {
      const el = page.locator(sel).first();
      if (await el.isVisible().catch(() => false)) {
        log(`MS interstitial: ${sel}`);
        await el.click().catch(() => {});
        await page.waitForTimeout(2000);
        return;
      }
    }
  };

  log("waiting to return to SPA");
  for (let i = 0; i < 15; i++) {
    if (page.url().includes("localhost:5173")) break;
    await handleMsInterstitial();
    const back = await page
      .waitForURL((u) => u.host === "localhost:5173", { timeout: 6_000 })
      .then(() => true)
      .catch(() => false);
    if (back) break;
    log(`iter ${i}: at ${page.url().slice(0, 70)}`);
  }
  await page.waitForLoadState("networkidle").catch(() => {});
  await shot(page, "mh-05-spa-result");

  // 6) SPA signed-in with the Entra id_token
  await expect(page.locator("#signed-in")).toBeVisible({ timeout: 30_000 });
  const claims = await page.locator("#claims-json").innerText();
  log(`claims:\n${claims}`);
  expect(claims).toContain(EXPECTED_ISS);
  expect(claims.toLowerCase()).toContain("user1@hawcxpilot.hawcx.com");
  log("✅ SUCCESS — SAML SSO via hx_hosted_login + mock Windows Hello → Entra id_token");
});

async function fillOtp(page: Page, code: string): Promise<string> {
  const single = page.locator(
    'input[autocomplete="one-time-code"], input[inputmode="numeric"]:not([maxlength="1"]), input[name*="otp" i], input[name*="code" i]',
  );
  if (await single.first().isVisible().catch(() => false)) {
    await single.first().fill(code);
    return "single-field";
  }
  const boxes = page.locator('input[maxlength="1"]');
  const n = await boxes.count().catch(() => 0);
  if (n >= code.length) {
    for (let i = 0; i < code.length; i++) await boxes.nth(i).fill(code[i]);
    return `${n}-boxes`;
  }
  const any = page.locator('input[type="text"]:visible, input[type="tel"]:visible').first();
  if (await any.isVisible().catch(() => false)) {
    await any.fill(code);
    return "fallback-input";
  }
  return "NONE-FOUND";
}
