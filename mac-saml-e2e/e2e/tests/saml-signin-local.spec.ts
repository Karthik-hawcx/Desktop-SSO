import { test, expect, type Page } from "@playwright/test";

/**
 * SAML SSO on Windows with the REAL Hawcx Desktop Agent — paused at the
 * hosted login to confirm Windows Hello fires automatically.
 *
 * Why this lives alongside deployed-saml.spec.ts and saml-mock-hello.spec.ts:
 * the prebuilt agent's CORS allowlist is `localhost:3000 + 127.0.0.1:3000`
 * only, so the deployed origin (hx-dev-eks-api.hawcx.com) can't reach the
 * agent without rebuilding it. This test serves the hosted-login SPA
 * LOCALLY at http://localhost:3000 so the SPA's useDesktopPresence probe
 * lands on an allowlisted origin. The SAML chain (demo → MSAL → Entra →
 * hx_auth) still hits the deployed APIs; we just rewrite the final hop
 * to localhost.
 *
 * Prereqs (started outside the test):
 *   - SPA            : https://hx-dev-demo-hosted.hawcx.com (deployed)
 *                      or local SPA on :5173 if you have one running
 *   - hosted login   : http://localhost:3000/login/        (hx_hosted_login)
 *                        cd hx_hosted_login
 *                        VITE_PROXY_TARGET=https://hx-dev-eks-api.hawcx.com \
 *                          npx vite --port 3000
 *   - desktop agent  : https://127.0.0.1:4443              (real Hawcx agent
 *                      running on Windows; cert trusted in LocalMachine\Root)
 *
 * Test:
 *   1. Drive the SAML chain from the deployed demo
 *   2. When hx_auth 302s to hx-dev-eks-api.hawcx.com/login/?<params>,
 *      capture the SAML query string and rewrite navigation to
 *      http://localhost:3000/login/?<same params>
 *   3. Wait at the local hosted login for the agent to fire Hello
 *   4. Approve the OS-level Hello prompt to make the test go green
 */

test.use({ ignoreHTTPSErrors: true }); // accept the agent's self-signed 127.0.0.1 cert

const BASE_URL = process.env.E2E_SAML_BASE_URL ?? "https://hx-dev-demo-hosted.hawcx.com";
const EMAIL = process.env.E2E_SAML_EMAIL ?? "user1@hawcxpilot.hawcx.com";
const DEPLOYED_HOSTED_HOST = process.env.E2E_DEPLOYED_HOSTED_HOST ?? "hx-dev-eks-api.hawcx.com";
const LOCAL_HOSTED_URL = process.env.E2E_LOCAL_HOSTED ?? "http://localhost:3000/login/";

const APP_HOST = new URL(BASE_URL).host;

function log(m: string) {
  console.log(`[saml-local-real-hello] ${new Date().toISOString().slice(11, 19)} ${m}`);
}

test("SAML — RP → Entra → LOCAL hosted login on :3000 → real Windows Hello fires", async ({ page }) => {
  page.on("framenavigated", (f) => {
    if (f === page.mainFrame()) log(`NAV ${f.url().slice(0, 100)}`);
  });
  page.on("request", (r) => {
    if (r.url().includes(":4443")) log(`AGENT REQ ${r.method()} ${r.url()}`);
  });
  page.on("response", (r) => {
    if (r.url().includes(":4443")) log(`AGENT RES ${r.status()} ${r.url()}`);
  });
  page.on("requestfailed", (r) => {
    if (r.url().includes(":4443")) {
      log(`AGENT FAIL ${r.method()} ${r.url()} — ${r.failure()?.errorText}`);
    }
  });
  page.on("console", (m) => {
    const t = m.text();
    if (/hawcx|desktop|presence|hello|agent|crypto|saml/i.test(t)) {
      log(`CONSOLE[${m.type()}] ${t.slice(0, 180)}`);
    }
  });

  // 1) Customer app → SAML tab → Sign in
  log(`open ${BASE_URL}`);
  await page.goto(BASE_URL);
  await page.getByTestId("flow-saml-tab").click();
  const emailInput = page.getByTestId("saml-email-input");
  await expect(emailInput).toBeVisible({ timeout: 20_000 });
  await emailInput.fill(EMAIL);
  await page.getByTestId("saml-signin-btn").click();
  log("clicked Sign in with Hawcx SAML");

  // 2) Microsoft federation usually auto-redirects via login_hint
  await page.waitForURL((u) => u.host !== APP_HOST, { timeout: 60_000 });
  if (page.url().includes("login.microsoftonline.com")) {
    const e = page.locator('input[type="email"], input[name="loginfmt"]');
    if (await e.first().isVisible().catch(() => false)) {
      await e.first().fill(EMAIL);
      await page.locator('#idSIButton9, input[type="submit"]').first().click().catch(() => {});
      log("submitted email at Microsoft");
    }
    await page.waitForTimeout(2500);
  }

  // 3) Land on the DEPLOYED hosted-login, capture SAML query params, then
  //    rewrite to the LOCAL vite SPA on :3000 (agent CORS allowlist).
  await page.waitForURL((u) => u.host === DEPLOYED_HOSTED_HOST, { timeout: 60_000 });
  const deployedUrl = new URL(page.url());
  log(`on DEPLOYED hosted-login: ${page.url().slice(0, 90)}`);
  const samlParams = deployedUrl.search; // leading "?"
  const localTarget = LOCAL_HOSTED_URL + samlParams;
  log(`rewriting → ${localTarget.slice(0, 100)}`);
  await page.goto(localTarget);
  await page.waitForLoadState("domcontentloaded").catch(() => {});
  log(`on LOCAL hosted-login: ${page.url().slice(0, 90)}`);

  // 4) Wait up to 2 minutes for Hello status — the user must approve the
  //    OS-level Hello prompt physically. Playwright can't drive the
  //    biometric dialog.
  log("waiting up to 2 MINUTES for Hello. APPROVE THE HELLO PROMPT when it appears.");
  const helloStatus = page.getByTestId("hello-status");
  try {
    await expect(helloStatus).toContainText(/Verified with Windows Hello/i, { timeout: 120_000 });
    log("✅ SUCCESS — real Windows Hello verified via agent on local origin");
  } catch {
    const seen = await helloStatus.innerText().catch(() => "(no hello-status element)");
    log(`✗ Hello did NOT verify within 2 minutes. Last status: ${seen.slice(0, 200)}`);
    throw new Error(`Hello did not fire. Last UI status: ${seen}`);
  }
});
