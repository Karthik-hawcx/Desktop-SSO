import { test, expect, type Page } from "@playwright/test";

/**
 * SAML SSO against the DEPLOYED hosted login UI.
 *
 * The test-again tenant's SAML_LOGIN_UI_URL already points at the PUBLIC
 * https://hx-dev.hawcx.com/ — so NO request interception / reroute is needed
 * (unlike the Mac mock-Hello spec). We just follow the real redirects and
 * drive the documented test credentials.
 *
 * Windows Hello is best-effort: the prebuilt agent's CORS only allows
 * localhost:3000, so the deployed origin can't reach the agent. The gate is
 * non-blocking, so the SAML flow still completes; we log hello-status if
 * present but don't fail on it.
 */

test.use({ ignoreHTTPSErrors: true });

const SPA_URL = "http://localhost:5173";
const LOGIN_HOST = "hx-dev.hawcx.com";
const TEST_EMAIL = "user1@hawcxpilot.hawcx.com";
const OTP = "123456";
const EXPECTED_ISS =
  "https://login.microsoftonline.com/a22822c0-6d5e-4ebd-89ce-e5585897bbae/v2.0";

function log(m: string) {
  console.log(`[deployed-saml] ${new Date().toISOString().slice(11, 19)} ${m}`);
}
async function shot(p: Page, n: string) {
  await p.screenshot({ path: `artifacts/${n}.png`, fullPage: true }).catch(() => {});
}

test("SAML via DEPLOYED hosted login → Entra id_token", async ({ page }) => {
  page.on("framenavigated", (f) => {
    if (f === page.mainFrame()) log(`NAV ${f.url().slice(0, 100)}`);
  });
  page.on("console", (m) => {
    const t = m.text();
    if (/hello|saml|presence|agent|error|config|network|fetch/i.test(t)) log(`page: ${t.slice(0, 160)}`);
  });

  // 1) SPA → "Sign in with Hawcx SAML"
  log("open SPA");
  await page.goto(SPA_URL);
  await expect(page.locator("#signin")).toBeVisible();
  await page.fill("#email", TEST_EMAIL);
  await page.click("#signin");
  await page.waitForURL((u) => u.host !== "localhost:5173", { timeout: 60_000 });
  log(`left SPA → ${page.url().slice(0, 80)}`);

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

  // 3) Land on the deployed hosted login (hx-dev.hawcx.com)
  await page.waitForURL((u) => u.hostname === LOGIN_HOST, { timeout: 60_000 });
  await page.waitForLoadState("domcontentloaded").catch(() => {});
  log(`on deployed hosted-login: ${page.url().slice(0, 90)}`);
  await shot(page, "dep-01-hosted-login");

  // Hello gate is best-effort (deployed origin can't reach the localhost:3000-only agent).
  const hello = page.locator('[data-testid="hello-status"]');
  if (await hello.first().isVisible().catch(() => false)) {
    log(`hello-status: "${(await hello.first().innerText().catch(() => "")).slice(0, 80)}"`);
  } else {
    log("no hello-status element on deployed UI");
  }

  // 4) Email step — fill the Email textbox specifically, then Continue.
  const emailField = page.getByRole("textbox", { name: /email/i }).first();
  await expect(emailField).toBeVisible({ timeout: 20_000 });
  await emailField.fill(TEST_EMAIL);
  await page.getByRole("button", { name: /continue|sign in|next/i }).first().click();
  log("clicked Continue on email; waiting for OTP screen or error");

  // Wait for EITHER the OTP UI to appear OR a visible error. The email textbox
  // disappearing (or an OTP-style input appearing) signals we advanced.
  const errorBanner = page.getByText(/network error|something went wrong|try again/i);
  const otpInput = page.locator(
    'input[autocomplete="one-time-code"], input[inputmode="numeric"], input[maxlength="1"], input[name*="otp" i], input[name*="code" i]',
  );
  const advanced = await Promise.race([
    otpInput.first().waitFor({ state: "visible", timeout: 25_000 }).then(() => "otp").catch(() => null),
    errorBanner.first().waitFor({ state: "visible", timeout: 25_000 }).then(() => "error").catch(() => null),
  ]);
  await shot(page, "dep-02-after-email");
  if (advanced === "error") {
    const msg = await errorBanner.first().innerText().catch(() => "(unknown)");
    throw new Error(`Login UI rejected email step: "${msg}". Deployed UI may not be wired to the test-again tenant API.`);
  }
  log(`OTP screen detected (${advanced})`);

  // 5) OTP 123456 — fill only real OTP inputs (never the email textbox).
  const strat = await fillOtp(page, OTP);
  log(`OTP strategy: ${strat}`);
  if (strat === "NONE-FOUND") throw new Error("Could not locate an OTP input.");
  const verify = page.getByRole("button", { name: /verify|continue|submit|sign in/i });
  if (await verify.first().isVisible().catch(() => false)) {
    await verify.first().click().catch(() => {});
  }
  log("OTP submitted; waiting for assertion → Entra → SPA");

  // 6) Entra interstitials (consent / KMSI) → back to SPA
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
  await shot(page, "dep-03-spa-result");

  // 7) SPA signed-in with the Entra id_token
  await expect(page.locator("#signed-in")).toBeVisible({ timeout: 30_000 });
  const claims = await page.locator("#claims-json").innerText();
  log(`claims:\n${claims}`);
  expect(claims).toContain(EXPECTED_ISS);
  expect(claims.toLowerCase()).toContain("user1@hawcxpilot.hawcx.com");
  log("✅ SUCCESS — SAML SSO via DEPLOYED hosted login → Entra id_token");
});

async function fillOtp(page: Page, code: string): Promise<string> {
  const boxes = page.locator('input[maxlength="1"]');
  const n = await boxes.count().catch(() => 0);
  if (n >= code.length) {
    for (let i = 0; i < code.length; i++) await boxes.nth(i).fill(code[i]);
    return `${n}-boxes`;
  }
  const single = page.locator(
    'input[autocomplete="one-time-code"], input[inputmode="numeric"]:not([maxlength="1"]), input[name*="otp" i], input[name*="code" i]',
  );
  if (await single.first().isVisible().catch(() => false)) {
    await single.first().fill(code);
    return "single-field";
  }
  return "NONE-FOUND";
}
