import { type Page, expect, test } from "@playwright/test";

/**
 * Headed E2E for the "Sign in with Hawcx SAML" relying-party flow.
 *
 * Drives the full RP round trip against a LIVE deployment:
 *   ACME demo (SAML tab) → MSAL → Microsoft Entra → (federated hawcxpilot.hawcx.com)
 *   → Hawcx hosted login (hx-dev-eks-api.hawcx.com/login) → OTP → SAML assertion
 *   → Entra → back to the demo with an Entra-issued ID token.
 *
 * See playwright.saml.config.ts for env knobs. The OTP is the fixed test value
 * (123456), so it runs unattended. The desktop-agent presence gate degrades
 * gracefully when no agent is reachable (CI / no Windows Hello).
 *
 * Run:  npm run test:e2e:saml   (PW_HEADLESS=1 for headless)
 */

const BASE_URL = process.env.E2E_SAML_BASE_URL ?? "https://hx-dev-demo-hosted.hawcx.com";
const EMAIL = process.env.E2E_SAML_EMAIL ?? "user1@hawcxpilot.hawcx.com";
const OTP = process.env.E2E_SAML_OTP ?? "123456";
const ENTRA_TENANT = process.env.E2E_SAML_ENTRA_TENANT ?? "a22822c0-6d5e-4ebd-89ce-e5585897bbae";
const HOSTED_LOGIN_HOST = process.env.E2E_SAML_HOSTED_HOST ?? "hx-dev-eks-api.hawcx.com";

const APP_HOST = new URL(BASE_URL).host;

function log(m: string) {
  console.log(`[saml-signin-e2e] ${new Date().toISOString().slice(11, 19)} ${m}`);
}

test("Sign in with Hawcx SAML — RP → Entra → hosted login → Entra id_token", async ({ page }) => {
  page.on("framenavigated", (f) => {
    if (f === page.mainFrame()) log(`NAV ${f.url().slice(0, 90)}`);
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

  // 2) Microsoft — federation usually auto-redirects via login_hint; fill if shown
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

  // 3) Hawcx hosted login (deployed) — email + OTP
  await page.waitForURL((u) => u.host === HOSTED_LOGIN_HOST, { timeout: 60_000 });
  log(`on hosted login: ${page.url().slice(0, 90)}`);
  const idField = page.locator('#identifier, input[type="email"], input[type="text"]').first();
  await expect(idField).toBeVisible({ timeout: 30_000 });
  await idField.fill(EMAIL);
  await page.getByRole("button", { name: /continue|sign in|next/i }).first().click();
  log("submitted email at hosted login; waiting for OTP");

  await page.waitForTimeout(2500);
  const strat = await fillOtp(page, OTP);
  log(`OTP strategy: ${strat}`);
  const verify = page.getByRole("button", { name: /verify|continue|submit|sign in/i });
  if (await verify.first().isVisible().catch(() => false)) await verify.first().click().catch(() => {});
  log("OTP submitted; waiting for assertion → Entra → app");

  // 4) Entra interstitials (consent / KMSI) → back to the app
  for (let i = 0; i < 15; i++) {
    if (page.url().includes(APP_HOST)) break;
    await handleMsInterstitial(page);
    const back = await page
      .waitForURL((u) => u.host === APP_HOST, { timeout: 6_000 })
      .then(() => true)
      .catch(() => false);
    if (back) break;
    log(`iter ${i}: at ${page.url().slice(0, 70)}`);
  }
  await page.waitForLoadState("networkidle").catch(() => {});

  // 5) Back at the app: signed in with the Entra-issued ID token
  await expect(page.getByTestId("saml-signed-in")).toBeVisible({ timeout: 30_000 });
  const iss = await page.getByTestId("saml-iss").innerText();
  const email = await page.getByTestId("saml-email").innerText();
  log(`iss=${iss}  email=${email}`);
  expect(iss).toContain(ENTRA_TENANT);
  expect(email.toLowerCase()).toContain(EMAIL.toLowerCase());
  log("✅ SUCCESS — Sign in with Hawcx SAML → Entra id_token");
});

async function handleMsInterstitial(page: Page) {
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
      await el.click().catch(() => {});
      await page.waitForTimeout(2000);
      return;
    }
  }
}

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
