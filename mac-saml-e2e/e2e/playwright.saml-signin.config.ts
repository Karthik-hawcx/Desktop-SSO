import { defineConfig } from "@playwright/test";

/**
 * Standalone config for the "Sign in with Hawcx SAML" relying-party E2E
 * (tests/saml-signin.spec.ts). Targets a LIVE deployment — no local servers,
 * no mock agent. Headed by default; PW_HEADLESS=1 for headless.
 *
 * Run:  npx playwright test -c playwright.saml-signin.config.ts
 *
 * Env knobs (defaults target the dev-demo-hosted deployment):
 *   E2E_SAML_BASE_URL      default https://hx-dev-demo-hosted.hawcx.com
 *   E2E_SAML_EMAIL         default user1@hawcxpilot.hawcx.com
 *   E2E_SAML_OTP           default 123456
 *   E2E_SAML_ENTRA_TENANT  default a22822c0-… (asserted in the id_token iss)
 *   E2E_SAML_HOSTED_HOST   default hx-dev-eks-api.hawcx.com
 */
export default defineConfig({
  testDir: "./tests",
  testMatch: /saml-signin\.spec\.ts/,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 180_000,
  expect: { timeout: 20_000 },
  reporter: [["list"]],
  use: {
    baseURL: process.env.E2E_SAML_BASE_URL ?? "https://hx-dev-demo-hosted.hawcx.com",
    headless: process.env.PW_HEADLESS === "1",
    viewport: { width: 1280, height: 900 },
    screenshot: "only-on-failure",
    video: "retain-on-failure",
    trace: "retain-on-failure",
    actionTimeout: 30_000,
    navigationTimeout: 60_000,
  },
});
