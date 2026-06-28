import { defineConfig } from "@playwright/test";

// Headed E2E for the "Sign in with Hawcx SAML" round-trip:
//   SPA (localhost:5173) → Entra → federated → Hawcx login UI → OTP → back to SPA.
// Single worker, generous timeouts (real network + Microsoft redirects), trace+video
// so we can see exactly where it stops if it stumbles.
export default defineConfig({
  testDir: "./tests",
  testMatch: /saml-mock-hello\.spec\.ts/,
  timeout: 240_000,
  expect: { timeout: 30_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    // Headed by default (watch the Entra round-trip); PW_HEADLESS=1 for CI / no display.
    headless: process.env.PW_HEADLESS === "1",
    viewport: { width: 1280, height: 900 },
    actionTimeout: 30_000,
    navigationTimeout: 60_000,
    screenshot: "on",
    video: "on",
    trace: "on",
    launchOptions: { slowMo: 250 },
  },
});
