import { defineConfig } from "@playwright/test";

// Headed E2E for the "Sign in with Hawcx SAML" round-trip:
//   SPA (localhost:5173) → Entra → federated → Hawcx login UI → OTP → back to SPA.
// Single worker, generous timeouts (real network + Microsoft redirects), trace+video
// so we can see exactly where it stops if it stumbles.
export default defineConfig({
  testDir: "./tests",
  timeout: 240_000,
  expect: { timeout: 30_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    // Browser channel override. On a machine that enforces Smart App Control /
    // WDAC (e.g. a managed Windows box) Playwright's bundled Chromium is unsigned
    // and gets blocked; set PW_CHANNEL=msedge to drive the installed, signed Edge
    // instead. Unset → Playwright's default bundled Chromium (Mac/Linux dev).
    ...(process.env.PW_CHANNEL ? { channel: process.env.PW_CHANNEL } : {}),
    // Headed by default (watch the Entra round-trip); PW_HEADLESS=1 for CI / no display.
    headless: process.env.PW_HEADLESS === "1",
    viewport: { width: 1280, height: 900 },
    actionTimeout: 30_000,
    navigationTimeout: 60_000,
    screenshot: "on",
    // Video needs Playwright's ffmpeg binary; on locked-down boxes where it
    // isn't installed, set PW_VIDEO=off. Defaults to "on".
    video: process.env.PW_VIDEO === "off" ? "off" : "on",
    trace: "on",
    launchOptions: { slowMo: 250 },
  },
});
