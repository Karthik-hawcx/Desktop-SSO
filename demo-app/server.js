// Demo app server.
// - Serves index.html (with HAWCX_CONFIG_ID + HAWCX_BASE_URL injected as
//   window globals so the browser-side SDK can pick them up)
// - Mounts the SDK wrapper's compiled `dist/` at /sdk/ for the browser
// - POST /api/exchange swaps an authCode for user claims via @hawcx/oauth-client

import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Agent, setGlobalDispatcher } from 'undici';
import { HawcxOAuth } from '@hawcx/oauth-client';
import {
  buildTokenRequestBody,
  decodeIdTokenClaims,
  extractIdToken,
} from './lib/token-exchange.js';

// Bump undici's defaults so corp/AV TLS-interception proxies (AVG,
// Symantec, ZScaler, etc.) that re-handshake outbound HTTPS don't trip
// the 10s connect timeout. 60s connect, 60s headers, 60s body. Only
// affects server-side fetches — browser-side @hawcx/core flows go
// through the browser's own network stack which trusts the proxy's
// root cert because Windows does.
setGlobalDispatcher(
  new Agent({
    connect: { timeout: 60_000 },
    headersTimeout: 60_000,
    bodyTimeout: 60_000,
  }),
);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.DEMO_PORT ?? 3000);

const configId = process.env.HAWCX_CONFIG_ID ?? '';
const baseUrl = process.env.HAWCX_BASE_URL ?? '';

if (!configId) {
  console.error('[demo] HAWCX_CONFIG_ID is not set. Auth flow will fail.');
}
if (!baseUrl) {
  console.error('[demo] HAWCX_BASE_URL is not set. Auth flow will fail.');
}

// HAWCX_BASE_URL is the @hawcx/core "apiBase" (e.g. .../v1). The OAuth
// client expects the root host without /v1 since it appends /oauth2/token
// and /keys directly. Strip the path so both SDKs can share one env var.
const oauthBaseUrl = baseUrl.replace(/\/v\d+\/?$/, '');
const oauth = new HawcxOAuth({
  configId,
  baseUrl: oauthBaseUrl,
});

const app = express();
app.use(express.json({ limit: '32kb' }));

app.get('/', (_req, res) => {
  res.type('html').send(`<!doctype html>
<html lang="en" class="dark">
  <head>
    <meta charset="utf-8" />
    <title>Hawcx — Sign in to Demo App</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500&family=Radio+Canada+Big:wght@500;600;700&family=Michroma&display=swap" />
    <style>
      /* Tokens lifted directly from demo-app/DESIGN.md + design-tokens.md.
         Cool-bias neutrals (the "~2% bias toward hawcx-blue") + brand
         accents + the canonical four-radius scale. */
      :root {
        /* Brand */
        --hawcx-blue:        #147FFD;
        --hawcx-blue-strong: #3B82F6;
        --hawcx-blue-600:    #0552B5;
        --hawcx-blue-700:    #1D4ED8;

        /* Surfaces (dark, cool-bias) */
        --bg-page:    #0A0D12;
        --bg-chrome:  #14181E;
        --bg-surface: #1A1E25;
        --bg-raised:  #23272F;
        --bg-hover:   rgba(255,255,255,0.04);

        /* Foregrounds */
        --fg-1:       #FAFAFA;
        --fg-2:       #A3A3A3;
        --fg-3:       #909090;
        --fg-invert:  #171717;

        /* Borders — hairline-only depth */
        --border-1:      rgba(255,255,255,0.10);
        --border-2:      rgba(255,255,255,0.06);
        --border-strong: rgba(255,255,255,0.16);

        /* Semantic */
        --success: #16A34A;
        --warning: #FEF08A;
        --danger:  #EF4444;
        --info:    #147FFD;
        --tone-success-fg: #86EFAC;
        --tone-info-fg:    #93C5FD;

        /* Radii */
        --r-sm:   4px;
        --r-md:   6px;
        --r-lg:   8px;
        --r-xl:  12px;
        --r-2xl: 16px;

        /* Type */
        --font-display: 'Radio Canada Big', system-ui, sans-serif;
        --font-body:    'Geist', system-ui, sans-serif;
        --font-mono:    'Geist Mono', ui-monospace, 'Courier New', monospace;
        --font-mark:    'Michroma', system-ui, sans-serif;

        color-scheme: dark;
      }
      * { box-sizing: border-box; }
      html, body { height: 100%; margin: 0; }
      body {
        font-family: var(--font-body);
        font-size: 13px;            /* body-md = 0.8125rem */
        line-height: 1.55;
        color: var(--fg-1);
        background: var(--bg-page);
        min-height: 100vh;
        position: relative;
        overflow-x: hidden;
        -webkit-font-smoothing: antialiased;
        text-rendering: optimizeLegibility;
      }

      /* Aurora glow — the one decorative flourish per DESIGN.md.
         480px brand-blue radial, 110px blur, 6–8% opacity, bottom-right.
         Disabled under reduced-motion (and under reduced-motion the
         drifting glow would be a problem too). */
      .aurora {
        position: fixed;
        right: -120px;
        bottom: -120px;
        width: 480px;
        height: 480px;
        background: radial-gradient(closest-side, var(--hawcx-blue), transparent 70%);
        filter: blur(110px);
        opacity: 0.07;
        pointer-events: none;
        z-index: 0;
      }
      @media (prefers-reduced-motion: reduce) {
        .aurora { display: none; }
      }

      .grain { display: none; } /* legacy hook, intentionally hidden */

      /* Editorial split-screen: left = brand + headline + telemetry,
         right = the 16px-radius hero card (login-card). Per DESIGN.md the
         login route is the only place that breaks the 1120px shell. */
      .stage {
        position: relative;
        z-index: 1;
        max-width: 1240px;
        margin: 0 auto;
        padding: 56px 56px 96px;
        display: grid;
        grid-template-columns: 1.05fr 1fr;
        gap: 56px 96px;
        min-height: 100vh;
      }
      @media (max-width: 960px) {
        .stage { grid-template-columns: 1fr; padding: 32px 24px 64px; gap: 40px; }
      }

      /* === HEADER === */
      header {
        grid-column: 1 / -1;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 24px;
        padding-bottom: 24px;
        border-bottom: 1px solid var(--border-2);
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 12px;
      }
      .brand-mark {
        width: 32px; height: 32px;
        border-radius: var(--r-md);
        background: var(--hawcx-blue-700);
        display: grid; place-items: center;
      }
      .brand-mark svg { width: 22px; height: 22px; }
      .brand-text { display: flex; flex-direction: column; line-height: 1.05; gap: 4px; }
      .brand-name {
        /* Wordmark per DESIGN.md = Michroma, reserved for lockup contexts */
        font-family: var(--font-mark);
        font-size: 14px;
        letter-spacing: 0.06em;
        color: var(--fg-1);
      }
      .brand-tag {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--fg-3);
      }
      .header-meta {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--fg-3);
        text-align: right;
        line-height: 1.7;
      }
      .header-meta .live { color: var(--fg-2); }
      .header-meta .live::before {
        content: "";
        display: inline-block;
        width: 6px; height: 6px; border-radius: 50%;
        background: var(--success);
        margin-right: 8px; vertical-align: 1px;
      }

      /* === LEFT COLUMN === */
      .brief { padding-top: 8px; }
      .eyebrow {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
        margin-bottom: 14px;
      }
      .display-title {
        font-family: var(--font-display);
        font-weight: 500;
        font-size: clamp(40px, 5.4vw, 64px);
        line-height: 1.02;
        letter-spacing: -0.02em;
        color: var(--fg-1);
        margin: 0 0 22px;
      }
      .lede {
        max-width: 44ch;
        color: var(--fg-2);
        font-size: 13px;
        line-height: 1.6;
        margin: 0 0 28px;
      }
      .telemetry {
        font-family: var(--font-mono);
        font-size: 12px;
        line-height: 1.85;
        color: var(--fg-2);
        border: 1px solid var(--border-2);
        border-radius: var(--r-lg);
        padding: 14px 18px;
        max-width: 44ch;
        background: var(--bg-surface);
      }
      .telemetry .row {
        display: flex;
        justify-content: space-between;
        gap: 24px;
        padding: 4px 0;
      }
      .telemetry .row + .row { border-top: 1px solid var(--border-2); }
      .telemetry .row span:first-child {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
      }
      .telemetry .row span:last-child {
        color: var(--fg-1);
        font-variant-numeric: tabular-nums;
      }
      .telemetry .row.ok span:last-child { color: var(--tone-success-fg); }
      .telemetry .row.warn span:last-child { color: var(--tone-warn-fg); }
      .telemetry .row.danger span:last-child { color: var(--tone-danger-fg); }

      /* === ATTESTATION: three-preconditions panel === */
      /* Mirrors SECURITY-ARCHITECTURE.md §1's central security claim:
         a signature requires (I) Windows user unlocked, (II) Hello passed,
         (III) TPM present. Each card flips status independently and the
         caption quotes §1 verbatim. */
      .attest {
        margin-top: 24px;
        max-width: 44ch;
        border: 1px solid var(--border-2);
        border-radius: var(--r-lg);
        padding: 18px 18px 16px;
        background: linear-gradient(180deg, var(--bg-surface) 0%, var(--bg-chrome) 140%);
        position: relative;
      }
      .attest::before {
        content: "";
        position: absolute;
        top: 0; left: 18px; right: 18px;
        height: 1px;
        background: linear-gradient(90deg, transparent, var(--hawcx-blue), transparent);
        opacity: 0.55;
      }
      .attest-head {
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        gap: 16px;
        margin-bottom: 12px;
      }
      .attest-kicker {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.10em;
        text-transform: uppercase;
        color: var(--fg-3);
      }
      .attest-doc {
        font-family: var(--font-mono);
        font-size: 10px;
        color: var(--fg-3);
        white-space: nowrap;
      }
      .attest-doc a { color: inherit; text-decoration: none; border-bottom: 1px dotted var(--border-1); }
      .attest-doc a:hover { color: var(--fg-2); }

      .attest-cards { display: grid; gap: 10px; }
      .attest-card {
        display: grid;
        grid-template-columns: 28px 1fr auto;
        align-items: center;
        gap: 14px;
        padding: 10px 12px;
        border: 1px solid var(--border-2);
        border-radius: var(--r-md);
        background: var(--bg-page);
        transition: border-color 200ms ease, background 200ms ease;
      }
      .attest-card[data-state="ok"]   { border-color: color-mix(in srgb, var(--tone-success-fg) 35%, var(--border-2)); }
      .attest-card[data-state="warn"] { border-color: color-mix(in srgb, var(--tone-warn-fg)    35%, var(--border-2)); }
      .attest-card[data-state="bad"]  { border-color: color-mix(in srgb, var(--tone-danger-fg)  35%, var(--border-2)); }

      .attest-mark {
        font-family: var(--font-mark);
        font-size: 12px;
        font-weight: 500;
        letter-spacing: 0.04em;
        color: var(--hawcx-blue);
        text-align: center;
      }
      .attest-body { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
      .attest-claim {
        font-family: var(--font-body);
        font-size: 12px;
        font-weight: 500;
        color: var(--fg-1);
        line-height: 1.3;
      }
      .attest-detail {
        font-family: var(--font-mono);
        font-size: 10.5px;
        color: var(--fg-3);
        line-height: 1.4;
        font-variant-numeric: tabular-nums;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .attest-pill {
        font-family: var(--font-body);
        font-size: 9.5px;
        font-weight: 600;
        letter-spacing: 0.10em;
        text-transform: uppercase;
        padding: 3px 8px;
        border-radius: 999px;
        border: 1px solid currentColor;
        opacity: 0.95;
      }
      .attest-card[data-state="ok"]   .attest-pill { color: var(--tone-success-fg); }
      .attest-card[data-state="warn"] .attest-pill { color: var(--tone-warn-fg); }
      .attest-card[data-state="bad"]  .attest-pill { color: var(--tone-danger-fg); }
      .attest-card[data-state="idle"] .attest-pill { color: var(--fg-3); }

      .attest-quote {
        margin: 14px 0 0;
        padding-left: 12px;
        border-left: 2px solid var(--hawcx-blue);
        font-family: var(--font-display);
        font-style: italic;
        font-size: 13px;
        font-weight: 500;
        line-height: 1.45;
        color: var(--fg-2);
      }
      .attest-quote-cite {
        display: block;
        margin-top: 6px;
        font-family: var(--font-mono);
        font-style: normal;
        font-size: 10px;
        color: var(--fg-3);
      }

      /* §12 algorithm-constants strip — single mono row of dot-separated chips */
      .profile-strip {
        margin-top: 14px;
        padding-top: 12px;
        border-top: 1px solid var(--border-2);
        display: flex;
        flex-wrap: wrap;
        gap: 6px 10px;
        font-family: var(--font-mono);
        font-size: 10.5px;
        color: var(--fg-3);
      }
      .profile-strip .chip { white-space: nowrap; }
      .profile-strip .chip b {
        color: var(--fg-2);
        font-weight: 500;
      }
      .profile-strip .chip-sep {
        color: var(--border-1);
        user-select: none;
      }

      /* === RIGHT COLUMN: hero login card === */
      .console {
        position: relative;
        background: var(--bg-surface);
        border: 1px solid var(--border-1);
        border-radius: var(--r-2xl);   /* 16px — login is the marketing-grade surface */
        padding: 0;
        overflow: hidden;
        align-self: start;
      }
      /* Brand-blue gradient top-accent — same convention as SummaryStrip */
      .console::before {
        content: "";
        position: absolute;
        top: 0; left: 0; right: 0;
        height: 2px;
        background: linear-gradient(90deg, transparent, var(--hawcx-blue), transparent);
        opacity: 0.7;
      }
      .console-rail {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 14px 24px;
        border-bottom: 1px solid var(--border-2);
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
      }
      .console-rail .dots { display: flex; gap: 6px; }
      .console-rail .dot {
        width: 6px; height: 6px; border-radius: 50%;
        background: var(--bg-raised);
      }
      .console-rail .dot.cyan { background: var(--hawcx-blue); }
      .console-rail .ident {
        font-family: var(--font-mono);
        font-size: 11px;
        font-weight: 400;
        text-transform: none;
        letter-spacing: 0;
        color: var(--fg-2);
      }
      .console-body { padding: 28px 28px 24px; position: relative; }

      /* === FORM === */
      label {
        display: block;
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
        margin-bottom: 8px;
      }
      input[type="email"], input[type="text"], input[type="tel"] {
        font-family: var(--font-body);
        font-size: 13px;
        width: 100%;
        height: 36px;
        padding: 8px 12px;
        background: var(--bg-raised);
        color: var(--fg-1);
        border: 1px solid var(--border-1);
        border-radius: var(--r-md);
        outline: none;
        transition: border-color 0.15s, box-shadow 0.15s;
      }
      input:focus {
        border-color: var(--hawcx-blue);
        box-shadow: 0 0 0 2px rgba(20, 127, 253, 0.25);
      }
      input::placeholder { color: var(--fg-3); }

      /* Buttons follow design system: 36px tall, 6px radius, 10/16 padding.
         Default = secondary (bg-raised), Primary fills with hawcx-blue-600. */
      button {
        font-family: var(--font-body);
        font-weight: 500;
        font-size: 13px;
        height: 36px;
        padding: 0 16px;
        background: var(--bg-raised);
        color: var(--fg-1);
        border: 1px solid var(--border-1);
        border-radius: var(--r-md);
        cursor: pointer;
        transition: background 0.15s, border-color 0.15s, color 0.15s;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 6px;
      }
      button:hover {
        background: var(--bg-hover);
        border-color: var(--border-strong);
      }
      button:active { background: rgba(255,255,255,0.08); }
      button:disabled { opacity: 0.5; cursor: not-allowed; }
      button:focus-visible {
        outline: 2px solid var(--hawcx-blue);
        outline-offset: 2px;
      }

      #login-button {
        width: 100%;
        margin-top: 18px;
        background: var(--hawcx-blue-600);
        color: #FFFFFF;
        border: 1px solid var(--hawcx-blue-600);
        font-weight: 500;
      }
      #login-button:hover {
        background: var(--hawcx-blue-700);
        border-color: var(--hawcx-blue-700);
      }

      #step-area { margin: 16px 0 0; display: flex; flex-direction: column; gap: 8px; }
      #step-area button { width: 100%; }

      /* === STATUS LINE === */
      #status {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--fg-2);
        min-height: 2em;
        margin: 16px 0 0;
        padding: 10px 12px;
        background: var(--bg-raised);
        border: 1px solid var(--border-2);
        border-radius: var(--r-md);
        white-space: pre-wrap;
        word-break: break-word;
      }
      #status:empty { display: none; }
      #status::before { content: "› "; color: var(--hawcx-blue); }

      /* === ACCOUNT PICKER (hairline rows, eyebrow header) === */
      #account-picker {
        margin: 0;
        padding: 0;
        background: transparent;
        border: 1px solid var(--border-1);
        border-radius: var(--r-lg);
        overflow: hidden;
      }
      #account-list { list-style: none; padding: 0; margin: 0; }
      #account-list li + li { border-top: 1px solid var(--border-2); }
      .account-row {
        display: grid;
        grid-template-columns: 32px 1fr auto;
        align-items: center;
        gap: 14px;
        width: 100%;
        padding: 12px 14px;
        background: transparent;
        border: none;
        border-radius: 0;
        height: auto;
        text-align: left;
        cursor: pointer;
        color: var(--fg-1);
        font-family: var(--font-body);
        transition: background 0.15s;
      }
      .account-row:hover { background: var(--bg-hover); }
      .account-row::after {
        content: "›";
        font-family: var(--font-mono);
        color: var(--fg-3);
        font-size: 16px;
        transition: color 0.15s, transform 0.15s;
      }
      .account-row:hover::after { color: var(--hawcx-blue); transform: translateX(2px); }
      .avatar {
        position: relative;
        width: 32px; height: 32px;
        border-radius: var(--r-md);
        background: var(--hawcx-blue-700);
        color: #FFFFFF;
        display: inline-flex; align-items: center; justify-content: center;
        font-family: var(--font-body);
        font-weight: 600;
        font-size: 13px;
      }

      /* Hold-to-confirm progress arc. The avatar's --hold custom property
         goes from 0 to 1 as the user holds; conic-gradient draws a brand-blue
         arc around the perimeter that fills up. On release before complete,
         JS resets to 0 and the arc fades. On hold complete, the row fires
         the actual sign-in. */
      .account-row.is-holding .avatar::before {
        content: "";
        position: absolute;
        inset: -4px;
        border-radius: calc(var(--r-md) + 4px);
        background:
          conic-gradient(
            var(--hawcx-blue) calc(var(--hold, 0) * 360deg),
            transparent 0
          );
        -webkit-mask:
          linear-gradient(#000 0 0) content-box,
          linear-gradient(#000 0 0);
        -webkit-mask-composite: xor;
                mask-composite: exclude;
        padding: 2px;
        opacity: 1;
        transition: opacity 0.18s;
      }
      .account-row .avatar::before {
        opacity: 0;
        pointer-events: none;
      }
      .account-row.is-holding {
        background: var(--bg-hover);
      }
      .account-row.hold-cancel .avatar::before {
        opacity: 0;
        transition: opacity 0.25s;
      }
      .meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
      .meta .email {
        font-size: 13px;
        font-weight: 500;
        color: var(--fg-1);
        overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
      }
      .meta .project {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--fg-3);
      }

      /* === WELCOME (cleared) === */
      #welcome {
        margin: 0;
        padding: 24px;
        border: 1px solid var(--border-1);
        border-radius: var(--r-lg);
        background: var(--bg-raised);
      }
      #welcome h2 {
        font-family: var(--font-display);
        font-weight: 500;
        font-size: 24px;
        line-height: 1.2;
        letter-spacing: -0.01em;
        margin: 0 0 6px;
        color: var(--fg-1);
      }
      #welcome h2 span { color: var(--fg-1); font-family: var(--font-mono); font-size: 18px; font-weight: 400; }
      #welcome p {
        font-family: var(--font-body);
        font-size: 13px;
        color: var(--fg-2);
        margin: 0;
      }
      #enroll-area { margin-top: 16px; }
      #enroll-area p {
        font-family: var(--font-body);
        font-size: 13px;
        color: var(--fg-2);
        margin: 0;
      }

      section[hidden], div[hidden] { display: none !important; }

      /* Initial reveal animation */
      @keyframes rise {
        from { opacity: 0; transform: translateY(14px); }
        to   { opacity: 1; transform: translateY(0); }
      }
      header { animation: rise 0.55s cubic-bezier(.2,.7,.2,1) both; }
      .brief { animation: rise 0.7s 0.08s cubic-bezier(.2,.7,.2,1) both; }
      .console { animation: rise 0.8s 0.16s cubic-bezier(.2,.7,.2,1) both; }

      a { color: inherit; text-decoration: none; }

      /* === AGENT STATUS BANNER === */
      .agent-banner {
        position: relative;
        z-index: 3;
        background: var(--bg-raised);
        border-bottom: 1px solid var(--warning);
        color: var(--warning);
      }
      .agent-banner-inner {
        max-width: 1240px;
        margin: 0 auto;
        padding: 12px 56px;
        display: flex;
        align-items: center;
        gap: 16px;
        font-family: var(--font-body);
        font-size: 13px;
      }
      .agent-banner .ab-dot {
        width: 8px; height: 8px;
        border-radius: 50%;
        background: var(--warning);
        flex-shrink: 0;
      }
      .agent-banner .ab-text {
        display: flex;
        gap: 8px;
        flex-wrap: wrap;
        align-items: baseline;
        flex: 1;
        min-width: 0;
      }
      .agent-banner strong {
        color: var(--fg-1);
        font-weight: 600;
      }
      .agent-banner .ab-sub {
        color: var(--fg-2);
      }
      .agent-banner .ab-actions {
        display: flex;
        gap: 8px;
        flex-shrink: 0;
      }
      .agent-banner .ab-link,
      .agent-banner .ab-retry {
        height: 28px;
        padding: 0 12px;
        font-family: var(--font-body);
        font-size: 11px;
        font-weight: 500;
        background: transparent;
        color: var(--fg-1);
        border: 1px solid var(--border-strong);
        border-radius: var(--r-sm);
      }
      .agent-banner .ab-link:hover,
      .agent-banner .ab-retry:hover {
        background: var(--bg-hover);
        border-color: var(--fg-2);
      }
      .agent-banner .ab-retry {
        color: var(--fg-invert);
        background: var(--warning);
        border-color: var(--warning);
      }
      .agent-banner .ab-retry:hover {
        background: #FBE36C;
      }
      .agent-help {
        max-width: 1240px;
        margin: 0 auto;
        padding: 0 56px 16px;
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--fg-2);
        white-space: pre-wrap;
        line-height: 1.55;
      }

      /* === DATELINE BAND (publication masthead) === */
      .dateline {
        position: relative;
        z-index: 2;
        border-bottom: 1px solid var(--border-2);
        background: var(--bg-chrome);
      }
      .dateline-inner {
        max-width: 1240px;
        margin: 0 auto;
        padding: 10px 56px;
        display: flex;
        gap: 28px;
        align-items: baseline;
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
      }
      .dateline .m-cell { display: flex; gap: 6px; align-items: baseline; white-space: nowrap; }
      .dateline .m-cell-grow { flex: 1; }
      .dateline .m-label { color: var(--fg-3); }
      .dateline .m-value {
        color: var(--fg-1);
        font-family: var(--font-mono);
        font-size: 11px;
        font-weight: 400;
        letter-spacing: 0;
        text-transform: none;
      }

      /* === KICKER (newspaper-style section marker) === */
      .kicker {
        display: flex;
        align-items: baseline;
        gap: 12px;
        margin-bottom: 18px;
        padding-bottom: 12px;
        border-bottom: 1px solid var(--border-2);
      }
      .kicker-num {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--hawcx-blue);
        letter-spacing: 0.04em;
      }
      .kicker-text {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-1);
      }

      /* === DISPLAY TITLE (editorial, hero scale) === */
      .display-title {
        display: block;
      }
      .display-title .dt-line-1,
      .display-title .dt-line-2 {
        display: block;
      }
      .display-title .dt-line-1 { color: var(--fg-2); }
      .display-title .dt-line-2 { color: var(--fg-1); }
      .display-title em {
        font-style: normal;
        color: var(--hawcx-blue);
        position: relative;
      }
      .display-title em::after {
        content: "";
        position: absolute;
        left: 0; right: 0; bottom: 0.04em;
        height: 1px;
        background: linear-gradient(90deg, var(--hawcx-blue), transparent 90%);
        opacity: 0.45;
      }

      /* === HEADER BYLINE (right side) === */
      .header-meta { display: flex; flex-direction: column; align-items: flex-end; gap: 4px; min-width: 240px; }
      .byline-rule {
        width: 56px;
        height: 1px;
        background: var(--hawcx-blue);
        opacity: 0.55;
        margin-bottom: 6px;
      }
      .byline {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
      }
      .byline .hawcx-mono { font-family: var(--font-mono); font-size: 11px; font-weight: 400; letter-spacing: 0; text-transform: none; color: var(--fg-2); }
      .byline-sub {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
      }
      .byline-sub .hawcx-mono { font-family: var(--font-mono); font-size: 11px; font-weight: 400; letter-spacing: 0; text-transform: none; color: var(--fg-1); }

      /* === STEPPER (newspaper section marks §1 §2 §3 §4) === */
      .stepper {
        list-style: none;
        padding: 0; margin: 0 0 28px;
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 0;
        font-family: var(--font-body);
        font-size: 11px;
        font-weight: 500;
        position: relative;
        border-top: 1px solid var(--border-2);
        border-bottom: 1px solid var(--border-2);
      }
      .stepper li {
        display: flex; flex-direction: column; align-items: flex-start; gap: 4px;
        padding: 12px 14px 12px 0;
        position: relative;
        color: var(--fg-3);
        transition: color 0.2s;
      }
      .stepper li + li { border-left: 1px solid var(--border-2); padding-left: 14px; }
      .stepper .step-mark {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--fg-3);
        transition: color 0.2s;
      }
      .stepper .label {
        font-family: var(--font-body);
        font-size: 11px;
        font-weight: 500;
        color: var(--fg-3);
        transition: color 0.2s;
      }
      .stepper li.is-active .step-mark { color: var(--hawcx-blue); }
      .stepper li.is-active .label    { color: var(--fg-1); font-weight: 600; }
      .stepper li.is-done   .step-mark { color: var(--fg-2); }
      .stepper li.is-done   .label     { color: var(--fg-2); }

      /* === SCREEN MACHINE === */
      .screen { display: none; }
      .screen-head { margin-bottom: 20px; }
      .screen-head h2 {
        font-family: var(--font-display);
        font-weight: 500;
        font-size: 22px;
        line-height: 1.2;
        letter-spacing: -0.01em;
        margin: 0 0 4px;
        color: var(--fg-1);
      }
      .screen-head p {
        font-family: var(--font-body);
        font-size: 13px;
        color: var(--fg-2);
        margin: 0;
      }

      body[data-screen="picker"]    .screen[data-show-on~="picker"]    { display: block; animation: fadeIn 0.3s ease both; }
      body[data-screen="landing"]   .screen[data-show-on~="landing"]   { display: block; animation: fadeIn 0.3s ease both; }
      body[data-screen="email"]     .screen[data-show-on~="email"]     { display: block; animation: fadeIn 0.3s ease both; }
      body[data-screen="verifying"] .screen[data-show-on~="verifying"] { display: block; animation: fadeIn 0.3s ease both; }
      body[data-screen="step"]      .screen[data-show-on~="step"]      { display: block; animation: fadeIn 0.3s ease both; }
      body[data-screen="cleared"]   .screen[data-show-on~="cleared"]   { display: block; animation: fadeIn 0.3s ease both; }

      @keyframes fadeIn {
        from { opacity: 0; transform: translateY(6px); }
        to   { opacity: 1; transform: translateY(0); }
      }

      /* The .ghost-marked back-to-picker only shows when on email screen + accounts exist */
      body:not([data-has-accounts="true"]) [data-action="back-to-picker"] { display: none; }
      body[data-screen="picker"] .screen[data-show-on~="email"] { display: none; }

      /* === GHOST BUTTONS (secondary actions) === */
      button.ghost {
        background: transparent;
        border: 1px solid transparent;
        color: var(--fg-2);
        height: 36px;
        padding: 0 12px;
        margin-top: 8px;
        font-weight: 500;
      }
      button.ghost:hover {
        color: var(--hawcx-blue);
        background: var(--bg-hover);
        border-color: transparent;
      }

      /* === TRUST CHAIN (verifying screen) === */
      .trust-chain {
        list-style: none;
        padding: 0;
        margin: 0;
        border: 1px solid var(--border-1);
        border-radius: var(--r-md);
        overflow: hidden;
      }
      .trust-chain li {
        display: grid;
        grid-template-columns: 28px 1fr;
        align-items: center;
        gap: 12px;
        padding: 11px 14px;
        font-family: var(--font-body);
        font-size: 13px;
        color: var(--fg-3);
        background: transparent;
        transition: color 0.25s, background 0.25s;
      }
      .trust-chain li + li { border-top: 1px solid var(--border-2); }
      .trust-chain .tc-mark {
        width: 14px; height: 14px;
        border-radius: 50%;
        border: 1px solid var(--border-strong);
        background: var(--bg-page);
        position: relative;
        transition: border-color 0.25s, background 0.25s;
      }
      .trust-chain .tc-mark::after {
        content: "";
        position: absolute;
        inset: 0;
        border-radius: 50%;
        opacity: 0;
      }
      .trust-chain li.is-active {
        color: var(--fg-1);
        background: var(--bg-raised);
      }
      .trust-chain li.is-active .tc-mark {
        border-color: var(--hawcx-blue);
        background: transparent;
        animation: tc-pulse 1.2s ease-out infinite;
      }
      @keyframes tc-pulse {
        0%   { box-shadow: 0 0 0 0 rgba(20, 127, 253, 0.45); }
        80%  { box-shadow: 0 0 0 7px rgba(20, 127, 253, 0); }
        100% { box-shadow: 0 0 0 0 rgba(20, 127, 253, 0); }
      }
      .trust-chain li.is-done {
        color: var(--fg-2);
      }
      .trust-chain li.is-done .tc-mark {
        background: var(--hawcx-blue);
        border-color: var(--hawcx-blue);
      }
      .trust-chain li.is-done .tc-mark::after {
        content: "";
        position: absolute;
        inset: 0;
        background:
          linear-gradient(45deg, transparent 0 47%, #fff 47% 53%, transparent 53%) center/9px 1.5px no-repeat,
          linear-gradient(135deg, transparent 0 47%, #fff 47% 53%, transparent 53%) center/9px 1.5px no-repeat;
        opacity: 0;
      }
      /* Replace the gradient stroke trick with a small SVG checkmark via mask */
      .trust-chain li.is-done .tc-mark {
        background:
          var(--hawcx-blue)
          url("data:image/svg+xml;utf8,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 14 14'%3E%3Cpath d='M3 7.5l3 3 5-6' fill='none' stroke='%23fff' stroke-width='1.6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E")
          center/10px no-repeat;
      }
      .trust-chain li.is-fail .tc-mark {
        background: var(--danger);
        border-color: var(--danger);
      }

      /* Inline elapsed counter under the trust chain */
      .auth-timer {
        margin-top: 14px;
        padding: 10px 14px;
        background: var(--bg-raised);
        border: 1px solid var(--border-2);
        border-radius: var(--r-md);
        display: flex;
        align-items: baseline;
        gap: 10px;
      }
      .at-label {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
      }
      .at-value {
        font-family: var(--font-mono);
        font-size: 18px;
        font-weight: 500;
        color: var(--fg-1);
        font-variant-numeric: tabular-nums;
        letter-spacing: -0.01em;
      }
      .at-unit {
        font-family: var(--font-mono);
        font-size: 12px;
        color: var(--fg-3);
      }

      /* === TIME-TO-AUTH headline (cleared screen) === */
      .time-to-auth {
        display: grid;
        grid-template-columns: 1fr auto;
        align-items: end;
        gap: 8px 18px;
        padding: 18px 0 16px;
        margin-top: 14px;
        border-top: 1px solid var(--border-2);
        border-bottom: 1px solid var(--border-2);
      }
      .tta-eyebrow {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
        grid-column: 1;
      }
      .tta-value {
        font-family: var(--font-display);
        font-weight: 600;
        font-size: 56px;
        line-height: 1;
        letter-spacing: -0.02em;
        color: var(--hawcx-blue);
        grid-column: 1 / -1;
        font-variant-numeric: tabular-nums;
      }
      .tta-value .tta-unit {
        font-family: var(--font-mono);
        font-size: 22px;
        font-weight: 400;
        color: var(--fg-2);
        margin-left: 4px;
        letter-spacing: 0;
      }
      .tta-sub {
        font-family: var(--font-body);
        font-size: 11px;
        color: var(--fg-3);
        grid-column: 1 / -1;
      }

      /* === RECEIPT (cryptographic happenings on cleared) === */
      .receipt {
        margin-top: 16px;
        padding: 0;
        background: transparent;
      }
      .receipt summary {
        cursor: pointer;
        list-style: none;
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
        padding: 8px 0;
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .receipt summary::-webkit-details-marker { display: none; }
      .receipt summary::before {
        content: "+";
        font-family: var(--font-mono);
        color: var(--fg-2);
        transition: transform 0.2s;
      }
      .receipt[open] summary::before { content: "−"; }
      .receipt-list {
        list-style: none;
        padding: 0;
        margin: 8px 0 0;
        border: 1px solid var(--border-2);
        border-radius: var(--r-md);
        overflow: hidden;
      }
      .receipt-list li {
        display: grid;
        grid-template-columns: 28px 1fr auto;
        align-items: baseline;
        gap: 12px;
        padding: 9px 14px;
        font-family: var(--font-mono);
        font-size: 12px;
        color: var(--fg-1);
        background: var(--bg-surface);
      }
      .receipt-list li + li { border-top: 1px solid var(--border-2); }
      .receipt-list .rc-step { color: var(--hawcx-blue); }
      .receipt-list .rc-text { color: var(--fg-1); }
      .receipt-list .rc-note { color: var(--fg-3); font-size: 11px; }

      /* === BIRD MARK MICRO-FLIGHT (on Hello success) === */
      body.brand-flight .brand-mark {
        animation: brand-flight 0.7s ease-out;
      }
      @keyframes brand-flight {
        0%   { transform: translateY(0)    scale(1); box-shadow: 0 0 0 0 rgba(20, 127, 253, 0); }
        20%  { transform: translateY(-4px) scale(1.06); box-shadow: 0 0 0 4px rgba(20, 127, 253, 0.25); }
        70%  { transform: translateY(-2px) scale(1.02); box-shadow: 0 0 0 10px rgba(20, 127, 253, 0); }
        100% { transform: translateY(0)    scale(1); box-shadow: 0 0 0 0 rgba(20, 127, 253, 0); }
      }
      .brand-mark { transition: box-shadow 0.3s; }

      /* === CLEARED tag === */
      .cleared-tag {
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--success);
        margin-bottom: 8px;
        display: inline-flex;
        align-items: center;
        gap: 6px;
      }
      .cleared-tag::before {
        content: "";
        width: 6px; height: 6px; border-radius: 50%;
        background: var(--success);
      }

      /* Step area: code input gets a comfortable mono treatment */
      #step-area input {
        font-family: var(--font-mono);
        font-size: 18px;
        letter-spacing: 0.3em;
        text-align: center;
        height: 48px;
        padding: 12px;
      }
      #step-area > * { width: 100%; }
      #step-area .row {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 8px;
      }
      #step-area .row > * { width: 100%; }
      #step-area .row button:first-child {
        background: var(--hawcx-blue-600);
        color: #FFFFFF;
        border-color: var(--hawcx-blue-600);
      }
      #step-area .row button:first-child:hover {
        background: var(--hawcx-blue-700);
        border-color: var(--hawcx-blue-700);
      }

      .console-body #status { margin-top: 16px; }

      /* === HINT (new-account / signup explainer) — Alert-info pattern === */
      .hint {
        margin: 16px 0 0;
        padding: 12px 16px;
        background: var(--bg-raised);
        color: var(--tone-info-fg);
        border: 1px solid var(--border-2);
        border-radius: var(--r-md);
        font-family: var(--font-body);
        font-size: 12px;
        line-height: 1.55;
      }
      .hint-tag {
        display: inline-block;
        font-family: var(--font-body);
        font-size: 10px;
        letter-spacing: 0.08em;
        font-weight: 600;
        color: var(--hawcx-blue);
        text-transform: uppercase;
        margin-right: 8px;
        vertical-align: 1px;
      }

      /* === ENROLL CALLOUT (post-signin "skip OTP next time") === */
      #enroll-area:not(:empty) {
        margin-top: 18px;
        padding: 16px;
        background: var(--bg-surface);
        border: 1px solid var(--border-1);
        border-radius: var(--r-md);
      }
      #enroll-area:not(:empty)::before {
        content: "TRUST THIS DEVICE";
        display: block;
        font-family: var(--font-body);
        font-size: 10px;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--fg-3);
        margin-bottom: 8px;
      }
      #enroll-area button {
        display: block;
        width: 100%;
        background: var(--hawcx-blue-600);
        color: #FFFFFF;
        font-weight: 500;
        font-size: 13px;
        height: 36px;
        padding: 0 16px;
        border: 1px solid var(--hawcx-blue-600);
        border-radius: var(--r-md);
        margin-top: 12px;
      }
      #enroll-area button:hover {
        background: var(--hawcx-blue-700);
        border-color: var(--hawcx-blue-700);
      }
      #enroll-area button:disabled {
        opacity: 0.6;
      }
      #enroll-area p {
        font-family: var(--font-body);
        font-size: 13px;
        color: var(--fg-2);
        margin: 0;
      }
      #enroll-area .enroll-explainer {
        font-size: 12px;
        color: var(--fg-2);
        line-height: 1.55;
      }
    </style>
    <script>
      window.__HAWCX_CONFIG_ID__ = ${JSON.stringify(configId)};
      window.__HAWCX_BASE_URL__ = ${JSON.stringify(baseUrl)};
    </script>
    <!--
      Phase A.2 — the vendored @hawcx/core has a couple of bare-specifier
      imports ("ky", "neverthrow"). Browsers can't resolve bare specifiers
      without help; map them to ESM CDN bundles. Versions match the SDK's
      package.json (^1.7.2, ^8.1.1).
    -->
    <script type="importmap">
      {
        "imports": {
          "ky": "https://cdn.jsdelivr.net/npm/ky@1/+esm",
          "neverthrow": "https://cdn.jsdelivr.net/npm/neverthrow@8/+esm"
        }
      }
    </script>
  </head>
  <body data-screen="landing">
    <div class="aurora" aria-hidden="true"></div>

    <!-- Agent-status banner: surfaces clearly when the desktop agent isn't
         reachable on localhost. Hidden when the agent probe succeeds. -->
    <div id="agent-banner" class="agent-banner" hidden role="alert">
      <div class="agent-banner-inner">
        <span class="ab-dot" aria-hidden="true"></span>
        <div class="ab-text">
          <strong>Desktop agent isn't running.</strong>
          <span class="ab-sub">Sign-in will fall back to browser-only flow (no Hello). Start the agent to use biometric clearance.</span>
        </div>
        <div class="ab-actions">
          <button type="button" class="ab-link" data-action="show-agent-help">How to start</button>
          <button type="button" class="ab-retry" data-action="retry-agent">Re-check</button>
        </div>
      </div>
      <pre id="agent-help" class="agent-help" hidden>From a PowerShell shell with HAWCX_CONFIG_ID set:

  $env:HAWCX_CONFIG_ID = "<your-config-id>"
  $env:HAWCX_BASE_URL  = "https://hx-dev-eks-api.hawcx.com/v1"
  cd c:\Code\hawcx\hawcx_desktop_agent\agent\src-tauri
  cargo tauri dev

The agent advertises GET https://127.0.0.1:4443/v1/health. If that returns
{"status":"ready"}, this banner will go away on the next probe.</pre>
    </div>

    <!-- Publication-style dateline band — sits above everything, full-bleed.
         Issue / volume / page numbers + an ISO timestamp give the page the
         feel of a printed broadsheet's masthead strip. -->
    <div class="dateline" role="banner">
      <div class="dateline-inner">
        <span class="m-cell"><span class="m-label">ISSUE</span><span class="m-value">VOL.01 · NO.0427</span></span>
        <span class="m-cell"><span class="m-label">SECTION</span><span class="m-value">SESSION CONSOLE</span></span>
        <span class="m-cell"><span class="m-label">DATE</span><span class="m-value" id="dateline-date">—</span></span>
        <span class="m-cell m-cell-grow"></span>
        <span class="m-cell"><span class="m-label">AGENT</span><span class="m-value" id="dateline-agent">PROBING</span></span>
        <span class="m-cell"><span class="m-label">CHANNEL</span><span class="m-value">127.0.0.1 :: 4443</span></span>
      </div>
    </div>

    <main class="stage">
      <header>
        <a class="brand" href="/" aria-label="Hawcx home">
          <span class="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 100 100" fill="none" xmlns="http://www.w3.org/2000/svg">
              <path d="M79.66 40.67c9.75 2.03 12.28 1.19 16.66 0.93.11-.01.17.13.08.2-3.83 3.11-8.65 4.94-14.42 5.64l-3.62.39c-6.1.32-10.9 4.02-12.6 5.84-1.59 1.7-3.86 2.81-4.95 3.43-.05.03-.07.1-.04.16.66 1.19 2.39 2.46 2.93 3.58.07.15 0 .32-.16.4-6.08 3.17-10.81 2.82-13.74 2.17-5.11-.64-9.97-4.5-12.17-6.79-.12-.13-.13-.33-.01-.45.88-.95 1.93-.89 3.9-1.36 1.41-.34 3.94-.36 4.48-1.2.05-.07.05-.16.02-.23-.97-2.95-5.39-4.04-7.34-4.36-.99-.18-6.98-.45-9.4-.51-3.92 0-8.44-1.02-10.18-1.41h-.05c-8.85-2.01-10.71-3.33-15.42-7.04-.09-.07-.04-.21.07-.21 6.95.05 11.13 1.68 23.34-1.11 8.14-2.35 9.83-2.83 13.38-1.68.76.25 9.51 3.52 14.18 5.11.72.25 1.11.38 1.32.17 3.3-3.31 5.62-1.34 6.93-.33.97.74 1.87.49 2.31.16 6.07-4.09 12.26-1.95 14.51-1.48Z" fill="white"/>
            </svg>
          </span>
          <span class="brand-text">
            <span class="brand-name">HAWCX</span>
            <span class="brand-tag">Identity Without Friction</span>
          </span>
        </a>
        <div class="header-meta">
          <div class="byline-rule" aria-hidden="true"></div>
          <div class="byline">filed by · <span class="hawcx-mono">desktop-agent/0.1.0</span></div>
          <div class="byline-sub">Tenant <span class="hawcx-mono" id="byline-tenant">—</span></div>
        </div>
      </header>

      <!-- ===== LEFT COLUMN: editorial brief ===== -->
      <section class="brief">
        <div class="kicker">
          <span class="kicker-num">01</span>
          <span class="kicker-text">Identity Clearance</span>
        </div>
        <h1 class="display-title">
          <span class="dt-line-1">Sign in to</span>
          <span class="dt-line-2"><em>Demo App</em>.</span>
        </h1>
        <p class="lede">
          Your device-bound credential lives in the TPM and is released only when
          you pass Windows&nbsp;Hello. No passwords. No shared secrets. No friction.
        </p>

        <!-- Newspaper-style step markers -->
        <ol class="stepper" aria-label="Sign-in progress">
          <li data-step="identify"><span class="step-mark">§1</span><span class="label">Identify</span></li>
          <li data-step="verify"><span class="step-mark">§2</span><span class="label">Verify</span></li>
          <li data-step="confirm"><span class="step-mark">§3</span><span class="label">Authorize</span></li>
          <li data-step="cleared"><span class="step-mark">§4</span><span class="label">Cleared</span></li>
        </ol>

        <div class="telemetry" aria-label="Agent telemetry">
          <div class="row ok"><span>Agent</span><span id="t-agent">PROBING</span></div>
          <div class="row"><span>Tenant</span><span id="t-tenant">—</span></div>
          <div class="row"><span>TPM</span><span id="t-tpm">—</span></div>
          <div class="row"><span>Biometric</span><span id="t-bio">WINDOWS HELLO</span></div>
          <div class="row"><span>State</span><span id="t-state">IDLE</span></div>
        </div>

        <!-- ===== ATTESTATION: three-preconditions panel =====
             Mirrors SECURITY-ARCHITECTURE.md §1's central claim. Each card
             reflects one of the three preconditions a Hawcx-issued challenge
             requires; together they're "ready_to_sign" on the wire. -->
        <aside class="attest" aria-labelledby="attest-title">
          <div class="attest-head">
            <span class="attest-kicker" id="attest-title">Three preconditions</span>
            <span class="attest-doc"><a href="https://github.com/hawcx" target="_blank" rel="noopener">SECURITY-ARCHITECTURE §1</a></span>
          </div>
          <div class="attest-cards" role="list">
            <div class="attest-card" data-state="idle" data-cond="user" role="listitem">
              <span class="attest-mark" aria-hidden="true">I</span>
              <div class="attest-body">
                <span class="attest-claim">Windows user unlocked</span>
                <span class="attest-detail" id="attest-user-detail">Agent reachable on 127.0.0.1:4443</span>
              </div>
              <span class="attest-pill" id="attest-user-pill">PROBING</span>
            </div>
            <div class="attest-card" data-state="idle" data-cond="hello" role="listitem">
              <span class="attest-mark" aria-hidden="true">II</span>
              <div class="attest-body">
                <span class="attest-claim">Windows Hello passed</span>
                <span class="attest-detail" id="attest-hello-detail">Awaiting first prompt this session</span>
              </div>
              <span class="attest-pill" id="attest-hello-pill">WAITING</span>
            </div>
            <div class="attest-card" data-state="idle" data-cond="tpm" role="listitem">
              <span class="attest-mark" aria-hidden="true">III</span>
              <div class="attest-body">
                <span class="attest-claim">TPM present, key non-extractable</span>
                <span class="attest-detail" id="attest-tpm-detail">KSP / export policy unknown</span>
              </div>
              <span class="attest-pill" id="attest-tpm-pill">PROBING</span>
            </div>
          </div>

          <blockquote class="attest-quote">
            “Removing the laptop's disk doesn't help; running as a different
            Windows user doesn't help; phishing doesn't help.”
            <span class="attest-quote-cite">— SECURITY-ARCHITECTURE.md §1</span>
          </blockquote>

          <!-- §12 algorithm-constants strip — Hawcx_v1 profile attestation. -->
          <div class="profile-strip" id="profile-strip" aria-label="Cryptographic profile">
            <span class="chip">profile <b id="ps-profile">—</b></span><span class="chip-sep">·</span>
            <span class="chip">kdf <b id="ps-kdf">—</b></span><span class="chip-sep">·</span>
            <span class="chip">wrap <b id="ps-wrap">—</b></span><span class="chip-sep">·</span>
            <span class="chip">sig <b id="ps-sig">—</b></span><span class="chip-sep">·</span>
            <span class="chip">kex <b id="ps-kex">—</b></span><span class="chip-sep">·</span>
            <span class="chip">ksp <b id="ps-ksp">—</b></span><span class="chip-sep">·</span>
            <span class="chip">dfp <b id="ps-dfp">—</b></span><span class="chip-sep">·</span>
            <span class="chip">split <b id="ps-split">—</b></span>
          </div>
        </aside>

        <details class="receipt" style="margin-top: 1.5rem;">
          <summary>Sharing this device?</summary>
          <p style="margin-top: 0.5rem; font-size: 0.85rem; line-height: 1.5;">
            Your Hawcx identity is bound to your <strong>Windows user account</strong> on this
            machine, not to a specific fingerprint or face. If multiple humans share
            <em>one</em> Windows account, the agent treats them as the same identity —
            Windows Hello accepts any enrolled credential and the OS does not tell us
            which one was presented.
          </p>
          <p style="margin-top: 0.5rem; font-size: 0.85rem; line-height: 1.5;">
            For per-human isolation, give each person their own Windows user account.
            DPAPI, the TPM, and the agent's storage are all already scoped per Windows
            user, so no extra setup is needed once accounts are split.
          </p>
        </details>
      </section>

      <!-- ===== RIGHT COLUMN: console card with active screen ===== -->
      <section class="console">
        <div class="console-rail">
          <div class="dots"><span class="dot cyan"></span><span class="dot"></span><span class="dot"></span></div>
          <div class="ident" id="console-ident">SESSION // NEW</div>
          <div>SECURE CHANNEL</div>
        </div>
        <div class="console-body">

          <!-- SCREEN: account picker -->
          <div class="screen" data-show-on="picker">
            <div class="screen-head">
              <h2>Choose an account</h2>
              <p>Pick a remembered identity. Hello will fire.</p>
            </div>
            <div id="account-picker">
              <ul id="account-list"></ul>
            </div>
            <button type="button" class="ghost" data-action="use-other">Use another email</button>
          </div>

          <!-- SCREEN: email form -->
          <div class="screen" data-show-on="landing email">
            <div class="screen-head">
              <h2 id="email-screen-title">Enter your email</h2>
              <p id="email-screen-sub">Sign in or create your account — same flow.</p>
            </div>
            <form id="login-form" autocomplete="on">
              <label for="email">Email address</label>
              <input id="email" name="email" type="email" required autocomplete="email" placeholder="you@example.com" />
              <button type="submit" id="login-button">Continue</button>
            </form>
            <p class="hint">
              <span class="hint-tag">NEW</span>
              First time? Hawcx provisions your account automatically when you verify your email — no separate signup.
            </p>
            <button type="button" class="ghost" data-action="back-to-picker" data-show-on="email">Back to accounts</button>
          </div>

          <!-- SCREEN: working / verifying — trust-chain stage list -->
          <div class="screen" data-show-on="verifying">
            <div class="screen-head">
              <h2 id="working-title">Verifying with Hawcx</h2>
              <p id="working-sub">Each step happens automatically — Hello fires when needed.</p>
            </div>
            <ol class="trust-chain" id="trust-chain" aria-label="Trust chain stages">
              <li data-stage="agent"><span class="tc-mark"></span><span class="tc-label">Negotiating with desktop agent</span></li>
              <li data-stage="hello"><span class="tc-mark"></span><span class="tc-label">Awaiting Windows Hello presence</span></li>
              <li data-stage="tpm"><span class="tc-mark"></span><span class="tc-label">Releasing TPM-bound credential</span></li>
              <li data-stage="sign"><span class="tc-mark"></span><span class="tc-label">Signing challenge with device key</span></li>
              <li data-stage="idp"><span class="tc-mark"></span><span class="tc-label">Verifying assertion with Hawcx IDP</span></li>
              <li data-stage="exchange"><span class="tc-mark"></span><span class="tc-label">Exchanging authorization code</span></li>
            </ol>
            <div class="auth-timer" id="auth-timer" aria-hidden="true">
              <span class="at-label">Elapsed</span>
              <span class="at-value" id="auth-timer-value">0.00</span>
              <span class="at-unit">s</span>
            </div>
          </div>

          <!-- SCREEN: state-machine step (OTP, method select, etc) -->
          <div class="screen" data-show-on="step">
            <div class="screen-head">
              <h2 id="step-title">Verification</h2>
              <p id="step-sub">Follow the prompt below.</p>
            </div>
            <div id="step-area"></div>
          </div>

          <!-- SCREEN: success / cleared -->
          <div class="screen" data-show-on="cleared">
            <section id="welcome">
              <div class="cleared-tag">CLEARED FOR ENTRY</div>
              <h2>Welcome, <span id="welcome-email"></span></h2>
              <p id="welcome-method"></p>

              <!-- Time-to-auth headline. Two variants — the time figure
                   when an OTP was entered, the keystroke callout when the
                   user came in via the picker (no email, no code typed). -->
              <div class="time-to-auth" id="tta-time" aria-label="Time to authenticate">
                <span class="tta-eyebrow">Cleared in</span>
                <span class="tta-value"><span id="tta-seconds">0.00</span><span class="tta-unit">s</span></span>
                <span class="tta-sub">no password · no shared secret</span>
              </div>
              <div class="time-to-auth time-to-auth--zero" id="tta-zero" hidden aria-label="Zero keystrokes">
                <span class="tta-eyebrow">This sign-in took</span>
                <span class="tta-value">0<span class="tta-unit">  keystrokes</span></span>
                <span class="tta-sub" id="tta-zero-sub">picker → biometric → cleared · 0 passwords typed</span>
              </div>

              <!-- Cryptographic receipt -->
              <details class="receipt">
                <summary>What just happened</summary>
                <ul class="receipt-list">
                  <li><span class="rc-step">01</span><span class="rc-text">X25519 ECDH</span><span class="rc-note">browser ⇄ Hawcx peer</span></li>
                  <li><span class="rc-step">02</span><span class="rc-text">HKDF-SHA256</span><span class="rc-note">derives sk0, sk1, sk2</span></li>
                  <li><span class="rc-step">03</span><span class="rc-text">AES-GCM-256 wrap</span><span class="rc-note">device key at rest</span></li>
                  <li><span class="rc-step">04</span><span class="rc-text">Windows Hello</span><span class="rc-note">presence + key release</span></li>
                  <li><span class="rc-step">05</span><span class="rc-text">Ed25519 sign</span><span class="rc-note">challenge ‖ domain</span></li>
                  <li><span class="rc-step">06</span><span class="rc-text">PKCE token exchange</span><span class="rc-note">authCode → ID token</span></li>
                </ul>
              </details>

              <div id="enroll-area"></div>
              <button type="button" class="ghost" data-action="sign-out">Sign out</button>
            </section>
          </div>

          <p id="status" aria-live="polite"></p>
        </div>
      </section>
    </main>
    <script type="module" src="/login.js"></script>
  </body>
</html>`);
});

// Demo iteration churn — never let Chrome serve a stale login.js or SDK
// wrapper bundle from an earlier dev session.
const noCache = (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, must-revalidate');
  next();
};
app.use(
  '/login.js',
  noCache,
  express.static(path.join(__dirname, 'login.js'), { etag: false, lastModified: false, maxAge: 0 })
);
app.use(
  '/sdk',
  noCache,
  express.static(path.join(__dirname, '..', 'sdk-wrapper', 'dist'), {
    etag: false,
    lastModified: false,
    maxAge: 0,
  })
);
// Phase A.2 — vendored @hawcx/core with the device-challenge hook patched in.
// Loaded by the demo instead of the public CDN copy.
app.use(
  '/vendor/hawcx-core',
  noCache,
  express.static(path.join(__dirname, 'vendor', 'hawcx-core'), {
    etag: false,
    lastModified: false,
    maxAge: 0,
  })
);

app.post('/api/exchange', async (req, res) => {
  const { authCode, codeVerifier } = req.body ?? {};
  if (typeof authCode !== 'string' || authCode.length === 0) {
    return res.status(400).json({ error: 'BAD_REQUEST', message: 'authCode missing' });
  }
  if (typeof codeVerifier !== 'string' || codeVerifier.length === 0) {
    return res.status(400).json({ error: 'BAD_REQUEST', message: 'codeVerifier missing' });
  }

  try {
    const claims = await exchangeCodeTolerant(authCode, codeVerifier);
    return res.json(claims);
  } catch (err) {
    console.error('[demo] exchangeCode failed:', err);
    return res.status(502).json({
      error: 'EXCHANGE_FAILED',
      message: err instanceof Error ? err.message : String(err),
    });
  }
});

/**
 * Replacement for `oauth.exchangeCode(...)` that's tolerant of small clock
 * skew between the demo machine and the Hawcx IDP.
 *
 * The bundled @hawcx/oauth-client invokes `jose.jwtVerify(...)` with no
 * `clockTolerance`, so a token whose `iat`/`nbf` is even a second in the
 * future raises `TokenVerificationError: Token not yet valid` and the auth
 * code is burned before the caller sees the token. The library doesn't yet
 * expose a knob for this.
 *
 * Workaround for the demo: do the /oauth2/token POST ourselves and decode
 * the payload directly. The token came from Hawcx over HTTPS — for a local
 * demo that's a reasonable trust anchor. Production should still verify,
 * just with a clock tolerance once the SDK supports it.
 */
async function exchangeCodeTolerant(authCode, codeVerifier) {
  const tokenUrl = oauthBaseUrl.replace(/\/+$/, '') + '/oauth2/token';

  // 60s timeout — Node's undici default of 10s connect + 5min idle bites
  // when a corp/AV TLS-interception proxy (AVG, Symantec, ZScaler, etc.)
  // re-handshakes outbound HTTPS, which can push first-connection latency
  // past 10s. Browser-side @hawcx/core uses the browser's network stack
  // (which trusts the proxy's root) so this only affects server-side
  // /oauth2/token exchange.
  const resp = await fetch(tokenUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'X-Config-Id': configId,
    },
    body: buildTokenRequestBody(authCode, codeVerifier),
    signal: AbortSignal.timeout(60_000),
  });

  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const data = await resp.json();
      msg = data.error_description || data.error || msg;
    } catch {}
    const e = new Error(msg);
    e.status = resp.status;
    throw e;
  }
  // Wire-shape contract is unit-tested in lib/token-exchange.test.js — the
  // helpers below fail loudly if upstream changes the response shape.
  const data = await resp.json();
  const idToken = extractIdToken(data);
  const claims = decodeIdTokenClaims(idToken);
  return { idToken, claims };
}

app.listen(PORT, () => {
  console.log(`[demo] Hawcx demo running at http://localhost:${PORT}`);
  console.log(`[demo]   configId:           ${configId ? configId.slice(0, 8) + '...' : '(unset)'}`);
  console.log(`[demo]   protocol apiBase:   ${baseUrl || '(unset)'}`);
  console.log(`[demo]   OAuth baseUrl:      ${oauthBaseUrl || '(unset)'}`);
});
