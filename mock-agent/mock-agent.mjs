// Mock Hawcx Desktop Agent — macOS/dev stand-in for the Windows-only Rust daemon.
//
// The real agent (Windows) holds a TPM-bound UAK and gates every sign-in on
// Windows Hello (UserConsentVerifier). On a Mac we can't run it, so this mock
// serves ONLY the loopback HTTP surface the sdk-wrapper's *presence gate*
// (Option B, `HawcxDesktopPresence`) calls:
//
//   GET  /v1/health          → { status:'ready', ... }   (so probeAgent() succeeds)
//   POST /v1/presence_check   → { status:'verified' }      (MOCK Windows Hello: auto-approve)
//   GET  /v1/list_accounts    → { accounts:[...] }          (picker)
//
// It deliberately does NOT implement the UAK crypto endpoints (uak_create/
// derive/setup_device_full/...). The browser SDK keeps doing the real device
// ZKP via its default IndexedDB CryptoStorage (works on Mac); only the Hello
// presence prompt is mocked. Same loopback origin + port (127.0.0.1:4443) and
// CORS the wrapper expects (sdk-wrapper/src/types.ts: AGENT_BASE_URL).
//
// Run:  node mock-agent.mjs       (uses the self-signed cert in this dir)
// The cert is self-signed for 127.0.0.1 — Playwright runs with
// ignoreHTTPSErrors; a manual browser needs to trust it once.

import https from "node:https";
import { readFileSync, existsSync } from "node:fs";
import { execSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const __dir = dirname(fileURLToPath(import.meta.url));
const keyPath = join(__dir, "key.pem");
const certPath = join(__dir, "cert.pem");

// Self-bootstrap a self-signed loopback cert (not committed — see .gitignore).
if (!existsSync(keyPath) || !existsSync(certPath)) {
  console.log("[mock-agent] generating self-signed 127.0.0.1 cert…");
  execSync(
    `openssl req -x509 -newkey rsa:2048 -nodes -keyout "${keyPath}" -out "${certPath}" ` +
      `-days 825 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"`,
    { stdio: "ignore" },
  );
}

const key = readFileSync(keyPath);
const cert = readFileSync(certPath);
const PORT = 4443;
const HOST = "127.0.0.1";

// One enrolled account for the picker. Defaults match the SAML test tenant
// (test-again / user1@hawcxpilot.hawcx.com); override via env if needed.
const ACCOUNTS = [
  {
    schema_version: 1,
    config_id: process.env.MOCK_CONFIG_ID || "MDcFr38PIF3J1WmveHAsEnpJlMRwHVRy",
    email: process.env.MOCK_EMAIL || "user1@hawcxpilot.hawcx.com",
    algorithm: "ed25519",
    enrolled_at_ms: 1700000000000,
    expires_at_ms: 1900000000000,
    last_used_at_ms: 0,
    tpm_key_handle_name: "",
  },
];

function setCors(req, res) {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "content-type");
}
function sendJson(res, code, body) {
  res.writeHead(code, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

const server = https.createServer({ key, cert }, (req, res) => {
  setCors(req, res);
  const url = req.url || "";
  const path = url.split("?")[0];

  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (req.method === "GET" && path === "/v1/health") {
    return sendJson(res, 200, {
      status: "ready",
      version: "mock-0.0.0",
      supported_methods: ["presence_check"],
      restricted: false,
    });
  }

  if (req.method === "GET" && path === "/v1/list_accounts") {
    return sendJson(res, 200, { accounts: ACCOUNTS });
  }

  if (req.method === "POST" && path === "/v1/presence_check") {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      // MOCK Windows Hello: the real agent calls UserConsentVerifier here and
      // blocks on a biometric/PIN prompt. We auto-approve so the Option-B
      // presence gate passes on a Mac.
      console.log(`[mock-agent] 🔓 mock Hello APPROVED  body=${body.slice(0, 160)}`);
      return sendJson(res, 200, { status: "verified" });
    });
    return;
  }

  console.log(`[mock-agent] 404 ${req.method} ${path}`);
  sendJson(res, 404, { error: "not_found", message: path });
});

server.listen(PORT, HOST, () => {
  console.log(
    `[mock-agent] listening on https://${HOST}:${PORT} — mock Windows Hello = AUTO-APPROVE`,
  );
});
