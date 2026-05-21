# Kill-switch advisory — end-to-end incident flow

_Author: Selva Kumaraswamy, CTO_
_Last updated: 2026-05-21_

This document is the operational view of the kill-switch advisory channel: what happens, in order, when Hawcx needs to remotely flip a known-bad release of the desktop agent into restricted mode across every running install. Companion to the key-management runbook at [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) and the implementation in [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs).

---

## TL;DR

| | |
|---|---|
| **What it does** | Forces every agent running a deny-listed version into restricted mode (`/v1/uak_*` returns `503 INTEGRITY_FAILED`). |
| **Why it exists** | EV cert revocation takes days; this is the minutes-to-hours response path for a confirmed-bad release. |
| **Transport** | Single static file at `https://<HAWCX_BASE_URL host>/.well-known/hawcx/advisories.json`. |
| **Hosting** | **Same origin as the API base URL.** No new infra — the IDP's ingress just serves one additional path. |
| **Auth** | **ECDSA P-256-signed** envelope. Signing key lives in AWS KMS (asymmetric, `KeySpec=ECC_NIST_P256`, `KeyUsage=SIGN_VERIFY`); private key never leaves KMS. Trust anchor is `TRUSTED_OPS_KEYS_RAW` (SEC1 uncompressed P-256 public keys, compiled into every agent). |
| **Signer** | Designated officer assumes the `AdvisorySignOps` IAM role (MFA-required) and calls `aws kms sign`. CloudTrail audits every sign call. |
| **Fetch cadence** | Once at agent startup, best-effort, 5s timeout. Long-running agents are bounded by the Scheduled Task supervisor cycle — see §10 "Limitations." |
| **Reach time** | Workstations: next session-start (typically minutes to hours). Always-on hosts: bounded by Scheduled Task respawn intervals. |
| **Recovery** | Customer reinstalls the patched release; advisory either no longer matches or is rotated out by ops. |

---

## 1. The flow at a glance

```mermaid
sequenceDiagram
    autonumber
    participant Officer as Hawcx Officer<br/>(IAM-MFA)
    participant KMS as AWS KMS<br/>(advisory-signing-v1)
    participant CT as CloudTrail<br/>+ EventBridge
    participant Web as well-known<br/>URL
    participant Agent as Agent<br/>(in fleet)
    participant Dash as Dashboard<br/>(customer)

    Officer->>Officer: Compose advisory<br/>(JSON payload)
    Officer->>KMS: aws kms sign<br/>(ECDSA_SHA_256, MFA-bound STS)
    KMS->>CT: Log Sign event<br/>(caller, key ARN, digest)
    CT->>Officer: Slack alert: "advisory sign detected"
    KMS-->>Officer: DER signature
    Officer->>Officer: Assemble envelope<br/>(payload_b64 + signature_b64)
    Officer->>Web: aws s3 cp envelope.json<br/>+ invalidate CDN
    Note over Web: File is now live<br/>at API origin
    Agent->>Web: GET on startup<br/>(best-effort, 5s)
    Web-->>Agent: Signed envelope
    Agent->>Agent: ECDSA verify against<br/>TRUSTED_OPS_KEYS_RAW
    Agent->>Agent: check_running_version()<br/>against deny list
    alt deny-list match
        Agent->>Agent: set_restricted(true)
        Agent->>Agent: Event ID 3000<br/>AdvisoryDenied (Critical)
        Agent-->>Dash: /v1/health returns 503<br/>with integrity="advisory_match"
        Dash-->>Dash: Red banner: "Hawcx Agent<br/>in restricted mode"
    else no match
        Agent->>Agent: Continue normally
    end
```

---

## 2. Trigger — when do you issue an advisory?

The advisory channel is a blunt instrument. Use it when:

- **Confirmed code-level vulnerability** in a shipped release that allows secret-class material exfiltration (UAK, replay tuple, signing key). The IVV catches design-level gaps; this is the lever for "we shipped the bug."
- **Compromised release artifact** — EV signing infrastructure breach where an attacker may have produced a signed-but-malicious build. The advisory denies the bad version; EV cert revocation runs in parallel for defense in depth.
- **Privacy/legal compliance demand** — a release that violates a regulator's order needs to stop working immediately.

Do NOT use it for:

- **UX bugs, performance issues, missing features.** Those wait for the next release.
- **Speculative "might be bad" findings.** Once an advisory fires, every fleet user gets a red banner — that's a customer-trust event. Confirm before firing.
- **Cert revocation.** That's the EV CA's responsibility, separate channel.

**Authorization to issue** — see decision point #3 in [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md). Until that decision is settled, default to **two-person** sign-off for the first 6 months.

---

## 3. Hosting decision — same origin as the API base URL

**Decision (2026-05-21):** the well-known file lives at the same hostname as `HAWCX_BASE_URL`.

For the production IDP:

| Environment | API base | Well-known URL |
|---|---|---|
| dev | `https://hx-dev-eks-api.hawcx.com/v1` | `https://hx-dev-eks-api.hawcx.com/.well-known/hawcx/advisories.json` |
| staging | `https://hx-staging-eks-api.hawcx.com/v1` | `https://hx-staging-eks-api.hawcx.com/.well-known/hawcx/advisories.json` |
| production | `https://api.hawcx.com/v1` (or equivalent) | `https://api.hawcx.com/.well-known/hawcx/advisories.json` |

**Why same origin.**

1. **No new infrastructure.** The IDP's TLS terminator + ingress already handles the hostname. Adding a route for `.well-known/hawcx/advisories.json` is a single config change.
2. **No new DNS record + cert.** Single SAN, single rotation cadence.
3. **No CDN dependency.** Avoids "the kill-switch fires but the CDN cache hasn't invalidated yet" failure mode.
4. **Matches the agent's existing code.** [`advisories.rs::build_advisory_url`](../agent/src-tauri/src/advisories.rs) takes `HAWCX_BASE_URL`, strips the path, appends `/.well-known/hawcx/advisories.json`. No env-var change needed.

**Implementation on the IDP side (one-time setup).**

The Kubernetes ingress (assuming nginx-ingress on AWS EKS) needs an additional route. Recommended pattern: route `.well-known/*` to a static-file ConfigMap or to an S3-fronted object via a redirect.

Minimum viable approach for the dev IDP today — store the file in an S3 bucket and add an ingress rule:

```yaml
# Sketch — adapt to the actual ingress controller in use.
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: hawcx-well-known
  annotations:
    nginx.ingress.kubernetes.io/rewrite-target: /$2
spec:
  rules:
    - host: hx-dev-eks-api.hawcx.com
      http:
        paths:
          - path: /.well-known/(hawcx)(/.*)?
            pathType: ImplementationSpecific
            backend:
              service:
                name: hawcx-advisories-static
                port:
                  number: 80
```

Headers to set on the response:

- `Cache-Control: public, max-age=300` — 5-minute browser/proxy cache. The agent fetches once at startup so per-agent caching is moot, but a polling CDN in front of the bucket should refresh within 5 min of a new upload.
- `Content-Type: application/json`
- `X-Content-Type-Options: nosniff`

**What does NOT need to be done.**

- No authentication on the GET. The signed envelope IS the authentication; an attacker reading the file just sees a public deny-list, which is information they could derive from version-string fingerprinting anyway.
- No CORS headers. The agent fetches server-side (Rust `reqwest`), not from a browser context.

---

## 4. Compose — drafting the payload

The signed payload is a `AdvisoryPayload` JSON document. Schema is defined by [`AdvisoryPayload`](../agent/src-tauri/src/advisories.rs) in source:

```json
{
  "schema_version": 1,
  "issued_at": "2026-05-21T14:30:00Z",
  "advisories": [
    {
      "type": "deny_version",
      "versions": ["1.2.3"],
      "reason": "GHSA-xxxx-yyyy — UAK exfiltration via crafted setup_device request",
      "advisory_url": "https://hawcx.com/security/advisories/2026-05-XX",
      "issued_at": "2026-05-21T14:30:00Z"
    }
  ]
}
```

Field rules:

- `schema_version` — always `1` for the current envelope.
- `issued_at` (outer) — RFC 3339 UTC timestamp the file was signed. Used by the dashboard to display "issued N minutes ago."
- `advisories` — array. **Multiple entries allowed**: one envelope can carry multiple deny rules. Versions across entries are OR'd.
- `versions` — exact-string match against `CARGO_PKG_VERSION` (e.g. `"1.2.3"`). No semver ranges in v1; if a range is needed, deny each version individually.
- `reason` — human-readable, shows in the Event Log and ops dashboards. Reference the CVE/GHSA ID + a one-sentence summary.
- `advisory_url` — link to the public advisory. Must be HTTPS. Surfaces in the customer's dashboard banner.
- `issued_at` (inner, per-advisory) — same format as outer. Useful when one envelope rolls forward multiple older advisories; each carries its own timestamp.

**Empty deny list is valid.** Publishing `"advisories": []` is the "all clear" state. The agent will fetch it, verify the signature, find no matches, and run normally. **This is the recommended steady-state** — the channel is "armed but no active advisories," not "404 means we're fine."

A 404 from the well-known URL is treated as "no advisories" by the agent (`fetch_and_check_404_returns_none` test in `advisories.rs`). But a published empty list provides positive evidence that the channel is actually live, which matters during a real incident: if `/.well-known/hawcx/advisories.json` returns 404 *while you're trying to issue an advisory*, you don't know whether you've fixed it or the file just isn't being served.

---

## 5. Sign — AWS KMS via `aws kms sign`

See [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §"Signing an advisory" for the full procedure. Summary:

1. From the officer's normal workstation (NOT an air-gapped machine — KMS holds the secret material), assume the `AdvisorySignOps` IAM role with hardware MFA:
   ```bash
   aws sts assume-role \
     --role-arn arn:aws:iam::<security-account>:role/AdvisorySignOps \
     --role-session-name incident-2026-MM-DD \
     --serial-number arn:aws:iam::<corp-account>:mfa/<officer> \
     --token-code <6-digit-MFA>
   ```
2. Export the temporary STS credentials.
3. Save the payload JSON from §4 above as `payload.json`.
4. Run the reference signer (the script lives at [`scripts/sign-advisory.sh`](../scripts/sign-advisory.sh) post-#9b — a thin `aws kms sign` + `jq` wrapper):
   ```bash
   ./scripts/sign-advisory.sh payload.json > envelope.json
   ```
5. The output `envelope.json` matches the on-wire format the agent expects:
   ```json
   {
     "envelope_version": 1,
     "payload_b64": "eyJzY2hlbWFf...",
     "signature_b64": "MEUCIQD..."
   }
   ```

What happened behind the scenes:

- `aws kms sign` called against `alias/hawcx/agent-advisory-signing-v1` with `--signing-algorithm ECDSA_SHA_256` and `--message-type RAW`. KMS hashes the payload bytes via SHA-256 internally and produces a DER-encoded ECDSA signature.
- CloudTrail recorded the sign event with the officer's STS session identity, the key ARN, the message digest (NOT the message itself; KMS doesn't store payloads), and the timestamp.
- EventBridge fired the `hawcx-advisory-sign-detected` rule, posting to `#security-alerts` in Slack within ~2 minutes. Use this as the human-witness signal: every officer should see "advisory sign detected" in Slack whenever a real signature is produced.

**Important note on signature determinism.** ECDSA signing in AWS KMS is non-deterministic — each `kms sign` call produces a different `(r, s)` pair even for an identical payload. The `envelope_is_byte_stable_across_independent_signings` regression test from PR #50 (originally written for the Ed25519 implementation, which IS deterministic per RFC 8032 §5.1.6) is updated in the algorithm-switch PR to verify a weaker property: any signature from KMS verifies against the public key, but byte-equality across independent signings is NOT expected.

**Pre-publish self-test** (recommended for first-time + incident response): before uploading to production, point a local debug-build agent at a staging origin and confirm it picks up the envelope correctly. The regression tests in [`advisories.rs::tests`](../agent/src-tauri/src/advisories.rs) pin the wire format invariants, but a real envelope through real infra catches the proxy / TLS-MITM / CDN-rewriting failure modes the unit tests can't see.

---

## 6. Publish — upload to the well-known URL

The exact upload mechanic depends on how `/.well-known/hawcx/advisories.json` is served:

**Option A — S3-backed (recommended for AWS EKS hosting).**

```bash
# Production:
aws s3 cp envelope.json s3://hawcx-prod-wellknown/.well-known/hawcx/advisories.json \
  --content-type application/json \
  --cache-control "public, max-age=300"
```

Cache-control 5-min means the CDN refreshes within 5 min. For an active incident where every minute counts, invalidate the cache explicitly:

```bash
aws cloudfront create-invalidation \
  --distribution-id <prod-dist-id> \
  --paths /.well-known/hawcx/advisories.json
```

**Option B — ConfigMap-backed (if served directly from a kube static-file pod).**

```bash
kubectl create configmap hawcx-advisories \
  --from-file=advisories.json=envelope.json \
  --dry-run=client -o yaml \
  | kubectl apply -n hawcx-idp -f -
kubectl rollout restart deployment/hawcx-advisories-static -n hawcx-idp
```

The pod restart picks up the new ConfigMap within 30s.

**Post-upload verification.**

```bash
# 1. Fetch the published file and confirm it's the bytes you signed.
curl https://api.hawcx.com/.well-known/hawcx/advisories.json | sha256sum
sha256sum envelope.json

# 2. Verify the signature with a local debug build of the agent or a
#    standalone verify-only Rust tool (future utility).

# 3. Watch your fleet observability for incoming AdvisoryDenied
#    events (Event ID 3000) — these are the first signal that agents
#    are picking up the advisory.
```

---

## 7. Fetch + verify — what the agent does

On every agent startup (NOT periodic — see §9 limitations):

1. Detached tokio task spawned by [`main.rs`](../agent/src-tauri/src/main.rs) calls [`advisories::fetch_and_check(base_url, current_version, &http)`](../agent/src-tauri/src/advisories.rs).
2. `build_advisory_url(base_url)` derives the URL by stripping the path off `HAWCX_BASE_URL` and appending `/.well-known/hawcx/advisories.json`.
3. HTTP GET with a 5s timeout. 404, network failure, TLS failure → silently treated as "no advisory" and the agent continues. **Critical:** the fetch failure NEVER blocks startup. The kill-switch is best-effort; it can't be turned into a DoS by an attacker who can NAT-block the well-known URL.
4. On 200: parse the envelope JSON, base64-decode `payload_b64`, base64-decode `signature_b64`, run `verifying_key.verify_strict(&payload_bytes, &sig)` against each entry in `TRUSTED_OPS_KEYS_RAW`. Accept if ANY key verifies (this is what enables rotation overlap — see [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §Rotation).
5. JSON-parse the verified payload bytes. Run `check_running_version(&payload, env!("CARGO_PKG_VERSION"))`.

The verify-before-parse ordering is the property that makes this safe against malformed payloads: a tampered JSON body that's still syntactically valid fails the signature check FIRST, so a malicious payload never reaches the parser.

---

## 8. Match + enforce — what happens on a deny-list hit

On `check_running_version` returning `Some(AdvisoryMatch)`:

1. `state.set_restricted(true)` — atomic flag flip, immediate effect.
2. `eventlog::emit(EventId::AdvisoryDenied, Severity::Critical, format!("{reason}: {advisory_url}"))` — Event ID 3000 lands in the Windows Application Event Log. Customer's IT / SIEM sees the event.
3. `/v1/health` starts returning `503 SERVICE_UNAVAILABLE` (per IVV #5 fix in PR #39) with `integrity.status: "advisory_match"` in the body. SDK-side `probeAgent` (PR #49) sees `restricted: true` and surfaces the appropriate banner.
4. Every Hello-gated handler refuses with `503 INTEGRITY_FAILED` via the existing restricted-mode guard. Sign-ins, key derivations, account enrollment — all blocked until the agent is replaced.
5. `tracing::error!(advisory_url = %m.advisory_url, reason = %m.reason, "Agent entered restricted mode via advisory match")` — visible in `%LOCALAPPDATA%\Hawcx\agent\logs\agent.log` for any local support investigation.

**What the customer sees:**

- **Dashboard banner** (Engineering tab, Status tab): "Hawcx Agent in restricted mode — install the latest agent. [Advisory link]"
- **Demo / SDK consumers**: `probeAgent()` returns `{ restricted: true, integrity: ... }` instead of treating the agent as offline. Per-product UX recommendation: show a yellow "agent restricted" state, NOT a red "agent down" state — the agent is alive and refusing for a reason.
- **Authentication attempts**: 503 INTEGRITY_FAILED with the existing error code. SDKs that already understand restricted mode (post-PR #49) surface a clear recovery message.
- **Windows Event Log**: Event ID 3000, Application source, Critical severity. Picked up by any SIEM ingesting Application log.

---

## 9. Recovery — clearing the advisory

The advisory's effect is bounded by:

1. **Customer reinstalls a patched release.** The patched binary has a different `CARGO_PKG_VERSION`, so `check_running_version` no longer matches. The customer-side enforcement clears on the next agent start (which the new install triggers).
2. **Ops removes the advisory.** Once 90%+ of the fleet has rolled to a patched release (via heartbeat coverage telemetry), ops can publish an updated advisories.json with the bad version removed. Agents still on the old release would still match if they restart; agents on the new release ignore the file. Keeping bad versions in the deny list permanently is fine and recommended — the file only grows.

**Do NOT** issue a "rescind advisory" — there's no such envelope shape. The way to undo an advisory is to publish a new one that doesn't contain the version. The agent always trusts the freshest envelope.

---

## 10. Limitations + known gaps

These are real and worth understanding before treating the channel as bulletproof.

### 10.1 Startup-only fetch

The agent fetches advisories **once per process start**. A long-running agent that started before the bad advisory was issued will not see it until it restarts.

The Scheduled Task supervisor (Phase A.6 PR-7c) bounds this in practice:

- **Workstations** — agent restarts at every Logon trigger. Worst case: user is logged in continuously for days → no restart → no kill-switch propagation.
- **Always-on hosts (servers, kiosks)** — restart only happens on a crash (Event ID 1000 EventTrigger) or a `kill && restart` ops action. The supervisor does not periodically restart the agent.

**Mitigation paths (future work, not in this PR):**

- **Periodic re-fetch**: a background task that re-fetches every N hours (recommend 1h). Trivial code change in `advisories.rs::spawn_fetcher`; documented as a follow-up.
- **HUP signal** (Windows: `SetEvent` on a named kernel object): trigger a re-fetch on demand from the dashboard's IPC. Lets a user click "check for advisories now."
- **Push channel**: WebSocket or long-poll to the IDP. Significantly more infra; only worth it if the fleet is large enough that the polling-storm cost matters.

**For now**: the policy expectation is that **the slowest agent to pick up an advisory is bounded by ~24h** (a daily-restart cycle that workstations naturally hit). Servers without a daily restart should be flagged in customer onboarding as "please ensure agent restarts at least daily" — or accept that the kill-switch may take >24h to fully propagate.

### 10.2 Fetch failure is silent

`/.well-known/hawcx/advisories.json` returning 404 / 500 / network-error / TLS-fail → the agent silently treats it as "no advisory." This is intentional (best-effort doesn't block startup; can't be turned into DoS), but it means **if the well-known URL goes down, the kill-switch is silently disarmed for the duration of the outage**. Treat the URL's uptime SLO as part of the security posture, not as a generic web asset.

### 10.3 Rotation overlap window

When rotating KMS signing keys (PR 1 add-new public key to `TRUSTED_OPS_KEYS_RAW`, PR 2 remove-old per [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §5), both keys are trusted during the overlap window. A compromised "old" KMS key remains a valid signing key against any agent running pre-PR-2 firmware. **Plan rotation around fleet coverage**: don't ship PR 2 (drop old key) until heartbeat telemetry confirms ≥95% of the fleet has consumed PR 1 (add new key). The 30-day KMS `--pending-window-in-days` on `aws kms schedule-key-deletion` provides an outer bound — even with PR 2 merged, the old key remains revocable for 30 days before AWS irrevocably deletes it.

### 10.4 Placeholder ops key (status as of 2026-05-21)

The currently shipping `TRUSTED_OPS_KEYS_RAW` contains a single all-zeros Ed25519 placeholder which `verify_strict` correctly rejects. **The channel is functionally disabled in production today.** Two events arm it:

1. **The algorithm-switch code PR lands** — agent moves from Ed25519 to ECDSA P-256 (see [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §0). `TRUSTED_OPS_KEYS_RAW` becomes `&[[u8; 65]]` for SEC1 uncompressed P-256 public keys.
2. **The ceremony per [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §2 executes** — AWS KMS provisions the production key, the public key bytes are committed to source, the validation sign-and-verify smoke succeeds.

Until both happen, the channel is plumbed-but-disabled.

### 10.5 AWS-specific compromise vectors (KMS custody)

KMS-based custody shifts the threat surface from "physical USB / paper backup loss" (the air-gap model) to "IAM credential compromise + AWS account security." Practical implications:

- **Officer IAM credentials are the weakest link.** Hardware MFA on the assuming-account is mandatory (enforced via the assume-role trust policy's `aws:MultiFactorAuthPresent` condition); the role assumption requires fresh MFA (≤15 min via `aws:MultiFactorAuthAge`).
- **CloudTrail is the audit boundary.** Every `kms:Sign` event lands in CloudTrail with caller identity + key ARN + timestamp. EventBridge alerts on every sign event — should be rare enough that any unexpected sign is immediately actionable.
- **AWS region outage** does NOT disable signing if multi-region KMS keys are provisioned per [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §2.0. Officers fail over to `us-west-2` with the same key alias.
- **`hawcx-security` AWS account compromise** is the catastrophic case. Mitigations documented in the ceremony runbook §6: SCP that prevents `kms:ScheduleKeyDeletion` from any non-root principal (so an attacker can't preemptively destroy the key before mitigation); cross-account CloudTrail aggregation to a separate audit account for preserved forensics.

---

## 11. Decisions still pending

Seven pre-flight decisions from [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) §10 that block scheduling the first ceremony:

1. Which AWS account owns the `hawcx-security` KMS key? Is the cross-account IAM role assumption pattern accepted?
2. Who is the second officer with `kms:Sign` access?
3. Single-officer vs two-officer issuance policy?
4. Which AWS regions? (default recommendation: `us-east-1` primary + `us-west-2` replica)
5. Where will `https://<api-base>/.well-known/hawcx/advisories.json` actually be served from? (S3-backed via ingress rewrite, or ConfigMap-backed static-file pod — §3 of this doc lays out both options)
6. Break-glass: do we keep an offline IAM credential backup in a corporate safe for total-loss recovery? (See ceremony §6.)
7. Default rotation cadence — 18 months from key creation?

Plus two decisions specific to this flow doc:

8. **Algorithm-switch code PR ordering.** Land before or after the AWS infra is provisioned? Recommendation: code PR FIRST (lands the ECDSA P-256 implementation + placeholder bytes), THEN provision KMS, THEN the ceremony populates `TRUSTED_OPS_KEYS_RAW`. Avoids the "infra exists but agent code can't consume it" half-state.
9. **Periodic re-fetch policy** — do we add a 1h background re-fetch task in `advisories.rs::spawn_fetcher`, or accept the ≥24h propagation bound? Recommendation: ship the 1h re-fetch as a follow-up. ~30 lines. Marginal cost; meaningful reduction in worst-case kill-switch reach time.

---

## 12. Cross-references

- [ADVISORY-KEY-CEREMONY.md](ADVISORY-KEY-CEREMONY.md) — the ceremony runbook
- [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs) — the implementation
- [SECURITY-ARCHITECTURE.md](SECURITY-ARCHITECTURE.md) §12.3 — threat-model treatment of the channel
- [POSITIONING-CLAIMS.md](POSITIONING-CLAIMS.md) claim #13 — the customer-facing pitch
