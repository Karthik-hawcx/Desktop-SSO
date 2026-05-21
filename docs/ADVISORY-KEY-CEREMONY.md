# Advisory Key Ceremony — AWS KMS (GA prereq #9b)

_Author: Selva Kumaraswamy, CTO_
_Status: 2026-05-21 — runbook only; KMS keys have NOT been created; `TRUSTED_OPS_KEYS_RAW` in [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs) still holds the all-zeros Ed25519 placeholder._

This runbook is what an AWS-native Hawcx ops team executes to provision, custody, and rotate the signing keys that authorize emergency kill-switch advisories on the deployed Hawcx Desktop Agent fleet. Companion to the operational view at [ADVISORY-INCIDENT-FLOW.md](ADVISORY-INCIDENT-FLOW.md).

The kill-switch channel is **independent of EV cert revocation** — when EV revocation takes days and there's a known-bad release on the fleet, this channel lets you flip every running agent into restricted mode in minutes. The channel only works if AWS KMS holds the production signing key(s) and the corresponding public key(s) are in `TRUSTED_OPS_KEYS_RAW`.

---

## TL;DR

| | |
|---|---|
| **Algorithm** | **ECDSA P-256** — AWS KMS `KeySpec=ECC_NIST_P256`, `KeyUsage=SIGN_VERIFY`, signing algorithm `ECDSA_SHA_256`. Replaces the current Ed25519 implementation in `advisories.rs` — see §0 below. |
| **Key custody** | AWS KMS asymmetric customer-managed key. Private key never leaves KMS; signing happens via `kms:Sign` API. |
| **Access control** | IAM. Only designated officer roles can call `kms:Sign` against the key. `kms:GetPublicKey` + `kms:Verify` are widely readable. |
| **Audit** | CloudTrail records every `kms:Sign` call automatically. EventBridge alert on any sign event (should be rare). |
| **Multi-region** | KMS multi-region key with replicas in `us-east-1` (primary), `us-west-2` (secondary), and optionally `eu-west-1` (tertiary). Active-active for read; signs in any replica. |
| **Rotation** | Manual via key creation + `TRUSTED_OPS_KEYS_RAW` update. AWS KMS auto-rotation does NOT apply to asymmetric signing keys. Standard overlap pattern: PR 1 add new key, PR 2 remove old, then `aws kms schedule-key-deletion --pending-window-in-days 30`. |
| **Signing cadence** | Expected ≤ 2× per year. Tooling does not need to be ergonomic; it needs to be **auditable**. CloudTrail does the auditing for free. |
| **Cost** | ~$1/month per asymmetric KMS key + $1/month per regional replica + $0.03 per 10,000 signs. ~$5/month total for 1 primary + 2 replicas. |

---

## 0. Algorithm switch — prerequisite code PR

**This spec assumes** the agent has swapped from Ed25519 to ECDSA P-256 in `agent/src-tauri/src/advisories.rs`. AWS KMS does not natively support Ed25519 signing (as of 2026-05); the supported asymmetric KeySpecs are RSA, ECDSA over P-256 / P-384 / P-521, ECDSA over secp256k1, and ML-DSA. ECDSA P-256 is the natural choice — smallest ECDSA signature, broadest library support, fast verify.

Code change scope (bounded; a separate PR before this runbook is operationalized):

- Swap `ed25519-dalek` for the `p256` crate (or `ecdsa` + `p256` companion).
- Change `TRUSTED_OPS_KEYS_RAW` from `&[[u8; 32]]` (Ed25519 32-byte public key) to `&[[u8; 65]]` (SEC1 uncompressed P-256 public key — `0x04` prefix + 32 byte X + 32 byte Y) or `&[[u8; 33]]` (SEC1 compressed). Recommend uncompressed for grep-ability in source.
- `verify_strict` → `Verifier::verify` from the `ecdsa` crate. ECDSA has no low-order-point hazard, so the `verify_strict` doc-comment guardrail goes away.
- Update `make_envelope` helper in `advisories::tests` and the 3 rotation tests added in PR #50 (constants change; structure unchanged).
- Update `docs/ADVISORY-INCIDENT-FLOW.md` §7 to name `ECDSA_SHA_256` as the signing algorithm.

When the algorithm-switch PR lands AND the ceremony below has run, the channel is armed.

---

## 1. Pre-flight decisions (must answer before scheduling the ceremony)

1. **Which AWS account owns the KMS key?**
   Recommended: a dedicated `hawcx-security` AWS account (separate from `hawcx-prod` where the IDP runs). Cross-account access via IAM role assumption protects against an IDP-compromise blast radius reaching the kill-switch key.

2. **Which IAM principals can call `kms:Sign`?**
   Recommended: a single IAM role `arn:aws:iam::<security-account>:role/AdvisorySignOps` that exactly two officers can assume via cross-account assume-role. Officers must use hardware MFA (YubiKey or equivalent) for the assumption. Document the IAM role's trust policy + the officer-side AWS profiles in the ceremony record.

3. **Which regions?**
   Recommended: `us-east-1` (primary), `us-west-2` (secondary). If Hawcx has EU customers under a data-residency requirement, add `eu-west-1`. Multi-region keys replicate active-active — signing in any region produces identical signatures.

4. **Key alias naming?**
   Recommended: `alias/hawcx/agent-advisory-signing-v1` (primary). Increment the version suffix on every rotation so the alias name doubles as a rotation log.

5. **Single-officer vs two-officer issuance policy?**
   Either officer can independently call `kms:Sign` — that's the property the IAM role gives both. Decide:
   - Do you require two-officer agreement (e.g. one composes the payload, the other signs) before issuing? Recommended for the first 6 months; revisit after first real incident.
   - Notification post-issuance? Recommended: every Hawcx officer + the customer success lead, via Slack webhook fired from EventBridge.

6. **Where will `https://<api-base>/.well-known/hawcx/advisories.json` actually be served from?**
   See [ADVISORY-INCIDENT-FLOW.md §3](ADVISORY-INCIDENT-FLOW.md) for two K8s implementation sketches (S3-backed or ConfigMap-backed). Same hostname as `HAWCX_BASE_URL`.

7. **Default rotation cadence?**
   Default: 18 months from key creation, calendar-driven. Forced rotation: anytime an officer's IAM credentials are confirmed-compromised, or an officer departs Hawcx.

---

## 2. Ceremony — step-by-step

### Materials

- Two officers, each on their own machine (no air-gap required — KMS handles the secret material).
- Each officer has an AWS CLI profile (`~/.aws/credentials`) configured with their personal IAM user, hardware MFA enrolled.
- The `AdvisorySignOps` IAM role + key policy are pre-provisioned (Terraform / CDK — see §2.0 below).

### Step 2.0 — Provision IAM + KMS via IaC (one-time, BEFORE the ceremony)

This part is automation, not a "ceremony" per se. Land it as a regular infra PR in the `hawcx-security` AWS account.

```hcl
# Terraform sketch. Adapt to your IaC of choice.

resource "aws_kms_key" "agent_advisory_v1" {
  description              = "Hawcx Desktop Agent advisory signing — primary, ECDSA P-256"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  multi_region             = true

  deletion_window_in_days = 30
  enable_key_rotation     = false  # N/A for asymmetric; manual rotation only

  tags = {
    Component = "hawcx-agent"
    Purpose   = "advisory-signing"
    Version   = "v1"
  }
}

resource "aws_kms_alias" "agent_advisory_v1" {
  name          = "alias/hawcx/agent-advisory-signing-v1"
  target_key_id = aws_kms_key.agent_advisory_v1.key_id
}

# Replica in us-west-2.
resource "aws_kms_replica_key" "agent_advisory_v1_usw2" {
  provider                = aws.us_west_2
  primary_key_arn         = aws_kms_key.agent_advisory_v1.arn
  deletion_window_in_days = 30
}

resource "aws_iam_role" "advisory_sign_ops" {
  name = "AdvisorySignOps"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        AWS = [
          "arn:aws:iam::${var.hawcx_corp_account}:user/selva",
          "arn:aws:iam::${var.hawcx_corp_account}:user/<second-officer>",
        ]
      }
      Action = "sts:AssumeRole"
      Condition = {
        Bool = { "aws:MultiFactorAuthPresent" = "true" }
        NumericLessThan = { "aws:MultiFactorAuthAge" = "900" }  # 15-min freshness
      }
    }]
  })
}

resource "aws_iam_role_policy" "advisory_sign_ops" {
  role = aws_iam_role.advisory_sign_ops.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"]
      Resource = aws_kms_key.agent_advisory_v1.arn
    }]
  })
}

# Read-only access for verification + audit roles is broader; keep
# this narrow.
```

Apply via your normal IaC pipeline. The key + alias + IAM role land before the ceremony starts.

### Step 2.1 — Extract the public key (during the ceremony)

Both officers do this together via screen-share so each can witness the other's invocation. The public-key bytes are non-secret; the witness is for ceremony-record integrity, not confidentiality.

```bash
# Assume the AdvisorySignOps role via the officer's MFA-required path.
aws sts assume-role \
  --role-arn arn:aws:iam::<security-account>:role/AdvisorySignOps \
  --role-session-name ceremony-2026-MM-DD \
  --serial-number arn:aws:iam::<corp-account>:mfa/<officer> \
  --token-code <6-digit-MFA>

# Configure the temporary credentials as the active CLI session.
export AWS_ACCESS_KEY_ID=<from-above>
export AWS_SECRET_ACCESS_KEY=<from-above>
export AWS_SESSION_TOKEN=<from-above>

# Pull the public key. Output is base64-encoded DER SubjectPublicKeyInfo.
aws kms get-public-key \
  --key-id alias/hawcx/agent-advisory-signing-v1 \
  --query PublicKey \
  --output text \
  | base64 -d > agent-advisory-v1.spki.der

# Convert to SEC1 uncompressed (the format `TRUSTED_OPS_KEYS_RAW` will hold).
openssl pkey -pubin -inform DER -in agent-advisory-v1.spki.der \
  -outform DER \
  | tail -c 65 \
  | xxd -p -c 65

# Output: 130 hex chars (65 bytes), starts with "04". THIS is what goes
# into TRUSTED_OPS_KEYS_RAW.
```

Both officers read the hex aloud to each other and to the ceremony witness (record-keeping role — typically the customer success lead). The pair-check is the human MAC against any local environment tampering between `aws kms get-public-key` and the source-code update.

### Step 2.2 — Commit the public key

Update [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs):

```rust
// SEC1 uncompressed P-256 public keys (65 bytes: 0x04 || X || Y).
// Each entry corresponds to one AWS KMS asymmetric signing key.
const TRUSTED_OPS_KEYS_RAW: &[[u8; 65]] = &[
    // alias/hawcx/agent-advisory-signing-v1
    //   ARN: arn:aws:kms:us-east-1:<security-account>:key/<uuid>
    //   Ceremony: 2026-MM-DD, ceremony record #001
    //   Officers present at extraction: Selva, <second-officer>
    [0x04, 0xAA, 0xBB, /* ... 64 more bytes ... */],
];
```

Commit as `feat(advisories): activate AWS KMS production signing key v1 (GA prereq #9b)`. PR description names the key ARN, the ceremony date, and the IAM role used. Merge after a second pair of eyes (preferably one of the two officers + an engineer).

The private key NEVER appears in the commit, comment, PR body, CI log, or any artifact stored outside AWS KMS. There IS no private key on disk — it lives only in HSM-backed KMS storage.

### Step 2.3 — Validate the channel end-to-end

Before declaring the ceremony complete, sign a "no-op" advisory and confirm the agent picks it up.

1. One officer signs a ceremony-validation payload (see §3 below for the exact command).
2. Publish to a **staging** well-known URL (NOT production).
3. Point a local dev build at the staging origin via `HAWCX_BASE_URL`. Confirm the agent fetches, verifies the signature, and reports the deny-list match in the dashboard's Engineering tab.
4. Confirm the agent does NOT enter restricted mode (because the running version `1.x.y` doesn't match the ceremony-validation version `0.0.0-ceremony-validation-do-not-deploy`).
5. Wipe the staging file.
6. EventBridge / CloudTrail confirms exactly one `kms:Sign` event for this validation — file the CloudTrail event ID in the ceremony record.

---

## 3. Signing an advisory (post-ceremony, real incident)

The single CLI invocation that an officer runs on their normal workstation. No air-gapped laptop, no USB drive, no paper backup — KMS holds the secret.

Save as `sign-advisory.sh`:

```bash
#!/usr/bin/env bash
# Usage: sign-advisory.sh <payload.json>
#   Requires: AWS CLI 2.x, AWS profile with AdvisorySignOps role
#             active (MFA-bound, 15-min freshness), jq, base64.
#   Output:   envelope JSON on stdout (suitable for upload to
#             /.well-known/hawcx/advisories.json).
set -euo pipefail
PAYLOAD="${1:?payload path required}"
KEY_ALIAS="${KEY_ALIAS:-alias/hawcx/agent-advisory-signing-v1}"

# Sign the raw payload bytes (the agent's verify path hashes inline
# via ECDSA_SHA_256; KMS does the same hashing on the sign side when
# message-type=RAW).
SIG_B64=$(aws kms sign \
  --key-id "$KEY_ALIAS" \
  --message "fileb://$PAYLOAD" \
  --message-type RAW \
  --signing-algorithm ECDSA_SHA_256 \
  --output text \
  --query Signature)

PAYLOAD_B64=$(base64 -w0 < "$PAYLOAD")

jq -nc \
  --arg payload "$PAYLOAD_B64" \
  --arg sig "$SIG_B64" \
  '{envelope_version: 1, payload_b64: $payload, signature_b64: $sig}'
```

Important properties:

- **AWS CloudTrail logs the `kms:Sign` call automatically.** No manual audit setup needed; the call appears in the security account's CloudTrail trail with caller identity (officer's IAM session), timestamp, key ID, and message digest. EventBridge alerts (per §4 below) fire on this event.
- **The signature format is DER-encoded ECDSA `(r, s)` — NOT the raw 64-byte concatenation Ed25519 produces.** The agent's verify path (in [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs) post-PR #52) calls `Signature::from_der` to consume the KMS output directly.
- **Determinism.** ECDSA over P-256 is by default randomized (each sign produces a different `r`). KMS does NOT support deterministic ECDSA (RFC 6979). The agent's `verify_is_agnostic_to_per_message_nonce_derivation` regression test (added in PR #52, replacing PR #50's Ed25519-byte-stability test) covers this: verify accepts signatures regardless of how `k` was derived.

Test the envelope on a staging origin before relying on it in an incident. The unit tests in [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs) (under `#[cfg(test)] mod tests`) pin the wire-format contract — `rotation_overlap_both_old_and_new_keys_verify`, `signature_from_a_revoked_key_does_not_verify_post_rotation`, `verify_is_agnostic_to_per_message_nonce_derivation`, `placeholder_is_filtered_from_trust_anchor`, and `placeholder_constant_is_all_zeros` cover the agent-side verifier behavior. End-to-end validation of a `sign-advisory.sh` envelope against a real agent build is a follow-up — when a dedicated `tests/advisory_publishing_smoke.rs` integration test ships, this paragraph will be swapped to point at it.

---

## 4. Audit + monitoring

Set up once in `hawcx-security` AWS account:

### CloudTrail

Already on by default. Confirm:

```bash
aws cloudtrail describe-trails \
  --query 'trailList[?contains(EventSelectors[].DataResources[].Values[],`arn:aws:kms`)]'
```

If no KMS data-event tracking is in place, add it (KMS management events are always logged; key-usage events are opt-in):

```hcl
resource "aws_cloudtrail" "hawcx_security_full" {
  name           = "hawcx-security-full"
  s3_bucket_name = aws_s3_bucket.audit_logs.id

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::KMS::Key"
      values = ["arn:aws:kms:*:*:key/*"]
    }
  }
}
```

### EventBridge alert on every advisory-key sign

```hcl
resource "aws_cloudwatch_event_rule" "advisory_sign_alert" {
  name = "hawcx-advisory-sign-detected"
  event_pattern = jsonencode({
    source      = ["aws.kms"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName    = ["Sign"]
      resources    = [{ ARN = [{ prefix = "arn:aws:kms:*:*:key/" }] }]
      requestParameters = {
        keyId = [aws_kms_key.agent_advisory_v1.arn]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "slack" {
  rule = aws_cloudwatch_event_rule.advisory_sign_alert.name
  arn  = aws_sns_topic.security_alerts.arn
  # ... SNS -> Lambda -> Slack webhook ...
}
```

Every `kms:Sign` against the advisory key fires a Slack alert in #security-alerts with caller identity + key ARN + timestamp. A real advisory issuance shows up there within ~2 minutes of the CLI call. An unexpected sign event = an immediate incident.

---

## 5. Rotation

The `Vec<VerifyingKey>` design in `advisories.rs` accepts overlap rotation natively. To rotate the production key (default cadence 18 months; or forced after credential compromise):

1. **Provision the new key via IaC.** Add a new `aws_kms_key.agent_advisory_v2` resource alongside `v1`. Apply. New alias `alias/hawcx/agent-advisory-signing-v2` is live.
2. **Extract the new public key** (§2.1) and **PR 1**: add the new SEC1 bytes to `TRUSTED_OPS_KEYS_RAW` ALONGSIDE the existing one. Ship a release. Wait until heartbeat telemetry confirms ≥ 95% of the fleet has consumed the new release.
3. **Switch ops tooling** to sign against the v2 alias. The default `KEY_ALIAS` in `sign-advisory.sh` updates to v2.
4. **PR 2**: remove the v1 public key from `TRUSTED_OPS_KEYS_RAW`. Ship a release.
5. **Schedule the v1 KMS key for deletion**:
   ```bash
   aws kms schedule-key-deletion \
     --key-id alias/hawcx/agent-advisory-signing-v1 \
     --pending-window-in-days 30
   ```
   30-day pending-deletion window is the protection against accidental destruction. The key remains queryable + revocable during the window; on day 30 AWS irrevocably deletes the key material.
6. After 30 days, the v1 key + replicas are gone. Update the IaC to remove the v1 resource declarations.

Do NOT remove a v1 entry from `TRUSTED_OPS_KEYS_RAW` in the same PR that adds v2 — agents running pre-PR-1 builds would accept neither. Overlap is the only safe path. The rotation regression tests added in [PR #50](https://github.com/hawcx/hx_desktop_agent/pull/50) pin this invariant.

---

## 6. Disaster recovery

### IAM credential compromise (one officer's keys leaked)

1. Rotate the compromised officer's IAM credentials immediately (AWS Console + force-MFA-reauth).
2. Revoke any active STS session tokens via `aws iam delete-access-key` + IAM session revocation policy.
3. Audit CloudTrail for any unauthorized `kms:Sign` calls during the compromise window.
4. If signing was confirmed-compromised: schedule the affected KMS key for deletion + run a rotation (§5). The 30-day deletion window gives you time to do the rotation cleanly.

### AWS region outage

Multi-region KMS keys (provisioned in §2.0) provide active-active failover. If `us-east-1` is unreachable, officers can sign in `us-west-2` with the same key alias — the signature is identical (KMS multi-region key replicas share material). Update `sign-advisory.sh` to set `--region us-west-2` when primary is unreachable; no other change.

### Hawcx AWS account compromise (most serious)

If the entire `hawcx-security` account is compromised (root credentials, IAM admin access), the attacker controls the kill-switch key and can issue malicious advisories that deny-list legitimate releases. Mitigations:

- AWS Organizations SCP that prevents `kms:ScheduleKeyDeletion` from any non-root principal (so an attacker can't preemptively delete the key before mitigation).
- Cross-account read-only CloudTrail aggregation to a separate `hawcx-audit` AWS account, so post-compromise forensics is preserved even if `hawcx-security` is fully owned.
- Recovery path: from a clean account, generate a new KMS key + ship a release with a new `TRUSTED_OPS_KEYS_RAW` that does NOT include the compromised key. This is a manual hard-rotation; document the customer comms playbook separately.

### Total loss of `TRUSTED_OPS_KEYS_RAW` keys

If both v1 + (any v2) signing keys are lost (or all officers depart Hawcx with no successor having `kms:Sign` access), the kill-switch is dead until a new release ships with a new `TRUSTED_OPS_KEYS_RAW`. The channel fails closed — no signatures verify, all fetched advisories are rejected, agents continue running. EV revocation remains the slow fallback in this case.

To make total-loss recovery faster: keep one officer's IAM credentials backed up in a corporate safe (offline, sealed envelope, dual-control for retrieval). This brings the air-gap-style custody back as a "break-glass" mechanism without making it the primary path.

---

## 7. Cost

Quantified at AWS standard pricing (2026-05-21):

| Item | Unit cost | Hawcx expected |
|---|---|---|
| Primary asymmetric KMS key | $1/month | $1/month |
| Replica in second region | $1/month per region | $1/month (us-west-2) |
| Replica in third region | $1/month per region | $0 (skip eu-west-1 until needed) |
| `kms:Sign` API calls | $0.03 per 10,000 | $0 effectively (≤ 2 sign events/year) |
| CloudTrail data events | $0.10 per 100,000 events | $0 effectively |
| EventBridge rules + SNS + Lambda | Free tier covers expected volume | $0 |
| **Total** | | **~$2-3/month** |

For comparison: HSM-based custody (AWS CloudHSM) is ~$1,050/month per HSM cluster. KMS is 500× cheaper for this use case.

---

## 8. What this runbook does NOT cover

- **The algorithm-switch code PR** that moves `advisories.rs` from Ed25519 to ECDSA P-256. Documented at the top of this runbook as the prerequisite. Bounded ~150 LOC + test updates. Lands as a separate PR before the ceremony.
- **EV cert custody.** Authenticode signing cert for the agent binary is a separate concern, documented in the (future) [docs/EV-CERT-CUSTODY.md](EV-CERT-CUSTODY.md) when Phase A.6 PR-8 lands. Possible AWS angle: KMS-backed code signing via AWS Signer + CloudHSM for the EV-cert private key. Out of scope for the kill-switch channel.
- **The well-known URL serving infrastructure.** See [ADVISORY-INCIDENT-FLOW.md §3](ADVISORY-INCIDENT-FLOW.md) for K8s ingress patterns. Decision already locked in: same hostname as `HAWCX_BASE_URL`.

---

## 9. Ceremony record template

Filed in the security archive after each ceremony. Append-only.

```
Ceremony: <2026-MM-DD>
Type: <initial / rotation / replacement>
Officers present: <names>
Witness: <name + role>
Recording: <Zoom / Chime / screen-share file ID + location>

KMS keys created: <alias + ARN(s)>
KMS keys deleted: <alias + ARN(s) + scheduled deletion date>
TRUSTED_OPS_KEYS_RAW PR: <#NNN>
IAM role: <ARN of AdvisorySignOps>
CloudTrail event IDs for validation sign: <list>

Open follow-ups: <e.g. update sign-advisory.sh default alias to v2>
Notes:
```

---

## 10. Open questions to settle BEFORE scheduling

1. Which AWS account owns the `hawcx-security` KMS key? Is the cross-account IAM role assumption pattern accepted? _(blocks Step 2.0)_
2. Who is the second officer with `kms:Sign` access? _(blocks Step 2.0 trust policy)_
3. Single-officer vs two-officer issuance policy? _(blocks the incident-response playbook)_
4. Which regions? _(blocks Step 2.0 replica resources)_
5. Where will `https://<api-base>/.well-known/hawcx/advisories.json` actually be served from? Two K8s patterns in [ADVISORY-INCIDENT-FLOW.md §3](ADVISORY-INCIDENT-FLOW.md). _(blocks Step 2.3 validation)_
6. Break-glass: do we keep an offline IAM credential backup in a corporate safe for total-loss recovery? _(see §6 — recommended but adds operational discipline)_
7. Default rotation cadence — 18 months from key creation? _(blocks the calendar reminder)_

When these are answered, Step 2.0 takes ~1 day (IaC PR + apply), and Steps 2.1-2.3 ~1 hour total per ceremony.
