# Advisory Key Ceremony — GA prereq #9b

_Author: Selva Kumaraswamy, CTO_
_Status: 2026-05-21 — runbook only; ceremony has NOT been executed; `TRUSTED_OPS_KEYS_RAW` in [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs) still holds the all-zeros placeholder._

This runbook is what the in-person ceremony executes to generate, custody, and rotate the Ed25519 signing keys that authorize emergency kill-switch advisories on the deployed Hawcx Desktop Agent fleet.

The kill-switch channel is **independent of EV cert revocation** — when EV revocation takes days and there's a known-bad release on the fleet, this channel lets you flip every running agent into restricted mode in minutes. The channel only works if at least one trusted private key exists and the corresponding public key is in `TRUSTED_OPS_KEYS_RAW`.

---

## TL;DR

| | |
|---|---|
| **Algorithm** | Ed25519 (matches [`advisories.rs`](../agent/src-tauri/src/advisories.rs) `verify_strict`) |
| **Holders** | 2 minimum (Selva + 1 designated officer) |
| **Custody** | Per-holder: air-gapped USB drive + paper backup of the 32 private-key bytes |
| **HSM** | NOT required — air-gapped machine + offline storage is the recommended cost/complexity floor for a startup |
| **Rotation** | `Vec<VerifyingKey>` already supports overlap rotation; add new key alongside old, ship, wait for fleet rollover, remove old in a later release |
| **Signing cadence** | Expected ≤ 2× per year. Tooling does not need to be ergonomic; it needs to be **auditable** |

---

## Pre-flight decisions (must answer before scheduling the ceremony)

1. **Who is the second key-holder?**
   Must be:
   - Officer of Hawcx Inc. (so the key is corporate-controlled, not personal)
   - Reachable on ~24h notice
   - Has their own air-gapped machine OR can use a clean USB-boot drive on a shared one

2. **Where do the paper backups live?**
   Recommended: each holder keeps their own paper backup in a sealed envelope in a **fire-resistant safe at a personal address** (NOT the office — geographic separation matters). Document the address; don't disclose contents.

3. **What is the advisory issuance authority?**
   Either holder can compose + sign an advisory independently — that's the property the `Vec<VerifyingKey>` shape gives you. But the agent has no notion of "who signed" — once published, ANY signature from a trusted key is binding. Decide:
   - Do you require two-person agreement before issuing? (Recommended for the first 6 months; revisit after first real incident.)
   - Who must be notified post-issuance? (Recommended: every Hawcx officer + the customer success lead.)

4. **What's the rotation cadence?**
   - Default: rotate one key per year (calendar-driven, not incident-driven).
   - Forced rotation: anytime a USB drive is lost, a paper backup is destroyed, or a holder departs Hawcx.

---

## Ceremony — step-by-step

### Materials per holder

- 1 air-gapped laptop (no WiFi card OR WiFi/Bluetooth physically disabled — Apple Silicon: in Recovery, run `nvram` to confirm; Windows: BIOS-disable). Linux Live USB on a clean machine works too.
- 1 USB drive (preferably FIPS 140-2 Level 3 hardware-encrypted, e.g. Kingston IronKey D300). New, unused.
- Paper, pen, sealed envelope.
- A standard offline OpenSSL 3.x install (`openssl version` — confirm 3.0+).

### Step 1 — Generate

On each holder's air-gapped laptop, separately, then meet to combine the public keys:

```bash
# Generate Ed25519 keypair. -outform PEM is the default; explicit for clarity.
openssl genpkey -algorithm ED25519 -out ops-key-${holder}.pem

# Extract the 32-byte raw public key. Ed25519 PEMs are 44 bytes of base64-
# encoded SubjectPublicKeyInfo; the last 32 bytes after DER stripping are
# the actual public key.
openssl pkey -in ops-key-${holder}.pem -pubout -outform DER \
  | tail -c 32 \
  | xxd -p -c 32

# Output: 64 hex chars on one line. THIS is what goes into TRUSTED_OPS_KEYS_RAW.
```

**Save the output.** Each holder reads their hex string aloud to the other; the other writes it down independently and confirms a match by reading back. The pair-check is the human MAC against typos.

### Step 2 — Extract the private key (raw 32 bytes, for paper backup)

```bash
# The PEM format embeds the private key inside an OCTET STRING. Extract:
openssl pkey -in ops-key-${holder}.pem -outform DER \
  | tail -c 32 \
  | xxd -p -c 32

# Output: 64 hex chars on one line. THIS is the secret value.
```

Each holder writes this as either:
- **Raw hex** (64 chars) on paper, OR
- **BIP39 wordlist** (24 words for 256 bits + checksum) — use any offline BIP39 tool. Words are more typo-resistant than hex.

Seal in an envelope. Initial across the seal. Photograph the SEAL (not the contents) for tamper-evidence record-keeping.

### Step 3 — Sanitize and store

- Copy `ops-key-${holder}.pem` to the holder's encrypted USB drive.
- `shred -u -n 3 ops-key-${holder}.pem` on the laptop. Verify the file is gone.
- Unmount the USB drive and physically remove it. Lock it in the holder's safe.
- Power off the laptop. Don't reconnect to a network until you've confirmed the keys are not in `/tmp`, `~/.bash_history`, `~/.zsh_history`, or any clipboard manager.

### Step 4 — Commit the public keys

The two 64-hex-char strings from Step 1 are the public keys. Update [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs):

```rust
const TRUSTED_OPS_KEYS_RAW: &[[u8; 32]] = &[
    // Selva (ceremony 2026-MM-DD, paper backup #001, USB drive #A1)
    [0xAA, 0xBB, /* ... 32 bytes ... */],
    // <second-holder> (ceremony 2026-MM-DD, paper backup #002, USB drive #B1)
    [0xCC, 0xDD, /* ... 32 bytes ... */],
];
```

Commit as `feat(advisories): replace placeholder with production ops keys (GA prereq #9b)`. Open a PR. **Do not include the private keys** anywhere in the commit, comment, PR body, or CI log. The public keys are non-secret — they're literally what every downloaded agent will hold.

Merge the PR. Cut a release. The kill-switch is now armed.

### Step 5 — Validate the channel end-to-end

Before declaring the ceremony complete, produce + verify an advisory that should match no version (so it's harmless on the wire) and confirm:

1. One holder signs a "no-op" advisory using their air-gapped laptop:
   ```json
   {
     "schema_version": 1,
     "issued_at": "2026-MM-DDTHH:MM:SSZ",
     "advisories": [
       { "type": "deny_version",
         "versions": ["0.0.0-ceremony-validation-do-not-deploy"],
         "reason": "ceremony-validation",
         "advisory_url": "https://hawcx.com/advisories/ceremony-validation",
         "issued_at": "2026-MM-DDTHH:MM:SSZ" }
     ]
   }
   ```
2. Publish to a **staging** well-known URL (not production).
3. Point a local dev build at the staging URL via `HAWCX_BASE_URL`. Confirm the agent fetches, verifies the signature, and reports the deny-list match in the dashboard's Engineering tab.
4. Confirm the agent does NOT enter restricted mode (because the running version `1.x.y` doesn't match `0.0.0-ceremony-validation-do-not-deploy`).
5. Wipe the staging file. The ceremony is complete.

---

## Signing an advisory (post-ceremony, real incident)

The minimal CLI for an air-gapped laptop. Save as `sign-advisory.sh`:

```bash
#!/usr/bin/env bash
# Usage: sign-advisory.sh <ops-key.pem> <payload.json> > envelope.json
set -euo pipefail
KEY="${1:?key path required}"
PAYLOAD="${2:?payload path required}"

# Sign the raw payload bytes (matches advisories.rs::parse_and_verify).
SIG=$(openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$PAYLOAD" | base64 -w0)
PAYLOAD_B64=$(base64 -w0 < "$PAYLOAD")

cat <<EOF
{
  "envelope_version": 1,
  "payload_b64": "${PAYLOAD_B64}",
  "signature_b64": "${SIG}"
}
EOF
```

Test it on the air-gapped machine before relying on it in an incident. The unit tests in [`agent/src-tauri/src/advisories.rs`](../agent/src-tauri/src/advisories.rs) (under `#[cfg(test)] mod tests`) pin the wire-format contract — `rotation_overlap_both_old_and_new_keys_verify`, `signature_from_a_revoked_key_does_not_verify_post_rotation`, and `envelope_is_byte_stable_across_independent_signings` cover the agent-side verifier behavior. End-to-end validation of a `sign-advisory.sh` envelope against the agent's parser is a follow-up — when the dedicated `tests/advisory_publishing_smoke.rs` integration test ships, this paragraph will be swapped to point at it.

---

## Rotation

The `Vec<VerifyingKey>` design accepts overlap rotation natively. To rotate a key (e.g. holder departs Hawcx, USB drive lost):

1. **Surviving holder** runs Steps 1–3 to generate a new keypair (the replacement).
2. **PR 1**: add the new public key alongside the existing ones in `TRUSTED_OPS_KEYS_RAW`. Both old + new keys are trusted. Ship a release. Wait until heartbeat telemetry confirms ≥ 95% of the fleet has consumed the new release.
3. **PR 2**: remove the old public key. Ship a release. The old private key is now useless against any agent running the new release.
4. **Destroy the old material**: shred the old USB drive, burn the old paper backup, photograph the destruction, file the photo with the ceremony record.

Do NOT remove an old key in the same PR that adds the new one — agents running pre-PR-1 builds wouldn't accept advisories signed by either. Overlap is the only safe path.

---

## What this runbook does NOT cover

- **Cert revocation** of the Authenticode signing cert. That's the EV CA's responsibility and is documented separately in the (future) [docs/EV-CERT-CUSTODY.md](EV-CERT-CUSTODY.md) when PR-8 lands.
- **The well-known URL serving infrastructure**. The CDN / Cloudflare / static-hosting setup that exposes `https://hawcx.com/.well-known/hawcx/advisories.json` is a separate ops concern.
- **HSM-based custody**. The runbook above uses air-gapped offline storage. If you later want HSM-backed signing (e.g. for SOC 2 / FedRAMP), the existing `Vec<VerifyingKey>` works with any backend that can produce Ed25519 signatures — see SSL.com eSigner Cloud HSM or YubiHSM 2 docs.

---

## Ceremony record template

Filed in the security archive after each ceremony. Append-only.

```
Ceremony: <2026-MM-DD>
Type: <initial / rotation / replacement>
Holders present: <names>
Public keys added: <hex>
Public keys removed: <hex or N/A>
Paper backups created: <count, locations>
USB drives created: <count, serials>
Witness: <name>
Recording: <if any — file ID + location>
Notes:
```

---

## Open questions to settle BEFORE scheduling

1. Who is the second key-holder? _(blocks Step 1)_
2. Where are the paper backups stored? _(blocks Step 2)_
3. Single-holder vs two-holder issuance policy? _(blocks the post-ceremony incident-response playbook — separate doc)_
4. Where will `https://hawcx.com/.well-known/hawcx/advisories.json` actually be served from? _(blocks Step 5 validation — staging URL needs to exist)_
5. Default rotation cadence — 12 months from ceremony date? _(blocks the calendar reminder)_

When these are answered, the ceremony itself is ~2 hours start-to-finish per holder.
