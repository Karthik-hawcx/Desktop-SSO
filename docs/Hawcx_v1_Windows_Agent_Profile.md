# Hawcx v1 — Windows Agent Profile

**TPM-Backed UAK via NCrypt Platform Provider with 2-of-2 XOR-Split Ed25519 Signing Key**

_Author: Selva Kumaraswamy, CTO_

---

## 1. Overview

This document specifies the Windows-agent profile of the Hawcx v1 authentication protocol. It is the structural counterpart to the browser-profile and mobile-profile specifications. The wire protocol, the server-side state machine, and the registration and login ceremonies are unchanged. What changes is the local cryptographic execution environment available to the client.

The browser profile is constrained by WebCrypto. WebCrypto exposes no XOR primitive over `CryptoKey` objects and provides no API for memory-locked buffers, so the browser profile stores the full Ed25519 seed under AES-GCM locally and accepts that the seed is materialised in JavaScript memory at signing time. The Windows agent is a long-running native process — typically a Windows Service or scheduled task running as the user, or as `LocalSystem` for machine-bound deployments — and has direct access to the Cryptography API: Next Generation. Specifically the agent calls `NCrypt.dll` for TPM-backed persistent key storage through the Microsoft Platform Crypto Provider, `BCrypt.dll` for in-process symmetric primitives and CSPRNG, and a software Ed25519 implementation (libsodium statically linked, in the reference design) for signing-key expansion and signature production.

Two architectural changes follow from this. First, the User App Key lives inside the TPM. The private scalar never leaves the chip. The UAKOH is an `NCRYPT_KEY_HANDLE` bound to a persistent key name owned by the agent's security principal, and the shared secret SS is produced inside the TPM by `NCryptSecretAgreement`. The agent provides a peer ECDH P-256 public key to the TPM, the TPM performs the Diffie–Hellman computation against the resident UAK private key, and the resulting SS is exposed to the agent only as an opaque `NCRYPT_SECRET_HANDLE`. Second, the Ed25519 signing-key seed is 2-of-2 additively split across an XOR boundary. The client retains one share, the server retains the other, and reconstruction happens in pinned memory at signing time, after which the transient seed and the libsodium-format secret key are zeroised with `sodium_memzero` and the buffers freed with `sodium_free`. This matches the iOS Secure Enclave / Android StrongBox behaviour of the mobile clients and gives the Windows agent the same defence property: a device-only compromise — theft of the agent's local state file — is insufficient for impersonation, because the server share is required to reconstruct the seed.

A note on algorithm pairing. The UAK is ECDH P-256 because TPM 2.0 universally supports P-256 ECDH, whereas X25519 support in commodity TPMs is rare. The signing key is Ed25519, retaining the v1 spec's primary signing algorithm. The "ECDH P-256 + ECDSA P-256" pair from the v1 spec describes a fully-NIST fallback for environments that cannot do Curve25519 anywhere; the Windows-agent profile is not such an environment, because the signing key lives in software (the entire purpose of the XOR split) and any in-process Ed25519 implementation suffices. Curve choice for the TPM-resident UAK is constrained by what the TPM supports; curve choice for the software-side signing key is not. The agent therefore takes ECDH P-256 in the TPM and Ed25519 in process memory, which is a hybrid configuration unavailable in either the browser profile (no TPM, no XOR) or the mobile profile (Secure Enclave / StrongBox enforce their own curve choices).

## 2. Notation

In what follows, **UAK** is the User App Key, an ECDH P-256 private scalar resident in the TPM, and **UAKOH** is its opaque handle (the persistent NCrypt key name plus provider handle, which together resolve to a live `NCRYPT_KEY_HANDLE` at runtime). **SS** is the shared secret produced by the TPM's ECDH derivation against a peer public key; it is held by NCrypt as an `NCRYPT_SECRET_HANDLE` and is never exposed to the agent in scalar form. **Pus** is the 32-byte Ed25519 public key generated at registration; **seed** is the 32-byte Ed25519 secret seed from which the private scalar and signing nonce are deterministically expanded per RFC 8032. The two XOR shares of `seed` are **`d_client`** (retained on the device) and **`d_server`** (retained on the server). **SK0**, **SK1**, **SK2** are the three HKDF-SHA256-derived symmetric keys with SS as input keying material, and **HDS** is the Hawcx Device Stamp, also derived from SS. **DFP** is the Device Fingerprint, **H(I)** is the registration index hash. **Mapp** is the signed message body, formed by appending the domain name to the server-issued challenge `m`. **Salt0**, **Salt1**, **Salt2** are 256-bit random salts produced by `BCryptGenRandom`. **combinedprs** is `d_client` wrapped under SK0; **combinedsalt** is `Salt0 || info` wrapped under SK1; **keyset** is `Pus || combinedsalt || d_server` wrapped under SK2 and held opaquely by the server.

## 3. Cryptographic environment

> **Implementation status (2026-05-04).** The reference Rust implementation in `agent/src-tauri/src/ncrypt/real.rs` deviates from this section in one specific way: HKDF currently runs in agent memory, not inside the TPM. The Microsoft Platform Crypto Provider on commodity Win11 boxes rejects `NCryptDeriveKey(..., BCRYPT_KDF_HKDF, ...)`'s parameter list with `NTE_INVALID_PARAMETER`, so `RealBackend::derive_hkdf` extracts the 32-byte SS via `NCryptDeriveKey(TRUNCATE)` and runs HKDF-SHA256 in the `hkdf` crate, then `Zeroize`s the SS buffer. The UAK private scalar is still TPM-resident and non-extractable; the only deviation is where HKDF runs and the brief presence of SS in Rust heap. See [`docs/TECHNICAL-DESIGN.md` → Known deviation](TECHNICAL-DESIGN.md#known-deviation--hkdf-runs-in-agent-memory) for full impact and the deferred fix. The text below describes the intended end-state per the profile.

The agent opens the Microsoft Platform Crypto Provider with `NCryptOpenStorageProvider(MS_PLATFORM_KEY_STORAGE_PROVIDER)`. Persistent keys created under this provider live inside the TPM and are scoped to the calling security principal. The agent must run as a stable principal — a fixed local user account or `LocalSystem` — so that the persistent key remains addressable across reboots.

Symmetric work — AES-256-GCM wrap and unwrap of `combinedprs`, `combinedsalt`, and `keyset` — is done in process memory using `BCryptEncrypt` and `BCryptDecrypt` with the `BCRYPT_AES_ALGORITHM` provider and `BCRYPT_CHAIN_MODE_GCM`. Random material (salts, IVs, the Ed25519 seed, and the server share) is produced by `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`, which is FIPS-validated on supported Windows builds. HKDF is invoked through `NCryptDeriveKey` with `BCRYPT_KDF_HKDF` against the `NCRYPT_SECRET_HANDLE` returned by `NCryptSecretAgreement`, so SS itself is never exported into agent memory; only the HKDF outputs (SK0, SK1, SK2, HDS) are.

Ed25519 keypair expansion and signature production are handled by libsodium, statically linked into the agent. The reference design uses `crypto_sign_seed_keypair` to expand the 32-byte reconstructed seed into the libsodium internal 64-byte secret-key format (which is `seed || pk` concatenated, an implementation detail that allows constant-time signing without re-hashing the seed on every call), `crypto_sign_detached` to produce the 64-byte Ed25519 signature directly over `Mapp` (Ed25519 is PureEdDSA — the message is signed, not a pre-hash), and `sodium_memzero` on every transient buffer before it is released. Pinned allocations for the seed and the libsodium secret-key buffer use `sodium_malloc` and `sodium_free`, which provide guard pages and lock the pages with `mlock`/`VirtualLock` automatically. On Windows 11 22H2 and later, CNG exposes Ed25519 through its own algorithm provider; deployments restricted to that floor may substitute the CNG path for libsodium with no protocol-level change.

## 4. Local storage layout

The agent stores its persistent state in a per-user file at `%LOCALAPPDATA%\Hawcx\<userid>\state.dat`, or in `%PROGRAMDATA%\Hawcx\<userid>\state.dat` when the agent runs as `LocalSystem`. The file holds only values that are either ciphertexts or non-secret references: `Salt1`, `Salt2`, `combinedprs`, the peer public key, the userid, the persistent NCrypt key name (which together with the provider handle yields the UAKOH at runtime), and the algorithm-suite identifier. The TPM holds the UAK private scalar and is the sole source of SS reconstruction. Optional outer DPAPI wrapping with `CryptProtectData(CRYPTPROTECT_LOCAL_MACHINE = 0)` is permitted for defence-in-depth against offline file copy, but it is not load-bearing — every secret in the file is already protected by AEAD under a key that requires UAK access to derive.

## 5. KeyGen function

This function is invoked once at registration to produce the long-term cryptographic state for a `userid`.

1. Open the TPM provider: `NCryptOpenStorageProvider(&hProvider, MS_PLATFORM_KEY_STORAGE_PROVIDER, 0)`.
2. Create the User App Key inside the TPM as a non-exportable persistent ECDH P-256 key. Call `NCryptCreatePersistedKey(hProvider, &hUAK, NCRYPT_ECDH_P256_ALGORITHM, persistentKeyName, 0, 0)`, set the export policy to zero by writing `NCRYPT_EXPORT_POLICY_PROPERTY = 0`, and finalise with `NCryptFinalizeKey(hUAK, 0)`. The persistent key name is derived from `userid` and a tenant identifier so that distinct tenants do not collide on the same TPM. The UAK public key is not exported; UAKOH is the pair `(persistentKeyName, hProvider)` plus, at runtime, the live `hUAK` handle obtained via `NCryptOpenKey`.
3. Generate an ephemeral peer ECDH P-256 keypair in software with `BCryptGenerateKeyPair(BCRYPT_ECDH_P256_ALGORITHM, &hPeer, 256, 0)` followed by `BCryptFinalizeKeyPair`. Export the peer public point as a `BCRYPT_ECCPUBLIC_BLOB`; this is the **Peer Public Key** that the agent will supply to the TPM. The peer private key is destroyed with `BCryptDestroyKey` immediately after step 4 — the design only needs SS, and SS can always be re-derived from the TPM-resident UAK and the retained Peer Public Key, so retaining the peer private key would weaken the model.
4. Derive the shared secret SS by importing the peer public key into NCrypt with `NCryptImportKey` and calling `NCryptSecretAgreement(hUAK, hPeerPub, &hSecret, 0)`. The agent has now handed the peer public key to the TPM, and the TPM has performed the Diffie–Hellman computation against the resident UAK private scalar. The handle `hSecret` is an opaque reference to SS held by the provider; the SS bytes do not enter agent memory.
5. Sample three 256-bit salts: `Salt0`, `Salt1`, `Salt2` via `BCryptGenRandom`.
6. Derive **SK0** by `NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(Salt0, "Symmetrickey0"), &SK0, 32, 0)`. SK0 is materialised in agent memory as a 32-byte buffer because it is used for AES-GCM wrap of `d_client` in step 14.
7. Derive **SK2** by `NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(Salt1, "Symmetrickey2"), &SK2, 32, 0)`.
8. Derive **HDS** by `NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(Salt2, "HDS"), &HDS, 32, 0)`.
9. Sample the Ed25519 seed as 32 random bytes with `BCryptGenRandom`. Place the seed in a `sodium_malloc`-allocated buffer so the page is locked and bracketed by guard pages. Every 32-byte string is a valid Ed25519 seed, so no rejection sampling is required.
10. Expand the seed into the Ed25519 keypair with `crypto_sign_seed_keypair(Pus, sk_full, seed)`. `Pus` is the 32-byte Ed25519 public key; `sk_full` is the libsodium 64-byte secret-key format containing `seed || Pus`. Immediately after this call, `sodium_memzero(sk_full, 64)` and `sodium_free(sk_full)` — the agent never holds `sk_full` outside the signing window in step 8 of `SignChallenge`. `Pus` remains; it will be embedded in `keyset` in step 17.
11. Sample the server share `d_server` as 32 random bytes via `BCryptGenRandom` into a second `sodium_malloc` buffer. Compute the client share by XOR: `d_client[i] = seed[i] XOR d_server[i]` for `i = 0..31`, into a third `sodium_malloc` buffer.
12. Zeroise the buffer holding the unsplit seed with `sodium_memzero(seed, 32)` and free it. From this point forward, the unsplit seed exists nowhere in the system; only `d_client` and `d_server`, separately, exist.
13. Construct the registration `info` string for the Windows agent as the canonical serialisation of `{useragent: agent_user_agent_string, os: "Windows", algorithm: "ECDH_P256_TPM+Ed25519_v1", sdk_version: agent_version, machine_id: optional_machine_guid}`.
14. Compute `combinedprs = AES-GCM-256-Encrypt(SK0, IV_cp, d_client)`. The IV is sampled fresh with `BCryptGenRandom`; the GCM tag is appended to the ciphertext. After encryption succeeds, `sodium_memzero(d_client, 32)` and free.
15. Derive **SK1** as `NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(SHA256(combinedprs), "Symmetrickey1"), &SK1, 32, 0)`. SK1 is bound to the realised value of `combinedprs`, so the same SS produces a different SK1 if `combinedprs` differs across enrolments.
16. Compute `combinedsalt = AES-GCM-256-Encrypt(SK1, IV_cs, Salt0 || info)`. Zeroise `Salt0` after this point.
17. Compute `keyset = AES-GCM-256-Encrypt(SK2, IV_ks, Pus || combinedsalt || d_server)`. Zeroise `d_server` after encryption succeeds.
18. Read the agent user-agent string `BUI` and the OS type identifier `OStype = "Windows"`. Compute `DFP = SHA256(HDS || BUI || OStype)`.
19. Compute the registration hash index `H(I)` per the v1 spec. The v1 expression includes SS as a hashed input, but in this profile SS exists only as an `NCRYPT_SECRET_HANDLE` and is not extractable without violating the no-export property of the design. The Windows-agent profile therefore substitutes `SS_tag = NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList("", "H_I_binding"), 32)` for `SS` in the hash, giving `H(I) = SHA256(Salt1 || Salt2 || SK2 || combinedprs || PeerPublicKey || SS_tag || userid || domainName || DFP)`. Server-side verification follows suit, distinguished by `AlgoType`.
20. Return `(keyset, H(I), Salt1, Salt2, combinedprs, PeerPublicKey, UAKOH, AlgoType)`.

## 6. RequestChallenge function

This function is invoked at every login, and once during registration after OTP verification, to recompute the values needed to ask the server for a fresh challenge.

1. Re-open the TPM provider and re-acquire the UAK handle: `NCryptOpenKey(hProvider, &hUAK, persistentKeyName, 0, 0)`.
2. Import the stored Peer Public Key into NCrypt and call `NCryptSecretAgreement(hUAK, hPeerPub, &hSecret, 0)` to recover the SS handle. As at registration, the agent supplies the peer public key and the TPM performs the DH computation; SS is never exposed to the agent.
3. Derive `SK2 = NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(Salt1, "Symmetrickey2"), 32)`.
4. Derive `HDS = NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(Salt2, "HDS"), 32)`.
5. Derive `SS_tag = NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList("", "H_I_binding"), 32)`.
6. Recompute `DFP = SHA256(HDS || BUI || OStype)`.
7. Recompute `H(I) = SHA256(Salt1 || Salt2 || SK2 || combinedprs || PeerPublicKey || SS_tag || userid || domainName || DFP)`.
8. Return `(userid, H(I), SK2, hSecret)`. The handle `hSecret` is retained for the duration of the ceremony so that SK0 and SK1 can be derived later in `SignChallenge` without re-running `NCryptSecretAgreement`.

## 7. GenChallenge function (server side)

This function runs on the server after it has accepted `(userid, H(I), SK2)` from the client.

1. Compute `H2(I) = SHA256(H(I))`.
2. Look up the registration record by `(userid, H2(I))` and retrieve the stored `keyset` along with its IV and GCM tag.
3. Decrypt: `(Pus, combinedsalt, d_server) = AES-GCM-256-Decrypt(SK2, IV, Tag, keyset)`. If the AEAD verification fails, abort the ceremony and return an opaque error to the client.
4. Sample a fresh 256-bit challenge `m` via the server's CSPRNG.
5. Persist `Pus` and the ceremony state — `(H2(I), m, expiry)` — into the Redis-backed ceremony store with atomic-consume semantics.
6. Return `(combinedsalt, d_server, m)` to the client.

The server returns `d_server` to the client because in the Windows-agent profile (and the mobile profile) the client cannot sign without it. In the browser profile this field is absent, and `combinedprs` carries the full seed.

## 8. SignChallenge function

This function executes the XOR reconstruction and produces the signature.

1. Derive `SK1 = NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(SHA256(combinedprs), "Symmetrickey1"), 32)`.
2. Decrypt `combinedsalt`: `(Salt0 || info) = AES-GCM-256-Decrypt(SK1, IV_cs, Tag_cs, combinedsalt)`. If AEAD verification fails, abort. Parse `info` and verify that the recorded `useragent`, `os`, and `algorithm` fields match the running agent. A mismatch means the ceremony was initiated against an enrolment that was not for this device or platform; abort.
3. Derive `SK0 = NCryptDeriveKey(hSecret, BCRYPT_KDF_HKDF, ParameterList(Salt0, "Symmetrickey0"), 32)`.
4. Decrypt `combinedprs`: `d_client = AES-GCM-256-Decrypt(SK0, IV_cp, Tag_cp, combinedprs)`. If AEAD verification fails, abort. Place `d_client` into a `sodium_malloc`-allocated buffer.
5. Validate the server share. The `d_server` value received in `GenChallenge` step 6 has already been validated by the server's AEAD on `keyset`, but the client should also confirm its length is exactly 32 bytes and reject otherwise. (The reference design transports `d_server` only as part of the `keyset` ciphertext, so AEAD coverage is end-to-end already; if a future revision moves `d_server` outside `keyset`, a fresh AEAD wrapper must be added at that point.)
6. Reconstruct the seed: allocate a 32-byte `sodium_malloc` buffer `seed`, then for `i = 0..31` set `seed[i] = d_client[i] XOR d_server[i]`. Zeroise `d_client` and `d_server` immediately after the XOR loop completes with `sodium_memzero` and `sodium_free`.
7. Expand the seed into the libsodium signing-key format: allocate a 64-byte `sodium_malloc` buffer `sk_full`, allocate a 32-byte buffer `pk_check`, and call `crypto_sign_seed_keypair(pk_check, sk_full, seed)`. The function deterministically produces `pk_check` (the Ed25519 public key derived from the seed) and `sk_full` (libsodium's 64-byte format, which is `seed || pk_check`). Zeroise `seed` immediately after this call returns. The agent now holds `sk_full` for exactly the duration of step 8.
8. Form `Mapp = m || domainName` and sign: `crypto_sign_detached(signature, &siglen, Mapp, Mapp_len, sk_full)`. Note that Ed25519 is PureEdDSA — the message itself is the input to the signing function, not a pre-hash — and `signature` is exactly 64 bytes.
9. Zeroise `sk_full` and `pk_check` with `sodium_memzero` and free with `sodium_free`. The Ed25519 secret material now exists nowhere in the system.
10. Return `(signature, Mapp)`.

The client's signing material exists in reconstructed form for exactly the window between step 7 (`crypto_sign_seed_keypair`) and step 9 (`sodium_memzero`). Outside this window, the agent holds only `combinedprs` (locally), and never holds `d_server` after the ceremony completes. Cold storage of the agent's state file therefore does not yield the Ed25519 seed.

A subtle property worth noting: the client never receives `Pus`. The libsodium expansion step recomputes the public key from the seed locally as `pk_check`, so an implementation could opportunistically verify `pk_check` against a server-provided `Pus` if the protocol carried one — but in this profile the server keeps `Pus` for verification only, exactly as in the v1 spec, and the client signs without it.

## 9. VerifyChallenge function (server side)

1. Look up the ceremony state by `H2(I)` and retrieve `Pus` and `m`.
2. Verify that `Mapp` ends with the expected `domainName` and begins with the recorded `m`.
3. Verify the Ed25519 signature over `Mapp` under `Pus` using `crypto_sign_verify_detached(signature, Mapp, Mapp_len, Pus)`, or the equivalent in the server's chosen Ed25519 implementation. The verification is over the message itself, not over a hash of the message.
4. Atomically consume the ceremony state, ensuring that this `(H2(I), m)` cannot be reused.
5. Generate the Grant Code `GC` per the v1 specification.
6. Return `GC`.

## 10. Registration flow

**Alice (the Windows agent)** runs `KeyGen(userid)` to produce `(keyset, H(I), Salt1, Salt2, combinedprs, PeerPublicKey, UAKOH, AlgoType)`. She stores `(Salt1, Salt2, combinedprs, PeerPublicKey, persistentKeyName, AlgoType)` in the local state file at `%LOCALAPPDATA%\Hawcx\<userid>\state.dat`. She sends `(userid, H(I), keyset)` to the server.

**Bob (the server)** computes `H2(I) = SHA256(H(I))`, temporarily stores `(userid, H2(I), keyset)`, and sends an out-of-band OTP to Alice via the user's registered channel.

**Alice** runs `RequestChallenge(...)` to recover `(userid, H(I), SK2, hSecret)` and sends `(OTP, userid, H(I), SK2)` to Bob.

**Bob** verifies the OTP, runs `GenChallenge(userid, H(I), SK2)` to obtain `(combinedsalt, d_server, m)`, and returns these to Alice.

**Alice** runs `SignChallenge(hSecret, combinedprs, combinedsalt, d_server, m, domainName)` to produce `(signature, Mapp)` and sends them to Bob.

**Bob** runs `VerifyChallenge(signature, Mapp)`. On success, he persists `(userid, H2(I), keyset)` durably and returns *Registration complete*.

## 11. Login flow

**Alice** runs `RequestChallenge(...)` to recover `(userid, H(I), SK2, hSecret)` and sends `(userid, H(I), SK2)` to Bob.

**Bob** runs `GenChallenge(userid, H(I), SK2)` to recover `(Pus, combinedsalt, d_server, m)` from the stored `keyset`, and returns `(combinedsalt, d_server, m)` to Alice.

**Alice** runs `SignChallenge(hSecret, combinedprs, combinedsalt, d_server, m, domainName)` to produce `(signature, Mapp)` and sends them to Bob.

**Bob** runs `VerifyChallenge(signature, Mapp)` and returns the Grant Code `GC` to Alice.

**Alice** uses `GC` against the authorisation server.

## 12. Memory hygiene

All buffers holding plaintext key material — `SK0`, `SK1`, `SK2`, `HDS`, `seed`, `d_client`, `d_server`, `sk_full`, `pk_check`, `Salt0`, the unwrapped contents of `combinedsalt` and `combinedprs` — are allocated with `sodium_malloc`, which provides a guarded, page-locked allocation (canary, guard pages, `mlock`/`VirtualLock`-equivalent). They are zeroised with `sodium_memzero` (which the compiler is forbidden from optimising away) and released with `sodium_free`. For buffers that do not pass through libsodium APIs, the equivalent CNG-side pattern is `VirtualAlloc(..., MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)` followed by `VirtualLock`, then `RtlSecureZeroMemory` and `VirtualUnlock`/`VirtualFree`. Either path is acceptable as long as no key material reaches the page file.

The agent disables core-dump generation for its own process by calling `SetErrorMode(SEM_NOGPFAULTERRORBOX)` and removing dump-file write permissions on its working directory. On Windows this is most reliably enforced by ensuring there are no WER (Windows Error Reporting) configuration entries for the agent's executable.

The TPM-resident UAK is never exported and never enters agent memory in scalar form. The shared secret SS exists only as an `NCRYPT_SECRET_HANDLE` returned by `NCryptSecretAgreement`; the agent does not call `NCryptDeriveKey` with the `BCRYPT_KDF_RAW_SECRET` parameter (which would extract SS bytes), and instead always derives downstream keys with `BCRYPT_KDF_HKDF`. The single point at which the v1 spec would otherwise require SS in scalar form — the registration hash `H(I)` — is replaced by an HKDF-derived `SS_tag` to keep SS unexported, with `AlgoType` distinguishing the two constructions on the server side.

## 13. NCrypt, BCrypt, and libsodium API summary

The Windows-agent profile exercises three distinct cryptographic surfaces.

For TPM-resident operations the agent uses CNG's NCrypt layer. `NCryptOpenStorageProvider` opens the platform provider; `NCryptCreatePersistedKey`, `NCryptSetProperty(NCRYPT_EXPORT_POLICY_PROPERTY = 0)`, and `NCryptFinalizeKey` create the non-exportable UAK in the TPM; `NCryptOpenKey` re-acquires the UAK handle on subsequent runs; `NCryptImportKey` brings the peer ECDH public key into NCrypt's namespace; `NCryptSecretAgreement` produces SS as an opaque handle; and `NCryptDeriveKey` with `BCRYPT_KDF_HKDF` produces `SK0`, `SK1`, `SK2`, `HDS`, and `SS_tag`.

For in-process symmetric work, RNG, and hashing the agent uses CNG's BCrypt layer. `BCryptOpenAlgorithmProvider` with `BCRYPT_AES_ALGORITHM` chained with `BCRYPT_CHAIN_MODE_GCM`, then `BCryptEncrypt` and `BCryptDecrypt`, performs AEAD wrap and unwrap of `combinedprs`, `combinedsalt`, and `keyset`. `BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` produces salts, IVs, the Ed25519 seed, and the server share. `BCryptHashData` with `BCRYPT_SHA256_ALGORITHM` covers the hash computations for `DFP` and `H(I)`. `BCryptGenerateKeyPair` and `BCryptDestroyKey` over `BCRYPT_ECDH_P256_ALGORITHM` produce and destroy the ephemeral peer ECDH keypair.

For Ed25519 the agent uses libsodium statically linked. `crypto_sign_seed_keypair` expands the reconstructed seed into the libsodium 64-byte secret-key format. `crypto_sign_detached` produces the 64-byte signature directly over `Mapp`. `sodium_malloc`, `sodium_memzero`, and `sodium_free` manage page-locked allocations for the seed, `d_client`, `d_server`, `sk_full`, and `pk_check`. Deployments restricted to Windows 11 22H2 and later may substitute the CNG Ed25519 algorithm provider for libsodium without protocol-level change; the substitution is purely a build-time decision.

## 14. Differences from the browser profile

The browser profile generates the signing seed, encrypts it as `combinedprs = AES-GCM(SK0, seed)`, and stores `combinedprs` locally; there is no `d_server`, and the server's `keyset` carries only `Pus || combinedsalt`. At signing time, the browser unwraps the full seed in JavaScript memory, imports it via WebCrypto, and signs. The XOR split is omitted because WebCrypto exposes neither XOR over `CryptoKey` objects nor a memory-locked buffer primitive, so attempting an XOR architecture in JavaScript would either leak through array-buffer aliasing or require runtime introspection guarantees that JavaScript cannot enforce.

The Windows-agent profile lifts both constraints. It splits the seed 2-of-2 across `d_client` and `d_server`, transports `d_server` end-to-end under SK2 AEAD inside `keyset`, reconstructs in `sodium_malloc`-pinned memory, and zeroises with `sodium_memzero` at the end of every signing operation. Because the signing primitive is Ed25519 — where the entire private state fits in the 32-byte seed and reconstruction does not require any auxiliary public-coordinate material — the import-and-sign step on the client reduces to two libsodium calls with no protocol-level data flow beyond what the browser profile already carries. The wire protocol differs from the browser profile only in the addition of `d_server` (which rides inside `keyset` at registration and is returned to the client inside the response to `GenChallenge` at login) and is otherwise identical. Server-side verification is unchanged: `Pus` is the only material the server uses to verify signatures.

## 15. Open questions for review

Three points remain for review before this profile is folded into the v3.1 specification.

The first is the treatment of SS in the registration hash. The Windows-agent profile substitutes `SS_tag = HKDF(SS, "", "H_I_binding")` for the literal SS bytes that the v1 spec includes in `H(I)`. This substitution is forced by the no-export property of the TPM-held SS, but it produces a different `H(I)` value for the same enrolment than the browser profile would produce. The server can accept either form by switching on `AlgoType`, but a single canonical construction across all profiles would be cleaner; if the browser profile is willing to adopt the `SS_tag` substitution as well, the divergence disappears.

The second is the persistent NCrypt key name format. The reference design uses `Hawcx_v1_<tenant_id>_<userid_hash>`. A formal naming convention should be agreed so that key-name collisions across tenants cannot occur on shared-machine deployments.

The third is the Ed25519 implementation choice. libsodium statically linked is specified as the reference because it works across every Windows version the agent might be deployed on, but the CNG-native Ed25519 algorithm provider on Windows 11 22H2 and later is functionally equivalent and removes one third-party dependency. The choice is a deployment-target question — what is the minimum supported Windows build for the agent — rather than a protocol question, but it should be settled before the agent's build pipeline is finalised.
