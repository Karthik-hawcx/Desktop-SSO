// Contract tests for the demo's /oauth2/token client surface.
// Run with: node --test demo-app/lib/token-exchange.test.js
//
// These tests guard the brittle bits of `exchangeCodeTolerant`:
// - The IDP returns a top-level `id_token` field (not nested under
//   `tokens.id_token` or similar).
// - The JWT's middle segment is base64url and decodes to JSON with the
//   claims the demo displays (`email`, `sub`).
// - Form-encoding for `/oauth2/token` matches the OAuth2 spec the IDP
//   implements (code= + code_verifier=, no extra fields).
//
// If any of these fail after a tag bump, *do not* paper over the test —
// either the IDP changed contract or the demo's expectation is wrong,
// and the demo's auth flow will break in production until reconciled.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  decodeIdTokenClaims,
  extractIdToken,
  buildTokenRequestBody,
} from './token-exchange.js';

// Fixture: a synthetic JWT with the same claim shape the Hawcx IDP
// emits. The signature is gibberish — we don't verify, and intentionally
// so (see token-exchange.js for why). The header and payload are real
// base64url encodings of a representative JSON object.
function makeFixtureJwt(payload) {
  const header = { alg: 'RS256', kid: 'demo-key-1', typ: 'JWT' };
  const enc = (obj) =>
    Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return [enc(header), enc(payload), 'fakesig'].join('.');
}

const FIXTURE_PAYLOAD = {
  iss: 'https://hx-dev-eks-api.hawcx.com',
  aud: 'demo-config-id',
  sub: 'user-abc-123',
  email: 'alice@example.com',
  email_verified: true,
  iat: 1700000000,
  exp: 1700003600,
};

test('decodeIdTokenClaims returns the JSON payload', () => {
  const jwt = makeFixtureJwt(FIXTURE_PAYLOAD);
  const claims = decodeIdTokenClaims(jwt);
  assert.deepEqual(claims, FIXTURE_PAYLOAD);
});

test('decodeIdTokenClaims preserves the email + sub fields the demo displays', () => {
  const jwt = makeFixtureJwt(FIXTURE_PAYLOAD);
  const claims = decodeIdTokenClaims(jwt);
  // The demo's UI literally renders `Welcome, ${claims.email}` — these
  // two fields are the load-bearing contract with the IDP. If a future
  // IDP version renames/restructures either, the demo breaks.
  assert.equal(claims.email, 'alice@example.com');
  assert.equal(claims.sub, 'user-abc-123');
});

test('decodeIdTokenClaims throws on a malformed token', () => {
  assert.throws(
    () => decodeIdTokenClaims('only.two'),
    /Malformed id_token/,
  );
  assert.throws(
    () => decodeIdTokenClaims(''),
    /Malformed id_token/,
  );
});

test('extractIdToken returns the field from the standard response shape', () => {
  const id = extractIdToken({
    id_token: 'header.payload.sig',
    access_token: 'opaque-access',
    token_type: 'Bearer',
  });
  assert.equal(id, 'header.payload.sig');
});

test('extractIdToken throws if the IDP changes contract and omits id_token', () => {
  // If the IDP ever returns a response without id_token (e.g. renames
  // it to `idToken`, nests under `tokens`, or returns just access_token
  // for a non-OIDC config), this fires immediately rather than silently
  // populating the demo with `undefined`.
  assert.throws(
    () => extractIdToken({ access_token: 'only-access' }),
    /missing id_token/,
  );
  assert.throws(
    () => extractIdToken(null),
    /missing id_token/,
  );
});

test('buildTokenRequestBody produces a URL-encoded form body', () => {
  const body = buildTokenRequestBody('authcode-xyz', 'verifier-abc');
  // URLSearchParams orders by insertion. Both fields must be present;
  // the IDP rejects missing code or code_verifier with 400.
  assert.match(body, /(^|&)code=authcode-xyz(&|$)/);
  assert.match(body, /(^|&)code_verifier=verifier-abc(&|$)/);
  // No accidental extra fields.
  const fields = body.split('&').map((kv) => kv.split('=')[0]).sort();
  assert.deepEqual(fields, ['code', 'code_verifier']);
});

test('buildTokenRequestBody URL-encodes special chars in inputs', () => {
  const body = buildTokenRequestBody('a+b/c=d', 'x&y=z');
  // URLSearchParams encodes %2B for + and %26 for & — the IDP's form
  // parser depends on this.
  assert.match(body, /code=a%2Bb%2Fc%3Dd/);
  assert.match(body, /code_verifier=x%26y%3Dz/);
});
