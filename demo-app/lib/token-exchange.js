// Hawcx /oauth2/token contract surface — extracted from server.js so it
// can be unit-tested against a fixture. The shape this module asserts is
// the contract between the demo and the IDP; if upstream changes either
// the response shape (top-level `id_token`) or the JWT layout, the tests
// here fail fast instead of the demo silently breaking after deploy.
//
// Why we have our own decode path: @hawcx/oauth-client@4.0.1's
// `verifyToken` uses `jose.jwtVerify(...)` with no `clockTolerance`, so
// even ~1s of clock skew between the demo box and the IDP raises
// "Token not yet valid" *after* /oauth2/token has already burned the
// auth code. The library doesn't expose a tolerance knob today. See
// `exchangeCodeTolerant` in server.js.

/**
 * Decode an OIDC ID token's claims segment without verifying the
 * signature. Caller is responsible for trust establishment via TLS to
 * the IDP. Returns the parsed JSON claims object.
 *
 * Throws Error with message "Malformed id_token" if the input does not
 * have three dot-separated segments.
 */
export function decodeIdTokenClaims(idToken) {
  const parts = String(idToken).split('.');
  if (parts.length !== 3) throw new Error('Malformed id_token');
  return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
}

/**
 * Pull the `id_token` field out of the IDP's `/oauth2/token` response
 * body. Throws if the field is missing — that's a contract change with
 * the IDP and the demo's auth flow won't work without it.
 */
export function extractIdToken(tokenResponseBody) {
  const idToken = tokenResponseBody && tokenResponseBody.id_token;
  if (!idToken) throw new Error('Response missing id_token');
  return idToken;
}

/**
 * Build the form-encoded body for an OAuth2 authorization-code exchange
 * with PKCE. Matches the wire format @hawcx/oauth-client's
 * `exchangeCode` produces against `/oauth2/token`.
 */
export function buildTokenRequestBody(authCode, codeVerifier) {
  const body = new URLSearchParams();
  body.append('code', authCode);
  body.append('code_verifier', codeVerifier);
  return body.toString();
}
