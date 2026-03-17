'use strict';
/**
 * test-all.js — Automated end-to-end flow tester
 *
 * Exercises all OAuth 2.0 / OIDC flows without a browser.
 * Simulates the browser redirect chain manually.
 *
 * Run:  node test-all.js
 * (Start auth-server and resource-server first, or use start-all.js)
 *
 * Flows tested:
 *   1. Authorization Code + PKCE + OIDC (ID Token validation)
 *   2. UserInfo endpoint
 *   3. Token Introspection
 *   4. Refresh Token Rotation
 *   5. Token Revocation
 *   6. Client Credentials (M2M)
 *   7. Access a protected resource (scope enforcement)
 *   8. Reject invalid PKCE verifier
 *   9. Reject expired/revoked token
 *  10. SSO: second app login without re-authentication
 */

const http    = require('http');
const url     = require('url');
const qs      = require('querystring');
const {
  generateCodeVerifier, generateCodeChallenge, verifyJWT, decodeJWT,
  base64urlDecode,
} = require('./crypto-utils');

// ─── Colors ──────────────────────────────────────────────────────────────────
const C = {
  reset:  '\x1b[0m',
  green:  '\x1b[32m',
  red:    '\x1b[31m',
  yellow: '\x1b[33m',
  cyan:   '\x1b[36m',
  blue:   '\x1b[34m',
  bold:   '\x1b[1m',
  dim:    '\x1b[2m',
};
const ok   = (msg) => console.log(`  ${C.green}✓${C.reset} ${msg}`);
const fail = (msg) => console.log(`  ${C.red}✗${C.reset} ${msg}`);
const info = (msg) => console.log(`  ${C.cyan}→${C.reset} ${msg}`);
const warn = (msg) => console.log(`  ${C.yellow}⚠${C.reset} ${msg}`);
const sep  = ()    => console.log(`\n${C.dim}${'─'.repeat(60)}${C.reset}`);
const title = (n, t) => console.log(`\n${C.bold}${C.blue}[${n}] ${t}${C.reset}`);

let passed = 0, failed = 0;
function assert(cond, msg) {
  if (cond) { ok(msg); passed++; } else { fail(msg); failed++; }
}

// ─── HTTP helpers ─────────────────────────────────────────────────────────────
function request(options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, res => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve({
        status:   res.statusCode,
        headers:  res.headers,
        raw:      data,
        json:     () => { try { return JSON.parse(data); } catch { return {}; } },
        location: res.headers.location,
      }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function get(path, headers = {}, port = 3001) {
  return request({ hostname: 'localhost', port, path, method: 'GET', headers });
}

function post(path, body, headers = {}, port = 3001) {
  const encoded = typeof body === 'string' ? body : qs.stringify(body);
  return request({
    hostname: 'localhost', port, path, method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': Buffer.byteLength(encoded),
      ...headers,
    },
  }, encoded);
}

// Fetch the AS public key from JWKS
let PUBLIC_KEY_PEM = null;
async function loadPublicKey() {
  const res = await get('/.well-known/jwks.json');
  const { keys } = res.json();
  const jwk = keys.find(k => k.kty === 'RSA');
  const key = require('crypto').createPublicKey({ key: jwk, format: 'jwk' });
  PUBLIC_KEY_PEM = key.export({ type: 'spki', format: 'pem' });
}

/**
 * Simulate the browser leg of the Authorization Code flow:
 * 1. GET /authorize → follows redirect to /login (if not logged in) or directly to callback
 * 2. POST /login with credentials → follows redirect back to /authorize → follows to callback
 * Returns { code, state } extracted from the final redirect URL.
 */
async function simulateBrowserAuth({ clientId, scopes, codeChallenge, state, nonce, username, password, existingSessionCookie }) {
  // Step 1: AS /authorize → AS validates client, redirects to IdP /authenticate
  const authParamsObj = {
    response_type: 'code', client_id: clientId,
    redirect_uri:  'http://localhost:3003/callback',
    scope: scopes, state, nonce,
  };
  if (codeChallenge) {
    authParamsObj.code_challenge = codeChallenge;
    authParamsObj.code_challenge_method = 'S256';
  }
  const authParams = new URLSearchParams(authParamsObj);
  const asAuthRes = await get(`/authorize?${authParams}`, {}, 3001);

  if (asAuthRes.status !== 302 || !asAuthRes.location?.includes('localhost:3004')) {
    throw new Error(`Expected AS to redirect to IdP, got: ${asAuthRes.status} ${asAuthRes.location}`);
  }

  // Step 2: GET IdP /authenticate using the exact URL the AS provided.
  // Also extract return_to and as_state from the URL now — we'll POST them back directly.
  // A real browser would read the hidden form fields, but since we built the URL ourselves
  // we already have the decoded values and don't need to scrape the HTML.
  const idpAuthUrl  = new URL(asAuthRes.location);
  const idpPath     = idpAuthUrl.pathname + idpAuthUrl.search;
  const return_to   = idpAuthUrl.searchParams.get('return_to');
  const as_state    = idpAuthUrl.searchParams.get('as_state');

  const idpCookieHeader = existingSessionCookie ? { Cookie: existingSessionCookie } : {};
  const idpGetRes = await get(idpPath, idpCookieHeader, 3004);

  // SSO fast-path: IdP recognizes existing session, redirects straight to AS /idp-callback
  if (idpGetRes.status === 302 && idpGetRes.location?.includes('/idp-callback')) {
    const cbUrl  = new URL(idpGetRes.location);
    const cbPath = cbUrl.pathname + cbUrl.search;
    const asRes  = await get(cbPath, {}, 3001);
    if (asRes.status === 302 && asRes.location?.includes('/callback')) {
      return { code: new URL('http://x' + asRes.location).searchParams.get('code'), sessionCookie: existingSessionCookie };
    }
    throw new Error(`AS /idp-callback (SSO path) failed: ${asRes.status} ${asRes.location} | ${asRes.raw?.slice(0,200)}`);
  }

  if (idpGetRes.status !== 200) {
    throw new Error(`IdP GET /authenticate failed: ${idpGetRes.status} | ${idpGetRes.raw?.slice(0,300)}`);
  }

  // Step 3: POST credentials + the return_to/as_state we extracted from the URL
  const loginBody = qs.stringify({ username, password, return_to, as_state });
  const loginRes  = await post('/authenticate', loginBody, {}, 3004);
  const setCookie = loginRes.headers['set-cookie'];
  const sessionCookie = setCookie?.[0]?.split(';')[0]; // idp_session=<value>

  if (loginRes.status !== 302 || !loginRes.location?.includes('/idp-callback')) {
    throw new Error(
      `Expected IdP to redirect to AS /idp-callback, got: ${loginRes.status} ${loginRes.location}\n` +
      `Body: ${loginRes.raw?.slice(0,300)}\n` +
      `Sent: return_to=${return_to} as_state=${as_state?.slice(0,16)}...`
    );
  }

  // Step 4: Follow IdP → AS /idp-callback (AS verifies assertion, issues auth code)
  const cbUrl  = new URL(loginRes.location);
  const cbPath = cbUrl.pathname + cbUrl.search;
  const asCallbackRes = await get(cbPath, {}, 3001);

  if (asCallbackRes.status === 302 && asCallbackRes.location?.includes('/callback')) {
    return { code: new URL('http://x' + asCallbackRes.location).searchParams.get('code'), sessionCookie };
  }

  throw new Error(`AS /idp-callback failed: ${asCallbackRes.status} ${asCallbackRes.location} | ${asCallbackRes.raw?.slice(0,300)}`);
}

// ─── Test Suites ──────────────────────────────────────────────────────────────

async function testDiscovery() {
  title(0, 'OIDC Discovery + JWKS');
  const disc = (await get('/.well-known/openid-configuration')).json();
  assert(disc.issuer === 'http://localhost:3001', `issuer = ${disc.issuer}`);
  assert(disc.authorization_endpoint?.includes('/authorize'), 'authorization_endpoint present');
  assert(disc.token_endpoint?.includes('/token'), 'token_endpoint present');
  assert(disc.jwks_uri?.includes('/jwks'), 'jwks_uri present');
  assert(disc.id_token_signing_alg_values_supported?.includes('RS256'), 'RS256 listed');
  assert(disc.code_challenge_methods_supported?.includes('S256'), 'PKCE S256 supported');

  const jwks = (await get('/.well-known/jwks.json')).json();
  assert(jwks.keys?.length > 0, `JWKS has ${jwks.keys?.length} key(s)`);
  assert(jwks.keys[0].kty === 'RSA', `key type = ${jwks.keys[0].kty}`);
  assert(jwks.keys[0].kid, `kid = ${jwks.keys[0].kid}`);
}

async function testAuthCodePKCE() {
  title(1, 'Authorization Code + PKCE + OIDC');

  const codeVerifier  = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);
  const state         = 'test-state-' + Date.now();
  const nonce         = 'test-nonce-' + Date.now();

  info(`code_verifier  = ${codeVerifier.slice(0,30)}...`);
  info(`code_challenge = ${codeChallenge.slice(0,30)}...`);

  const { code, sessionCookie } = await simulateBrowserAuth({
    clientId: 'spa-client', scopes: 'openid profile email read:data write:data',
    codeChallenge, state, nonce, username: 'alice', password: 'alice123',
  });

  assert(!!code, `Authorization code received: ${code?.slice(0,20)}...`);

  // Exchange code for tokens
  const tokenRes = await post('/token', {
    grant_type:    'authorization_code',
    code,
    redirect_uri:  'http://localhost:3003/callback',
    client_id:     'spa-client',
    code_verifier: codeVerifier,
  });

  const tokens = tokenRes.json();
  assert(tokenRes.status === 200, `HTTP 200 from /token (got ${tokenRes.status})`);
  assert(!!tokens.access_token,  'access_token present');
  assert(!!tokens.id_token,      'id_token present (OIDC)');
  assert(!!tokens.refresh_token, 'refresh_token present');
  assert(tokens.token_type === 'Bearer', `token_type = ${tokens.token_type}`);

  // Validate ID Token
  info('Validating ID Token...');
  const { header, payload: idClaims } = decodeJWT(tokens.id_token);
  assert(header.alg === 'RS256',                  `alg = ${header.alg}`);
  assert(idClaims.iss === 'http://localhost:3001', `iss = ${idClaims.iss}`);
  assert(idClaims.aud === 'spa-client',            `aud = ${idClaims.aud}`);
  assert(idClaims.sub === 'user-001',              `sub = ${idClaims.sub}`);
  assert(idClaims.nonce === nonce,                 `nonce matches ✓`);
  assert(!!idClaims.at_hash,                       `at_hash present = ${idClaims.at_hash?.slice(0,20)}...`);
  assert(!!idClaims.email,                         `email claim = ${idClaims.email}`);
  assert(!!idClaims.name,                          `name claim = ${idClaims.name}`);
  assert(idClaims.exp > Math.floor(Date.now()/1000), 'exp in future');

  // Cryptographic verification of ID Token
  try {
    verifyJWT(tokens.id_token, PUBLIC_KEY_PEM);
    ok('ID Token RS256 signature cryptographically verified');
    passed++;
  } catch (e) {
    fail(`ID Token signature verification failed: ${e.message}`);
    failed++;
  }

  // Validate Access Token
  const { payload: atClaims } = decodeJWT(tokens.access_token);
  assert(atClaims.sub === 'user-001',              `AT sub = ${atClaims.sub}`);
  assert(atClaims.aud === 'http://localhost:3002',  `AT aud = resource server`);
  assert(atClaims.scope?.includes('read:data'),    `AT scope includes read:data`);
  assert(!!atClaims.jti,                           `AT has jti = ${atClaims.jti}`);

  return { tokens, sessionCookie };
}

async function testUserInfo(accessToken) {
  title(2, 'UserInfo Endpoint');
  const res = await get('/userinfo', { Authorization: `Bearer ${accessToken}` });
  const claims = res.json();
  assert(res.status === 200,           `HTTP 200 from /userinfo`);
  assert(claims.sub === 'user-001',    `sub = ${claims.sub}`);
  assert(claims.email?.includes('@'),  `email = ${claims.email}`);
  assert(!!claims.name,                `name = ${claims.name}`);

  // Reject missing token
  const noAuthRes = await get('/userinfo');
  assert(noAuthRes.status === 401, 'No token → 401');
}

async function testIntrospection(tokens) {
  title(3, 'Token Introspection (RFC 7662)');
  const introspectBody = {
    token:        tokens.access_token,
    client_id:    'm2m-client',
    client_secret:'m2m-secret-xyz789',
  };
  const res = await post('/introspect', introspectBody);
  const body = res.json();
  assert(res.status === 200,   `HTTP 200`);
  assert(body.active === true, `active = true`);
  assert(body.sub,             `sub = ${body.sub}`);
  assert(body.scope,           `scope = ${body.scope}`);

  // Introspect bogus token
  const bogus = await post('/introspect', { ...introspectBody, token: 'not.a.valid.token' });
  assert(bogus.json().active === false, 'Invalid token → active: false');
}

async function testRefreshRotation(tokens) {
  title(4, 'Refresh Token Rotation');
  info(`Original refresh token: ${tokens.refresh_token.slice(0,20)}...`);

  const refreshRes = await post('/token', {
    grant_type:    'refresh_token',
    refresh_token: tokens.refresh_token,
    client_id:     'spa-client',
  });
  const newTokens = refreshRes.json();
  assert(refreshRes.status === 200,              'HTTP 200 on refresh');
  assert(!!newTokens.access_token,               'New access_token issued');
  assert(!!newTokens.refresh_token,              'New refresh_token issued (rotation)');
  assert(newTokens.refresh_token !== tokens.refresh_token, 'Refresh token changed (rotated) ✓');

  info(`New refresh token:      ${newTokens.refresh_token.slice(0,20)}...`);

  // Old refresh token should now be invalid
  const replayRes = await post('/token', {
    grant_type:    'refresh_token',
    refresh_token: tokens.refresh_token, // old one
    client_id:     'spa-client',
  });
  assert(replayRes.status === 400, `Replayed old refresh token → 400 (got ${replayRes.status})`);
  info(`Replay error: ${replayRes.json().error_description || replayRes.json().error}`);

  return newTokens;
}

async function testRevocation(tokens) {
  title(5, 'Token Revocation (RFC 7009)');

  const revokeRes = await post('/revoke', {
    token:         tokens.access_token,
    client_id:     'spa-client',
  });
  assert(revokeRes.status === 200, 'Revocation returns 200');

  // Introspect — should now be inactive
  const introspectRes = await post('/introspect', {
    token:         tokens.access_token,
    client_id:     'm2m-client',
    client_secret: 'm2m-secret-xyz789',
  });
  assert(introspectRes.json().active === false, 'Revoked token introspects as active: false');

  // Resource server should reject it (tests revocation in RS; RS does local JWT validation
  // without revocation DB, so this shows the limitation)
  warn('Note: Resource server does local JWT validation only — does not check revocation list.');
  warn('Production fix: RS calls /introspect on each request, or subscribe to revocation events.');
}

async function testClientCredentials() {
  title(6, 'Client Credentials (M2M)');
  info('m2m-client authenticates with client_secret — no user involved');

  const res = await post('/token', {
    grant_type:    'client_credentials',
    client_id:     'm2m-client',
    client_secret: 'm2m-secret-xyz789',
    scope:         'read:data write:data admin',
  });
  const tokens = res.json();
  assert(res.status === 200,          `HTTP 200`);
  assert(!!tokens.access_token,       'access_token present');
  assert(!tokens.id_token,            'No id_token (no user — not OIDC)');
  assert(!tokens.refresh_token,       'No refresh_token (M2M tokens are short-lived)');
  assert(tokens.scope?.includes('admin'), `scope includes admin: ${tokens.scope}`);

  const { payload } = decodeJWT(tokens.access_token);
  assert(payload.sub === 'm2m-client',          `sub = client_id for M2M: ${payload.sub}`);
  assert(payload.client_credentials === true,   'client_credentials claim = true');

  return tokens;
}

async function testResourceServer(accessToken, adminToken) {
  title(7, 'Resource Server — Scope Enforcement');

  // Public endpoint (no auth)
  const pub = await get('/api/public', {}, 3002);
  assert(pub.status === 200, 'GET /api/public → 200 (no token needed)');

  // Profile endpoint (requires read:data)
  const profile = await get('/api/profile', { Authorization: `Bearer ${accessToken}` }, 3002);
  assert(profile.status === 200, 'GET /api/profile with read:data → 200');
  info(`Profile response: ${profile.raw.slice(0,80)}...`);

  // Admin endpoint with user token (no admin scope) → 403
  const adminDenied = await get('/api/admin', { Authorization: `Bearer ${accessToken}` }, 3002);
  assert(adminDenied.status === 403, `GET /api/admin with user token → 403 (scope check)`);
  info(`403 detail: ${adminDenied.json().detail}`);

  // Admin endpoint with M2M token (has admin scope) → 200
  const adminAllowed = await get('/api/admin', { Authorization: `Bearer ${adminToken}` }, 3002);
  assert(adminAllowed.status === 200, 'GET /api/admin with admin scope → 200');

  // No token → 401
  const unauth = await get('/api/profile', {}, 3002);
  assert(unauth.status === 401, 'No Bearer token → 401');
}

async function testPKCEReject() {
  title(8, 'PKCE Rejection — Wrong code_verifier');

  const codeVerifier  = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);
  const state         = 'pkce-test-' + Date.now();
  const nonce         = 'nonce-pkce-' + Date.now();

  const { code } = await simulateBrowserAuth({
    clientId: 'spa-client', scopes: 'openid read:data',
    codeChallenge, state, nonce, username: 'bob', password: 'bob456',
  });

  // Exchange with WRONG verifier
  const wrongVerifier = generateCodeVerifier(); // Different verifier!
  const res = await post('/token', {
    grant_type:    'authorization_code',
    code,
    redirect_uri:  'http://localhost:3003/callback',
    client_id:     'spa-client',
    code_verifier: wrongVerifier,
  });
  assert(res.status === 400,                    `Wrong verifier → 400 (got ${res.status})`);
  assert(res.json().error === 'invalid_grant',  `error = ${res.json().error}`);
  info(`Error description: ${res.json().error_description}`);

  // Exchange with CORRECT verifier should work
  const okRes = await post('/token', {
    grant_type:    'authorization_code',
    code: (await simulateBrowserAuth({
      clientId: 'spa-client', scopes: 'openid read:data',
      codeChallenge: generateCodeChallenge(codeVerifier), state: state+'2', nonce: nonce+'2',
      username: 'bob', password: 'bob456',
    })).code,
    redirect_uri:  'http://localhost:3003/callback',
    client_id:     'spa-client',
    code_verifier: codeVerifier,
  });
  assert(okRes.status === 200, 'Correct verifier → 200 ✓');
}

async function testCodeReplay() {
  title(9, 'Authorization Code Replay Attack');
  const cv = generateCodeVerifier();
  const cc = generateCodeChallenge(cv);
  const state = 'replay-' + Date.now();

  const { code } = await simulateBrowserAuth({
    clientId: 'spa-client', scopes: 'openid read:data',
    codeChallenge: cc, state, nonce: 'nonce-replay', username: 'alice', password: 'alice123',
  });

  // First use — should succeed
  const first = await post('/token', {
    grant_type: 'authorization_code', code,
    redirect_uri: 'http://localhost:3003/callback', client_id: 'spa-client', code_verifier: cv,
  });
  assert(first.status === 200, 'First code use → 200');

  // Second use — code should be consumed (single-use)
  const second = await post('/token', {
    grant_type: 'authorization_code', code,
    redirect_uri: 'http://localhost:3003/callback', client_id: 'spa-client', code_verifier: cv,
  });
  assert(second.status === 400, `Replayed code → 400 (got ${second.status})`);
  info(`Replay error: ${second.json().error} — ${second.json().error_description}`);
}

async function testSSO(sessionCookie) {
  title(10, 'SSO — Second App Login Without Re-Authentication');
  info(`Reusing IdP session cookie: ${sessionCookie?.slice(0,40)}...`);

  // server-client is confidential — no PKCE, authenticates with client_secret
  const { code } = await simulateBrowserAuth({
    clientId: 'server-client', scopes: 'openid profile read:data',
    codeChallenge: null, state: 'sso-state', nonce: 'sso-nonce',
    existingSessionCookie: sessionCookie,
  });

  assert(!!code, `Got auth code without re-login (SSO) ✓ code=${code?.slice(0,20)}...`);

  const tokenRes = await post('/token', {
    grant_type:    'authorization_code',
    code,
    redirect_uri:  'http://localhost:3003/callback',
    client_id:     'server-client',
    client_secret: 'server-secret-abc123',
  });

  const tokens = tokenRes.json();
  assert(tokenRes.status === 200, `Server-client exchanged SSO code for tokens (got ${tokenRes.status}: ${tokens.error || 'ok'})`);

  if (tokens.id_token) {
    const { payload } = decodeJWT(tokens.id_token);
    assert(payload.aud === 'server-client', `SSO ID Token aud = ${payload.aud}`);
    assert(payload.nonce === 'sso-nonce',   `SSO nonce matches`);
    info(`SSO ID Token aud: ${payload.aud}`);
  } else {
    warn(`No id_token in response: ${JSON.stringify(tokens).slice(0,200)}`);
  }
}


async function testIdpSeparation() {
  title('IdP', 'IdP / AS Separation — Component Boundary Checks');

  // IdP has its own JWKS (different keys from AS)
  const idpJwks = (await get('/.well-known/jwks.json', {}, 3004)).json();
  const asJwks  = (await get('/.well-known/jwks.json', {}, 3001)).json();

  assert(idpJwks.keys?.length > 0, `IdP JWKS has ${idpJwks.keys?.length} key(s)`);
  assert(asJwks.keys?.length > 0,  `AS  JWKS has ${asJwks.keys?.length} key(s)`);
  assert(idpJwks.keys[0].kid !== asJwks.keys[0].kid, `IdP kid (${idpJwks.keys[0].kid}) ≠ AS kid (${asJwks.keys[0].kid}) — separate key pairs`);

  // IdP health
  const health = (await get('/health', {}, 3004)).json();
  assert(health.status === 'ok', `IdP health = ${health.status}`);
  assert(health.issuer === 'http://localhost:3004', `IdP issuer = ${health.issuer}`);

  // AS discovery advertises IdP
  const disc = (await get('/.well-known/openid-configuration', {}, 3001)).json();
  assert(disc.identity_provider === 'http://localhost:3004', `Discovery identity_provider = ${disc.identity_provider}`);

  // AS /authorize (without session) should redirect to IdP, NOT serve a login form
  const cv = require('./crypto-utils').generateCodeVerifier();
  const cc = require('./crypto-utils').generateCodeChallenge(cv);
  const authRes = await get(`/authorize?response_type=code&client_id=spa-client&redirect_uri=http://localhost:3003/callback&scope=openid&state=sep-test&nonce=sep-nonce&code_challenge=${cc}&code_challenge_method=S256`, {}, 3001);
  assert(authRes.status === 302, `AS /authorize → 302`);
  assert(authRes.location?.includes('localhost:3004'), `AS redirects to IdP (localhost:3004), got: ${authRes.location}`);
  assert(!authRes.location?.includes('localhost:3001'), `AS does NOT redirect to itself`);

  info('AS correctly delegates authentication to IdP ✓');
}

// ─── Main ─────────────────────────────────────────────────────────────────────
async function main() {
  console.log(`\n${C.bold}${C.cyan}╔══════════════════════════════════════════════════════╗${C.reset}`);
  console.log(`${C.bold}${C.cyan}║   OAuth 2.0 / OIDC End-to-End Test Suite             ║${C.reset}`);
  console.log(`${C.bold}${C.cyan}╚══════════════════════════════════════════════════════╝${C.reset}\n`);

  // Wait for servers to be ready
  info('Waiting for servers to start...');
  await new Promise(r => setTimeout(r, 1000));

  try {
    await loadPublicKey();
    ok(`Public key loaded from JWKS`);
  } catch (e) {
    fail(`Cannot connect to Auth Server: ${e.message}`);
    fail('Make sure auth-server.js is running on port 3001');
    process.exit(1);
  }

  sep();
  await testIdpSeparation();
  sep();
  await testDiscovery();
  sep();
  const { tokens, sessionCookie } = await testAuthCodePKCE();
  sep();
  await testUserInfo(tokens.access_token);
  sep();
  await testIntrospection(tokens);
  sep();
  const rotatedTokens = await testRefreshRotation(tokens);
  sep();
  await testRevocation(rotatedTokens);
  sep();
  const m2mTokens = await testClientCredentials();
  sep();
  // Get fresh user token for RS tests (rotated + revoked the old ones)
  const { code: freshCode } = await simulateBrowserAuth({
    clientId: 'spa-client', scopes: 'openid profile email read:data write:data',
    codeChallenge: generateCodeChallenge(generateCodeVerifier()),
    state: 'rs-test', nonce: 'rs-nonce',
    username: 'alice', password: 'alice123',
  });
  const { tokens: freshTokens } = await (async () => {
    const cv = generateCodeVerifier(); const cc = generateCodeChallenge(cv);
    const { code } = await simulateBrowserAuth({
      clientId: 'spa-client', scopes: 'openid profile email read:data write:data',
      codeChallenge: cc, state: 'rs-test2', nonce: 'rs-nonce2',
      username: 'alice', password: 'alice123',
    });
    const r = await post('/token', { grant_type: 'authorization_code', code, redirect_uri: 'http://localhost:3003/callback', client_id: 'spa-client', code_verifier: cv });
    return { tokens: r.json() };
  })();
  await testResourceServer(freshTokens.access_token, m2mTokens.access_token);
  sep();
  await testPKCEReject();
  sep();
  await testCodeReplay();
  sep();
  await testSSO(sessionCookie);

  // ── Summary ──
  sep();
  const total = passed + failed;
  console.log(`\n${C.bold}Results: ${C.green}${passed} passed${C.reset}, ${failed > 0 ? C.red : ''}${failed} failed${C.reset} / ${total} total\n`);
  if (failed > 0) process.exit(1);
}

main().catch(err => {
  console.error(`\n${C.red}Fatal error: ${err.message}${C.reset}`);
  console.error(err.stack);
  process.exit(1);
});
