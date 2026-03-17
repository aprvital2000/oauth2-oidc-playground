'use strict';
/**
 * idp-server.js — Identity Provider (IdP)
 * Port: 3004
 *
 * Responsibilities:
 *   - Owns the user store (Resource Owners)
 *   - Validates credentials
 *   - Manages SSO browser sessions (HttpOnly cookie on IdP domain)
 *   - Issues signed Authentication Assertions to the AS after successful login
 *   - Exposes its public key so the AS can verify those assertions
 *
 * The IdP knows NOTHING about:
 *   - OAuth clients, client secrets, redirect URIs
 *   - Scopes, access tokens, refresh tokens
 *   - Authorization codes
 *
 * Protocol between AS ↔ IdP:
 *   1. AS redirects browser to:
 *        GET /authenticate?return_to=<as_callback_url>&as_state=<opaque>
 *   2. IdP checks for SSO cookie:
 *        - Found & valid  → skip login, issue assertion immediately
 *        - Not found      → show login form
 *   3. After successful authentication, IdP issues a short-lived signed JWT
 *      (the "auth_assertion") containing user claims, then redirects browser to:
 *        <return_to>?auth_assertion=<jwt>&as_state=<opaque>
 *
 * Endpoints:
 *   GET  /.well-known/jwks.json  — IdP public key (AS uses this to verify assertions)
 *   GET  /authenticate           — Entry point from AS; login form or SSO fast-path
 *   POST /authenticate           — Login form submission
 *   GET  /logout                 — Clears IdP SSO session (for SLO)
 *   GET  /health                 — Liveness check
 */

const http   = require('http');
const url    = require('url');
const qs     = require('querystring');
const {
  generateKeyPair, signJWT, publicKeyToJWK,
  randomToken, randomId,
} = require('./crypto-utils');

const PORT   = 3004;
const ISSUER = `http://localhost:${PORT}`;
const KID    = 'idp-key-1';

// ─── IdP RSA Key Pair ────────────────────────────────────────────────────────
// Used ONLY to sign authentication assertions sent to the AS.
// The AS fetches the public key from /jwks to verify them.
const { privateKey: IDP_PRIVATE_KEY, publicKey: IDP_PUBLIC_KEY } = generateKeyPair();
const IDP_JWK = publicKeyToJWK(IDP_PUBLIC_KEY, KID);
console.log('[IdP] RSA key pair generated');

// ─── User Store (Resource Owners) ────────────────────────────────────────────
// This is the ONLY place credentials live. The AS never sees passwords.
const USERS = {
  alice: {
    password: 'alice123',
    sub:      'user-001',
    email:    'alice@example.com',
    name:     'Alice Smith',
    roles:    ['user', 'admin'],
  },
  bob: {
    password: 'bob456',
    sub:      'user-002',
    email:    'bob@example.com',
    name:     'Bob Jones',
    roles:    ['user'],
  },
};

// ─── SSO Session Store ────────────────────────────────────────────────────────
// sessionId → { sub, username, createdAt, expiresAt }
// These are IdP-domain cookies — the AS never touches them directly.
const SSO_SESSIONS = new Map();

// ─── Assertion Nonce Store ────────────────────────────────────────────────────
// Tracks issued assertion JTIs so the AS can't replay them.
// (The AS calls our JWKS to verify; we embed a short exp so even without
//  a nonce store the replay window is tiny.)
const USED_ASSERTION_JTIS = new Set();

// ─── Helpers ─────────────────────────────────────────────────────────────────
function now() { return Math.floor(Date.now() / 1000); }

function json(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj, null, 2));
}

function readBody(req) {
  return new Promise(resolve => {
    let d = '';
    req.on('data', c => d += c);
    req.on('end', () => resolve(d));
  });
}

function getSSOSession(req) {
  const cookie = req.headers.cookie || '';
  const match  = cookie.match(/idp_session=([^;]+)/);
  if (!match) return null;
  const session = SSO_SESSIONS.get(match[1]);
  if (!session || session.expiresAt < now()) {
    SSO_SESSIONS.delete(match[1]);
    return null;
  }
  return { id: match[1], ...session };
}

/**
 * Issue a signed Authentication Assertion JWT.
 * This is the IdP's "voucher" to the AS: "I have authenticated this user."
 *
 * Claims:
 *   iss  — IdP issuer
 *   sub  — stable user identifier
 *   aud  — AS base URL (prevents assertion being used elsewhere)
 *   exp  — 2 minutes (single round-trip use only)
 *   jti  — unique ID (prevents replay)
 *   + identity claims the AS can embed in ID Tokens
 */
function issueAuthAssertion(sub, username) {
  const user = Object.values(USERS).find(u => u.sub === sub);
  const jti  = randomId();
  const payload = {
    iss:        ISSUER,
    sub,
    aud:        'http://localhost:3001', // AS must be the intended audience
    iat:        now(),
    exp:        now() + 120,             // 2-minute window — single round-trip
    jti,
    auth_time:  now(),
    // Identity claims forwarded to AS for inclusion in ID Tokens
    email:      user.email,
    name:       user.name,
    roles:      user.roles,
    username,
  };
  USED_ASSERTION_JTIS.add(jti);
  // Auto-clean after TTL
  setTimeout(() => USED_ASSERTION_JTIS.delete(jti), 3 * 60 * 1000);
  return signJWT(payload, IDP_PRIVATE_KEY, KID);
}

// ─── Route Handlers ──────────────────────────────────────────────────────────

// GET /.well-known/jwks.json
// AS fetches this on startup to get the public key for assertion verification.
function handleJWKS(res) {
  json(res, 200, { keys: [IDP_JWK] });
}

// GET /health
function handleHealth(res) {
  json(res, 200, { status: 'ok', issuer: ISSUER });
}

// GET /authenticate?return_to=<url>&as_state=<token>
// Entry point from AS. Either shows login form or fast-paths via SSO.
function handleAuthenticateGet(req, res, parsed) {
  const { return_to, as_state, login_hint, error } = parsed.query;

  if (!return_to || !as_state) {
    return json(res, 400, { error: 'invalid_request', detail: 'return_to and as_state required' });
  }

  // ── SSO fast-path ──
  // If the user already has a valid IdP session, skip the login form entirely.
  const session = getSSOSession(req);
  if (session) {
    console.log(`[IdP] SSO fast-path for sub=${session.sub} — skipping login`);
    const assertion = issueAuthAssertion(session.sub, session.username);
    const redirect  = `${return_to}?auth_assertion=${encodeURIComponent(assertion)}&as_state=${encodeURIComponent(as_state)}`;
    res.writeHead(302, { Location: redirect });
    return res.end();
  }

  // ── Show login form ──
  const errorHtml = error
    ? `<div style="color:#ff4444;font-size:13px;margin-bottom:16px;padding:10px;border:1px solid #ff444430;border-radius:6px;background:#ff44440a">
        ${error === 'invalid_credentials' ? '✗ Invalid username or password' : `Error: ${error}`}
       </div>`
    : '';

  const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Sign In — Identity Provider</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@700;800&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'JetBrains Mono',monospace;background:#0a0c10;color:#e2e8f0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
  .card{background:#111318;border:1px solid #1e2230;border-radius:16px;padding:36px;width:100%;max-width:380px;position:relative;overflow:hidden}
  .card::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,#7c3aed,transparent)}
  .idp-badge{display:inline-flex;align-items:center;gap:6px;font-size:10px;letter-spacing:2px;color:#7c3aed;background:#7c3aed10;border:1px solid #7c3aed30;border-radius:20px;padding:3px 12px;margin-bottom:20px}
  .idp-badge::before{content:'●';font-size:8px}
  h2{font-family:'Syne',sans-serif;font-size:22px;color:#f1f5f9;margin-bottom:6px}
  .subtitle{font-size:11px;color:#64748b;margin-bottom:28px}
  label{display:block;font-size:10px;letter-spacing:1px;color:#64748b;text-transform:uppercase;margin-bottom:5px;margin-top:18px}
  input[type=text],input[type=password]{width:100%;padding:11px 14px;background:#0d1117;border:1px solid #1e2230;border-radius:8px;color:#e2e8f0;font-family:'JetBrains Mono',monospace;font-size:14px;outline:none;transition:border-color .2s}
  input:focus{border-color:#7c3aed}
  button{margin-top:24px;width:100%;padding:12px;background:#7c3aed;color:#fff;border:none;border-radius:8px;font-family:'JetBrains Mono',monospace;font-size:14px;font-weight:700;cursor:pointer;letter-spacing:.5px;transition:background .2s}
  button:hover{background:#8b5cf6}
  .hint{margin-top:20px;padding:12px;background:#ffffff05;border-radius:8px;font-size:11px;color:#64748b;line-height:1.7}
  .hint b{color:#94a3b8}
  .sep{border:none;border-top:1px solid #1e2230;margin:24px 0}
  .port-badge{position:absolute;top:14px;right:14px;font-size:9px;color:#64748b;letter-spacing:1px}
</style>
</head>
<body>
<div class="card">
  <div class="port-badge">:3004</div>
  <div class="idp-badge">IDENTITY PROVIDER</div>
  <h2>Sign In</h2>
  <p class="subtitle">Authentication is handled by the IdP.<br>The Authorization Server never sees your password.</p>
  ${errorHtml}
  <form method="POST" action="/authenticate">
    <input type="hidden" name="return_to" value="${return_to}">
    <input type="hidden" name="as_state"  value="${as_state}">
    <label>Username</label>
    <input type="text" name="username" value="${login_hint || ''}" placeholder="alice  or  bob" autofocus autocomplete="username">
    <label>Password</label>
    <input type="password" name="password" placeholder="alice123  or  bob456" autocomplete="current-password">
    <button type="submit">Continue →</button>
  </form>
  <hr class="sep">
  <div class="hint">
    <b>Test accounts</b><br>
    alice / alice123 — roles: user, admin<br>
    bob &nbsp;/ bob456 &nbsp;— roles: user
  </div>
</div>
</body>
</html>`;

  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(html);
}

// POST /authenticate — processes login form
async function handleAuthenticatePost(req, res) {
  const raw  = await readBody(req);
  const body = qs.parse(raw);
  const { username, password, return_to, as_state } = body;

  if (!return_to || !as_state) {
    return json(res, 400, { error: 'missing_return_to' });
  }

  const user = USERS[username];
  if (!user || user.password !== password) {
    // Redirect back to login form with error
    const loginUrl = `/authenticate?return_to=${encodeURIComponent(return_to)}&as_state=${encodeURIComponent(as_state)}&error=invalid_credentials&login_hint=${encodeURIComponent(username || '')}`;
    res.writeHead(302, { Location: loginUrl });
    return res.end();
  }

  // ── Authentication successful ──
  // Create SSO session
  const sessionId = randomToken(24);
  SSO_SESSIONS.set(sessionId, {
    sub:       user.sub,
    username,
    createdAt: now(),
    expiresAt: now() + 8 * 3600, // 8-hour SSO session
  });
  console.log(`[IdP] User authenticated: username=${username} sub=${user.sub}`);

  // Issue auth assertion
  const assertion = issueAuthAssertion(user.sub, username);

  // Redirect to AS callback with assertion + original as_state
  const redirectUrl = `${return_to}?auth_assertion=${encodeURIComponent(assertion)}&as_state=${encodeURIComponent(as_state)}`;

  res.writeHead(302, {
    Location:   redirectUrl,
    'Set-Cookie': `idp_session=${sessionId}; HttpOnly; Path=/; Max-Age=28800`,
  });
  res.end();
}

// GET /logout — clears IdP SSO session
function handleLogout(req, res, parsed) {
  const cookie  = req.headers.cookie || '';
  const match   = cookie.match(/idp_session=([^;]+)/);
  if (match) {
    SSO_SESSIONS.delete(match[1]);
    console.log(`[IdP] SSO session cleared: ${match[1].slice(0,16)}...`);
  }
  const post_logout = parsed.query.post_logout_redirect_uri || '/';
  res.writeHead(302, {
    Location:   post_logout,
    'Set-Cookie': 'idp_session=; HttpOnly; Path=/; Max-Age=0',
  });
  res.end();
}

// ─── HTTP Server ─────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const parsed = url.parse(req.url, true);
  const { pathname } = parsed;
  const method = req.method;

  res.setHeader('Access-Control-Allow-Origin', 'http://localhost:3001'); // Only AS
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  try {
    if (method === 'GET'  && pathname === '/.well-known/jwks.json') return handleJWKS(res);
    if (method === 'GET'  && pathname === '/health')                return handleHealth(res);
    if (method === 'GET'  && pathname === '/authenticate')          return handleAuthenticateGet(req, res, parsed);
    if (method === 'POST' && pathname === '/authenticate')          return await handleAuthenticatePost(req, res);
    if (method === 'GET'  && pathname === '/logout')                return handleLogout(req, res, parsed);

    json(res, 404, { error: 'not_found' });
  } catch (err) {
    console.error('[IdP] Error:', err);
    json(res, 500, { error: 'server_error', detail: err.message });
  }
});

server.listen(PORT, () => {
  console.log(`\n[IdP] Identity Provider running at http://localhost:${PORT}`);
  console.log(`[IdP] JWKS: http://localhost:${PORT}/.well-known/jwks.json`);
  console.log(`[IdP] Login: http://localhost:${PORT}/authenticate`);
  console.log(`[IdP] Users: alice/alice123, bob/bob456\n`);
});

module.exports = { IDP_PUBLIC_KEY };
