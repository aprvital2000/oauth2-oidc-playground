'use strict';
/**
 * resource-server.js — Resource Server (Protected API)
 * Port: 3002
 *
 * Validates Bearer tokens (RS256 JWTs) by fetching the JWKS from the
 * Authorization Server on startup, then verifying locally on each request.
 *
 * Routes:
 *   GET  /api/public           — No auth required
 *   GET  /api/profile          — Requires: valid token + scope 'read:data'
 *   POST /api/data             — Requires: valid token + scope 'write:data'
 *   GET  /api/admin            — Requires: valid token + scope 'admin'
 *   GET  /api/me               — Requires: valid token (any scope), returns token claims
 */

const http = require('http');
const url  = require('url');
const { verifyJWT } = require('./crypto-utils');

const PORT       = 3002;
const AS_JWKS    = 'http://localhost:3001/.well-known/jwks.json';
const INTROSPECT = 'http://localhost:3001/introspect';

// ─── Key cache (fetched from AS on startup) ───────────────────────────────────
let PUBLIC_KEY_PEM = null;

function httpGet(targetUrl) {
  return new Promise((resolve, reject) => {
    http.get(targetUrl, res => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve(JSON.parse(data)));
    }).on('error', reject);
  });
}

// Convert a JWK (RSA) to PEM using Node's built-in KeyObject
function jwkToPem(jwk) {
  const key = require('crypto').createPublicKey({ key: jwk, format: 'jwk' });
  return key.export({ type: 'spki', format: 'pem' });
}

async function loadPublicKey() {
  try {
    const jwks = await httpGet(AS_JWKS);
    const rsaKey = jwks.keys.find(k => k.kty === 'RSA' && (k.use === 'sig' || !k.use));
    if (!rsaKey) throw new Error('No RSA signing key found in JWKS');
    PUBLIC_KEY_PEM = jwkToPem(rsaKey);
    console.log('[RS] Public key loaded from JWKS');
  } catch (e) {
    console.error('[RS] Failed to load JWKS:', e.message);
    // Retry after 2s (AS might still be starting)
    setTimeout(loadPublicKey, 2000);
  }
}

// ─── Token Validation Middleware ─────────────────────────────────────────────
/**
 * Validates the Bearer token on the request.
 * Returns decoded payload or sends 401 and returns null.
 *
 * Validation steps (OIDC/RFC 6750):
 *   1. Token present in Authorization header
 *   2. RS256 signature valid against AS public key
 *   3. exp not in the past
 *   4. iss matches expected issuer
 *   5. aud matches this resource server's identifier
 *   (6. jti-based revocation would require a database call — see /api/me for introspection demo)
 */
function requireAuth(req, res, requiredScopes = []) {
  if (!PUBLIC_KEY_PEM) {
    json(res, 503, { error: 'server_unavailable', detail: 'Public key not loaded yet' });
    return null;
  }

  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.setHeader('WWW-Authenticate', 'Bearer realm="resource-server"');
    json(res, 401, { error: 'unauthorized', detail: 'Bearer token required' });
    return null;
  }

  const token = authHeader.slice(7);
  let payload;

  try {
    payload = verifyJWT(token, PUBLIC_KEY_PEM);
  } catch (e) {
    json(res, 401, { error: 'invalid_token', detail: e.message });
    return null;
  }

  // Verify issuer
  if (payload.iss !== 'http://localhost:3001') {
    json(res, 401, { error: 'invalid_token', detail: 'Issuer mismatch' });
    return null;
  }

  // Verify audience
  if (payload.aud !== 'http://localhost:3002') {
    json(res, 401, { error: 'invalid_token', detail: `Audience mismatch: got '${payload.aud}'` });
    return null;
  }

  // Scope check
  const tokenScopes = (payload.scope || '').split(' ');
  const missing = requiredScopes.filter(s => !tokenScopes.includes(s));
  if (missing.length > 0) {
    res.setHeader('WWW-Authenticate', `Bearer error="insufficient_scope", scope="${requiredScopes.join(' ')}"`);
    json(res, 403, {
      error:   'insufficient_scope',
      detail:  `Required: ${requiredScopes.join(', ')} — Token has: ${tokenScopes.join(', ')}`,
    });
    return null;
  }

  return payload;
}

// ─── Helpers ─────────────────────────────────────────────────────────────────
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

// ─── Route Handlers ──────────────────────────────────────────────────────────

// GET /api/public — no auth
function handlePublic(req, res) {
  json(res, 200, {
    message: 'This is a public endpoint — no token required.',
    server:  'Resource Server (port 3002)',
    time:    new Date().toISOString(),
  });
}

// GET /api/me — any valid token; shows decoded claims
function handleMe(req, res) {
  const payload = requireAuth(req, res);
  if (!payload) return;

  json(res, 200, {
    message: 'Token claims (from local JWT verification):',
    sub:         payload.sub,
    client_id:   payload.client_id,
    scope:       payload.scope,
    issued_at:   new Date(payload.iat * 1000).toISOString(),
    expires_at:  new Date(payload.exp * 1000).toISOString(),
    jti:         payload.jti,
    client_credentials: payload.client_credentials || false,
  });
}

// GET /api/profile — requires read:data
function handleProfile(req, res) {
  const payload = requireAuth(req, res, ['read:data']);
  if (!payload) return;

  json(res, 200, {
    message:   'Protected profile data',
    sub:       payload.sub,
    client_id: payload.client_id,
    scope:     payload.scope,
    data: {
      account_balance: '$4,200.00',
      last_login:      new Date().toISOString(),
      preferences:     { theme: 'dark', language: 'en' },
    },
  });
}

// POST /api/data — requires write:data
async function handleWriteData(req, res) {
  const payload = requireAuth(req, res, ['write:data']);
  if (!payload) return;

  const body = await readBody(req);
  json(res, 200, {
    message:   'Data written successfully',
    sub:       payload.sub,
    received:  body ? JSON.parse(body) : null,
    timestamp: new Date().toISOString(),
  });
}

// GET /api/admin — requires admin scope (typically only m2m-client has this)
function handleAdmin(req, res) {
  const payload = requireAuth(req, res, ['admin']);
  if (!payload) return;

  json(res, 200, {
    message: 'Admin endpoint — sensitive data',
    sub:     payload.sub,
    users:   ['user-001 (alice)', 'user-002 (bob)'],
    total_tokens_issued: '(would query DB in production)',
  });
}

// ─── HTTP Server ─────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const { pathname } = url.parse(req.url);
  const method = req.method;

  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');

  try {
    if (method === 'GET'  && pathname === '/api/public')  return handlePublic(req, res);
    if (method === 'GET'  && pathname === '/api/me')      return handleMe(req, res);
    if (method === 'GET'  && pathname === '/api/profile') return handleProfile(req, res);
    if (method === 'POST' && pathname === '/api/data')    return await handleWriteData(req, res);
    if (method === 'GET'  && pathname === '/api/admin')   return handleAdmin(req, res);
    json(res, 404, { error: 'not_found' });
  } catch (err) {
    console.error('[RS] Error:', err);
    json(res, 500, { error: 'server_error', detail: err.message });
  }
});

server.listen(PORT, async () => {
  console.log(`\n[RS] Resource Server running at http://localhost:${PORT}`);
  console.log(`[RS] Endpoints: /api/public, /api/me, /api/profile (read:data), /api/data (write:data), /api/admin (admin)`);
  await loadPublicKey();
});
