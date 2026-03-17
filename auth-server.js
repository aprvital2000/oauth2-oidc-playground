'use strict';
/**
 * auth-server.js — Authorization Server (AS)
 * Port: 3001
 *
 * Delegates ALL authentication to the Identity Provider (IdP :3004).
 *
 * AS ↔ IdP Protocol:
 *   1. Browser hits GET /authorize
 *   2. AS stores pending request keyed by as_state, redirects browser to:
 *        GET http://localhost:3004/authenticate?return_to=http://localhost:3001/idp-callback&as_state=<token>
 *   3. IdP authenticates the user (login form or SSO fast-path)
 *   4. IdP redirects browser to:
 *        GET http://localhost:3001/idp-callback?auth_assertion=<RS256-JWT>&as_state=<token>
 *   5. AS verifies auth_assertion signature using IdP's JWKS
 *   6. AS issues authorization code, redirects to client redirect_uri
 *
 * Endpoints:
 *   GET  /.well-known/openid-configuration
 *   GET  /.well-known/jwks.json
 *   GET  /authorize
 *   GET  /idp-callback
 *   POST /token
 *   GET  /userinfo
 *   POST /introspect
 *   POST /revoke
 */

const http   = require('http');
const url    = require('url');
const qs     = require('querystring');
const {
  generateKeyPair, signJWT, verifyJWT, publicKeyToJWK,
  verifyPKCE, computeAtHash,
  randomToken, randomId,
} = require('./crypto-utils');

const PORT     = 3001;
const ISSUER   = `http://localhost:${PORT}`;
const IDP_BASE = 'http://localhost:3004';
const AS_KID   = 'as-key-1';

// ─── AS Key Pair (signs access tokens + ID tokens) ────────────────────────────
const { privateKey: AS_PRIVATE_KEY, publicKey: AS_PUBLIC_KEY } = generateKeyPair();
const AS_JWK = publicKeyToJWK(AS_PUBLIC_KEY, AS_KID);
console.log('[AS] RSA key pair generated');

// ─── IdP Public Key (fetched from IdP JWKS, verifies auth_assertion JWTs) ────
let IDP_PUBLIC_KEY_PEM = null;

function httpGet(targetUrl) {
  return new Promise((resolve, reject) => {
    http.get(targetUrl, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => { try { resolve(JSON.parse(d)); } catch(e) { reject(e); } });
    }).on('error', reject);
  });
}

async function loadIdpPublicKey() {
  try {
    const jwks = await httpGet(`${IDP_BASE}/.well-known/jwks.json`);
    const jwk  = jwks.keys.find(k => k.kty === 'RSA');
    if (!jwk) throw new Error('No RSA key in IdP JWKS');
    IDP_PUBLIC_KEY_PEM = require('crypto')
      .createPublicKey({ key: jwk, format: 'jwk' })
      .export({ type: 'spki', format: 'pem' });
    console.log('[AS] IdP public key loaded from', `${IDP_BASE}/.well-known/jwks.json`);
  } catch (e) {
    console.error('[AS] Failed to load IdP JWKS:', e.message, '— retrying in 2s');
    setTimeout(loadIdpPublicKey, 2000);
  }
}

// ─── Client Registry ──────────────────────────────────────────────────────────
const CLIENTS = {
  'spa-client':    {
    secret: null, public: true,
    redirectUris: ['http://localhost:3003/callback'],
    grantTypes:   ['authorization_code', 'refresh_token'],
    scopes:       ['openid', 'profile', 'email', 'read:data', 'write:data'],
  },
  'server-client': {
    secret: 'server-secret-abc123', public: false,
    redirectUris: ['http://localhost:3003/callback'],
    grantTypes:   ['authorization_code', 'refresh_token'],
    scopes:       ['openid', 'profile', 'email', 'read:data', 'write:data'],
  },
  'm2m-client': {
    secret: 'm2m-secret-xyz789', public: false,
    redirectUris: [],
    grantTypes:   ['client_credentials'],
    scopes:       ['read:data', 'write:data', 'admin'],
  },
};

// ─── Stores ───────────────────────────────────────────────────────────────────
// as_state → { client_id, redirect_uri, approvedScopes, state, nonce, pkce }
const PENDING_AUTHORIZE = new Map();
// code → { clientId, sub, scopes, redirectUri, pkce, nonce, userClaims, expiresAt }
const AUTH_CODES        = new Map();
// token → { clientId, sub, scopes, family, expiresAt }
const REFRESH_TOKENS    = new Map();
// revoked access token JTIs
const REVOKED_JTIS      = new Set();
// sub → { email, name, roles, auth_time }
const USER_CLAIMS_CACHE = new Map();

// ─── Helpers ──────────────────────────────────────────────────────────────────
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

function authenticateClient(req, body) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Basic ')) {
    const [clientId, secret] = Buffer.from(auth.slice(6), 'base64').toString().split(':');
    const client = CLIENTS[clientId];
    if (!client) return { error: 'unknown_client' };
    if (!client.public && client.secret !== secret) return { error: 'invalid_client_secret' };
    return { clientId, client };
  }
  const { client_id: clientId, client_secret: secret } = body;
  const client = CLIENTS[clientId];
  if (!client) return { error: 'unknown_client' };
  if (!client.public && client.secret !== secret) return { error: 'invalid_client_secret' };
  return { clientId, client };
}

function issueAccessToken(sub, clientId, scopes, extra = {}) {
  const jti     = randomId();
  const payload = {
    iss: ISSUER, sub,
    aud: 'http://localhost:3002',
    client_id: clientId,
    scope: scopes.join(' '),
    jti, iat: now(), exp: now() + 3600,
    ...extra,
  };
  return { token: signJWT(payload, AS_PRIVATE_KEY, AS_KID), jti };
}

function issueIdToken(sub, clientId, scopes, nonce, accessToken, userClaims = {}) {
  const claims = {
    iss: ISSUER, sub, aud: clientId,
    iat: now(), exp: now() + 3600,
    auth_time: userClaims.auth_time || now(),
  };
  if (nonce)       claims.nonce   = nonce;
  if (accessToken) claims.at_hash = computeAtHash(accessToken);
  if (scopes.includes('email')   && userClaims.email) claims.email = userClaims.email;
  if (scopes.includes('profile') && userClaims.name)  claims.name  = userClaims.name;
  return signJWT(claims, AS_PRIVATE_KEY, AS_KID);
}

function issueRefreshToken(sub, clientId, scopes, family = null) {
  const token = randomToken(32);
  const fam   = family || randomToken(8);
  REFRESH_TOKENS.set(token, {
    clientId, sub, scopes,
    family: fam,
    expiresAt: now() + 30 * 24 * 3600,
  });
  return { token, family: fam };
}

// ─── Route Handlers ───────────────────────────────────────────────────────────

function handleDiscovery(res) {
  json(res, 200, {
    issuer:                                ISSUER,
    authorization_endpoint:                `${ISSUER}/authorize`,
    token_endpoint:                        `${ISSUER}/token`,
    userinfo_endpoint:                     `${ISSUER}/userinfo`,
    jwks_uri:                              `${ISSUER}/.well-known/jwks.json`,
    introspection_endpoint:                `${ISSUER}/introspect`,
    revocation_endpoint:                   `${ISSUER}/revoke`,
    identity_provider:                     IDP_BASE,
    response_types_supported:              ['code'],
    grant_types_supported:                 ['authorization_code', 'client_credentials', 'refresh_token'],
    subject_types_supported:               ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported:                      ['openid', 'profile', 'email', 'read:data', 'write:data', 'admin'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    claims_supported:                      ['sub', 'iss', 'aud', 'exp', 'iat', 'name', 'email', 'at_hash', 'nonce'],
    code_challenge_methods_supported:      ['S256', 'plain'],
  });
}

function handleJWKS(res) {
  json(res, 200, { keys: [AS_JWK] });
}

// GET /authorize
function handleAuthorize(req, res, parsed) {
  const {
    client_id, redirect_uri, response_type, scope,
    state, nonce, code_challenge, code_challenge_method = 'S256',
  } = parsed.query;

  if (!client_id || !redirect_uri || !response_type)
    return json(res, 400, { error: 'invalid_request', detail: 'Missing required params' });
  if (response_type !== 'code')
    return json(res, 400, { error: 'unsupported_response_type' });

  const client = CLIENTS[client_id];
  if (!client)
    return json(res, 400, { error: 'invalid_client' });
  if (!client.redirectUris.includes(redirect_uri))
    return json(res, 400, { error: 'invalid_redirect_uri' });
  if (client.public && !code_challenge) {
    res.writeHead(302, { Location: `${redirect_uri}?error=invalid_request&error_description=PKCE+required&state=${state || ''}` });
    return res.end();
  }

  const approvedScopes = (scope || '').split(' ').filter(s => s && client.scopes.includes(s));

  // Store pending request, generate as_state, redirect to IdP
  const as_state = randomToken(20);
  PENDING_AUTHORIZE.set(as_state, {
    client_id, redirect_uri, approvedScopes, state, nonce,
    pkce: code_challenge ? { challenge: code_challenge, method: code_challenge_method } : null,
  });
  setTimeout(() => PENDING_AUTHORIZE.delete(as_state), 10 * 60 * 1000);

  // Redirect browser to IdP — pass return_to and as_state as plain query params
  const idpUrl = new URL(`${IDP_BASE}/authenticate`);
  idpUrl.searchParams.set('return_to', `${ISSUER}/idp-callback`);
  idpUrl.searchParams.set('as_state', as_state);

  console.log(`[AS] Delegating auth to IdP: client=${client_id} as_state=${as_state}`);
  res.writeHead(302, { Location: idpUrl.toString() });
  res.end();
}

// GET /idp-callback?auth_assertion=<jwt>&as_state=<token>
function handleIdpCallback(req, res, parsed) {
  const { auth_assertion, as_state, error } = parsed.query;

  if (error)
    return json(res, 400, { error: 'idp_error', detail: error });
  if (!auth_assertion || !as_state)
    return json(res, 400, { error: 'invalid_callback', detail: 'Missing auth_assertion or as_state' });

  const pending = PENDING_AUTHORIZE.get(as_state);
  if (!pending)
    return json(res, 400, { error: 'invalid_state', detail: 'Unknown or expired as_state' });
  PENDING_AUTHORIZE.delete(as_state);

  if (!IDP_PUBLIC_KEY_PEM)
    return json(res, 503, { error: 'idp_unavailable', detail: 'IdP public key not loaded yet' });

  // Verify auth_assertion signature using IdP's public key
  let assertion;
  try {
    assertion = verifyJWT(auth_assertion, IDP_PUBLIC_KEY_PEM);
  } catch (e) {
    console.error('[AS] auth_assertion verification failed:', e.message);
    return json(res, 400, { error: 'invalid_assertion', detail: e.message });
  }

  // Validate audience (assertion must be addressed to this AS)
  if (assertion.aud !== ISSUER)
    return json(res, 400, { error: 'invalid_assertion', detail: `aud mismatch: expected ${ISSUER}, got ${assertion.aud}` });

  const { sub } = assertion;
  console.log(`[AS] IdP assertion verified: sub=${sub}`);

  // Cache user claims from assertion for /userinfo
  USER_CLAIMS_CACHE.set(sub, {
    email:     assertion.email,
    name:      assertion.name,
    roles:     assertion.roles,
    auth_time: assertion.auth_time,
  });

  // Issue authorization code
  const code = randomToken(24);
  AUTH_CODES.set(code, {
    clientId:    pending.client_id,
    sub,
    scopes:      pending.approvedScopes,
    redirectUri: pending.redirect_uri,
    pkce:        pending.pkce,
    nonce:       pending.nonce,
    userClaims:  USER_CLAIMS_CACHE.get(sub),
    expiresAt:   now() + 300,
  });
  setTimeout(() => AUTH_CODES.delete(code), 5 * 60 * 1000);

  const callbackUrl = `${pending.redirect_uri}?code=${code}${pending.state ? `&state=${pending.state}` : ''}`;
  console.log(`[AS] Auth code issued: client=${pending.client_id} sub=${sub}`);
  res.writeHead(302, { Location: callbackUrl });
  res.end();
}

// POST /token
async function handleToken(req, res) {
  const body = qs.parse(await readBody(req));
  const { grant_type } = body;
  console.log(`[AS] /token grant_type=${grant_type}`);

  // ── authorization_code ──
  if (grant_type === 'authorization_code') {
    const { clientId, error } = authenticateClient(req, body);
    if (error) return json(res, 401, { error });

    const record = AUTH_CODES.get(body.code);
    if (!record)
      return json(res, 400, { error: 'invalid_grant', error_description: 'Unknown or expired code' });
    if (record.expiresAt < now())
      return json(res, 400, { error: 'invalid_grant', error_description: 'Code expired' });
    if (record.clientId !== clientId)
      return json(res, 400, { error: 'invalid_grant', error_description: 'Code bound to different client' });
    if (record.redirectUri !== body.redirect_uri)
      return json(res, 400, { error: 'invalid_grant', error_description: 'redirect_uri mismatch' });

    if (record.pkce) {
      if (!body.code_verifier)
        return json(res, 400, { error: 'invalid_grant', error_description: 'code_verifier required' });
      if (!verifyPKCE(body.code_verifier, record.pkce.challenge, record.pkce.method))
        return json(res, 400, { error: 'invalid_grant', error_description: 'PKCE verification failed' });
    }

    AUTH_CODES.delete(body.code);

    const { token: at } = issueAccessToken(record.sub, clientId, record.scopes);
    const { token: rt } = issueRefreshToken(record.sub, clientId, record.scopes);
    const response = {
      access_token:  at,
      token_type:    'Bearer',
      expires_in:    3600,
      refresh_token: rt,
      scope:         record.scopes.join(' '),
    };
    if (record.scopes.includes('openid'))
      response.id_token = issueIdToken(record.sub, clientId, record.scopes, record.nonce, at, record.userClaims);

    console.log(`[AS] Tokens issued: sub=${record.sub} scopes=${record.scopes.join(',')}`);
    return json(res, 200, response);
  }

  // ── client_credentials ──
  if (grant_type === 'client_credentials') {
    const { clientId, client, error } = authenticateClient(req, body);
    if (error) return json(res, 401, { error });
    if (!client.grantTypes.includes('client_credentials'))
      return json(res, 400, { error: 'unauthorized_client' });

    const requested = (body.scope || '').split(' ').filter(Boolean);
    const approved  = requested.length ? requested.filter(s => client.scopes.includes(s)) : client.scopes;
    const { token } = issueAccessToken(clientId, clientId, approved, { client_credentials: true });
    console.log(`[AS] Client Credentials token: client=${clientId}`);
    return json(res, 200, { access_token: token, token_type: 'Bearer', expires_in: 3600, scope: approved.join(' ') });
  }

  // ── refresh_token ──
  if (grant_type === 'refresh_token') {
    const { clientId, error } = authenticateClient(req, body);
    if (error) return json(res, 401, { error });

    const record = REFRESH_TOKENS.get(body.refresh_token);
    if (!record)
      return json(res, 400, { error: 'invalid_grant', error_description: 'Unknown refresh token' });
    if (record.expiresAt < now()) {
      REFRESH_TOKENS.delete(body.refresh_token);
      return json(res, 400, { error: 'invalid_grant', error_description: 'Refresh token expired' });
    }
    if (record.clientId !== clientId) {
      console.warn(`[AS] Refresh token family revocation: family=${record.family}`);
      for (const [t, r] of REFRESH_TOKENS.entries()) {
        if (r.family === record.family) REFRESH_TOKENS.delete(t);
      }
      return json(res, 400, { error: 'invalid_grant', error_description: 'Token family revoked' });
    }

    REFRESH_TOKENS.delete(body.refresh_token);
    const { token: newRT } = issueRefreshToken(record.sub, clientId, record.scopes, record.family);
    const { token: at }    = issueAccessToken(record.sub, clientId, record.scopes);
    console.log(`[AS] Refresh token rotated: sub=${record.sub}`);
    return json(res, 200, {
      access_token: at, token_type: 'Bearer', expires_in: 3600,
      refresh_token: newRT, scope: record.scopes.join(' '),
    });
  }

  json(res, 400, { error: 'unsupported_grant_type' });
}

// GET /userinfo
function handleUserInfo(req, res) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer '))
    return json(res, 401, { error: 'missing_token' });
  try {
    const payload = verifyJWT(auth.slice(7), AS_PUBLIC_KEY);
    if (REVOKED_JTIS.has(payload.jti)) throw new Error('Token revoked');
    const scopes = (payload.scope || '').split(' ');
    const cached = USER_CLAIMS_CACHE.get(payload.sub) || {};
    const claims = { sub: payload.sub };
    if (scopes.includes('email')   && cached.email) claims.email = cached.email;
    if (scopes.includes('profile') && cached.name)  { claims.name = cached.name; claims.roles = cached.roles; }
    json(res, 200, claims);
  } catch (e) {
    json(res, 401, { error: 'invalid_token', detail: e.message });
  }
}

// POST /introspect
async function handleIntrospect(req, res) {
  const body = qs.parse(await readBody(req));
  const { error } = authenticateClient(req, body);
  if (error) return json(res, 401, { error });
  try {
    const p = verifyJWT(body.token, AS_PUBLIC_KEY);
    if (REVOKED_JTIS.has(p.jti)) return json(res, 200, { active: false });
    json(res, 200, { active: true, ...p });
  } catch {
    json(res, 200, { active: false });
  }
}

// POST /revoke
async function handleRevoke(req, res) {
  const body = qs.parse(await readBody(req));
  const { error } = authenticateClient(req, body);
  if (error) return json(res, 401, { error });
  if (REFRESH_TOKENS.has(body.token)) {
    REFRESH_TOKENS.delete(body.token);
    console.log('[AS] Refresh token revoked');
  } else {
    try {
      const p = verifyJWT(body.token, AS_PUBLIC_KEY);
      REVOKED_JTIS.add(p.jti);
      console.log(`[AS] Access token revoked jti=${p.jti}`);
    } catch { /* RFC 7009: always 200 */ }
  }
  res.writeHead(200).end();
}

// ─── HTTP Server ──────────────────────────────────────────────────────────────
http.createServer(async (req, res) => {
  const parsed = url.parse(req.url, true);
  const { pathname: path } = parsed;
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  try {
    if (req.method === 'GET'  && path === '/.well-known/openid-configuration') return handleDiscovery(res);
    if (req.method === 'GET'  && path === '/.well-known/jwks.json')             return handleJWKS(res);
    if (req.method === 'GET'  && path === '/authorize')    return handleAuthorize(req, res, parsed);
    if (req.method === 'GET'  && path === '/idp-callback') return handleIdpCallback(req, res, parsed);
    if (req.method === 'POST' && path === '/token')        return await handleToken(req, res);
    if (req.method === 'GET'  && path === '/userinfo')     return handleUserInfo(req, res);
    if (req.method === 'POST' && path === '/introspect')   return await handleIntrospect(req, res);
    if (req.method === 'POST' && path === '/revoke')       return await handleRevoke(req, res);
    json(res, 404, { error: 'not_found' });
  } catch (err) {
    console.error('[AS] Error:', err);
    json(res, 500, { error: 'server_error', detail: err.message });
  }
}).listen(PORT, async () => {
  console.log(`\n[AS] Authorization Server running at ${ISSUER}`);
  console.log(`[AS] Delegates authentication to IdP at ${IDP_BASE}`);
  await loadIdpPublicKey();
});

module.exports = { AS_PUBLIC_KEY };
