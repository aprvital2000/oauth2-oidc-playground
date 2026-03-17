'use strict';
/**
 * client.js — OAuth 2.0 / OIDC Relying Party (Client Application)
 * Port: 3003
 *
 * A browser-accessible client that demonstrates:
 *   - Authorization Code + PKCE flow (OIDC)
 *   - Token storage and display
 *   - API calls to Resource Server
 *   - Token refresh
 *
 * Open http://localhost:3003 in your browser to use interactively.
 */

const http = require('http');
const url  = require('url');
const qs   = require('querystring');
const { generateCodeVerifier, generateCodeChallenge, verifyJWT, decodeJWT } = require('./crypto-utils');

const PORT     = 3003;
const AS_BASE  = 'http://localhost:3001';
const RS_BASE  = 'http://localhost:3002';
const CLIENT_ID     = 'spa-client';          // Public client — uses PKCE
const REDIRECT_URI  = `http://localhost:${PORT}/callback`;

// ─── In-memory state store ────────────────────────────────────────────────────
// (In a real SPA these would live in memory/sessionStorage/BFF session)
const pendingStates = new Map(); // state → { codeVerifier }
const sessions      = new Map(); // sessionId → { access_token, refresh_token, id_token, ... } (keys match AS response)

function randomHex(n = 16) { return require('crypto').randomBytes(n).toString('hex'); }
function now() { return Math.floor(Date.now() / 1000); }

// ─── Helpers ─────────────────────────────────────────────────────────────────
function htmlPage(title, bodyContent) {
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>${title} — OAuth2/OIDC Client</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@600;800&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'JetBrains Mono',monospace;background:#0a0c10;color:#e2e8f0;padding:40px 20px;min-height:100vh}
  .container{max-width:900px;margin:0 auto}
  h1{font-family:'Syne',sans-serif;font-size:28px;background:linear-gradient(135deg,#fff,#00d4ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:8px}
  h2{font-size:14px;color:#00d4ff;margin:28px 0 12px;letter-spacing:2px;text-transform:uppercase}
  p{color:#94a3b8;font-size:13px;line-height:1.6;margin-bottom:12px}
  a{color:#00d4ff;text-decoration:none}.a:hover{text-decoration:underline}
  .card{background:#111318;border:1px solid #1e2230;border-radius:12px;padding:24px;margin-bottom:20px;position:relative;overflow:hidden}
  .card::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,#00d4ff,transparent);opacity:.3}
  .btn{display:inline-block;padding:10px 24px;border-radius:8px;border:none;cursor:pointer;font-family:'JetBrains Mono',monospace;font-size:13px;font-weight:700;text-decoration:none;margin-right:8px;margin-bottom:8px}
  .btn-primary{background:#00d4ff;color:#000}.btn-primary:hover{background:#22d3ee}
  .btn-ghost{background:transparent;color:#64748b;border:1px solid #1e2230}.btn-ghost:hover{color:#e2e8f0;border-color:#4a5568}
  .btn-danger{background:#ff4444;color:#fff}.btn-danger:hover{background:#ef4444}
  pre{background:#0d1117;border:1px solid #1e2230;border-radius:8px;padding:16px;font-size:12px;line-height:1.6;overflow-x:auto;color:#a5f3fc;white-space:pre-wrap;word-break:break-all}
  .label{font-size:10px;color:#64748b;letter-spacing:2px;text-transform:uppercase;margin-bottom:6px}
  .badge{display:inline-block;padding:2px 10px;border-radius:20px;font-size:10px;letter-spacing:1px}
  .badge-green{background:#00e67615;border:1px solid #00e67640;color:#00e676}
  .badge-red{background:#ff444415;border:1px solid #ff444440;color:#ff4444}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
  @media(max-width:600px){.grid2{grid-template-columns:1fr}}
  .flow-step{display:flex;gap:12px;align-items:flex-start;margin-bottom:12px}
  .step-num{width:24px;height:24px;background:#00d4ff20;border:1px solid #00d4ff40;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11px;color:#00d4ff;flex-shrink:0}
</style>
</head>
<body>
<div class="container">
  <h1>OAuth 2.0 / OIDC Client</h1>
  <p style="margin-bottom:28px;color:#64748b">Relying Party on port ${PORT} · AS on :3001 · RS on :3002</p>
  ${bodyContent}
</div>
</body>
</html>`;
}

function makeRequest(options, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(options, res => {
      let data = '';
      res.on('data', c => data += c);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, raw: data, json: () => JSON.parse(data) }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// ─── Routes ──────────────────────────────────────────────────────────────────

// GET / — Home page
function handleHome(req, res) {
  const sid = (req.headers.cookie || '').match(/client_session=([^;]+)/)?.[1];
  const session = sid ? sessions.get(sid) : null;

  let body;
  if (session) {
    // Decode ID token claims for display
    let idClaims = {};
    try { idClaims = decodeJWT(session.id_token).payload; } catch {}
    const exp = idClaims.exp ? new Date(idClaims.exp * 1000).toISOString() : 'unknown';
    const remaining = idClaims.exp ? Math.max(0, idClaims.exp - now()) : 0;

    body = `
      <div class="card">
        <div class="label">Session Status</div>
        <span class="badge badge-green">✓ Authenticated</span>
        <div class="grid2" style="margin-top:20px">
          <div>
            <div class="label" style="margin-bottom:4px">Subject (sub)</div>
            <code style="color:#00d4ff">${idClaims.sub}</code>
          </div>
          <div>
            <div class="label" style="margin-bottom:4px">Name</div>
            <code style="color:#00d4ff">${idClaims.name || '(profile scope not granted)'}</code>
          </div>
          <div>
            <div class="label" style="margin-bottom:4px">Email</div>
            <code style="color:#00d4ff">${idClaims.email || '(email scope not granted)'}</code>
          </div>
          <div>
            <div class="label" style="margin-bottom:4px">Token Expires</div>
            <code style="color:#ffaa00">${remaining}s remaining</code>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="label">ID Token Payload (decoded, not verified here)</div>
        <pre>${JSON.stringify(idClaims, null, 2)}</pre>
      </div>

      <h2>Actions</h2>
      <a class="btn btn-primary" href="/call-api?endpoint=profile">Call /api/profile</a>
      <a class="btn btn-primary" href="/call-api?endpoint=admin">Call /api/admin</a>
      <a class="btn btn-ghost" href="/call-api?endpoint=me">Inspect Token (RS)</a>
      <a class="btn btn-ghost" href="/refresh">Rotate Refresh Token</a>
      <a class="btn btn-danger" href="/logout">Logout</a>
    `;
  } else {
    body = `
      <div class="card">
        <div class="label">Session Status</div>
        <span class="badge badge-red">Not Authenticated</span>
        <p style="margin-top:16px">Start an OAuth 2.0 / OIDC flow below.</p>
      </div>

      <h2>Available Flows</h2>
      <div class="card">
        <b style="color:#00d4ff">Authorization Code + PKCE (OIDC)</b>
        <p style="margin-top:8px">Recommended for all user-facing apps. Uses S256 code challenge. Issues ID Token + Access Token.</p>
        <a class="btn btn-primary" style="margin-top:12px" href="/start-auth?scopes=openid profile email read:data write:data">Login (all scopes)</a>
        <a class="btn btn-ghost" href="/start-auth?scopes=openid profile read:data">Login (read only)</a>
      </div>
    `;
  }

  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(htmlPage('Home', body));
}

// GET /start-auth — builds PKCE auth request
function handleStartAuth(req, res, parsedUrl) {
  const scopes = parsedUrl.query.scopes || 'openid profile email read:data';

  const codeVerifier  = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);
  const state         = randomHex(16);
  const nonce         = randomHex(16);

  pendingStates.set(state, { codeVerifier, nonce });
  setTimeout(() => pendingStates.delete(state), 10 * 60 * 1000);

  const params = new URLSearchParams({
    response_type:         'code',
    client_id:             CLIENT_ID,
    redirect_uri:          REDIRECT_URI,
    scope:                 scopes,
    state,
    nonce,
    code_challenge:        codeChallenge,
    code_challenge_method: 'S256',
  });

  console.log(`[Client] Starting auth: state=${state} scopes="${scopes}"`);
  console.log(`[Client] PKCE verifier=${codeVerifier.slice(0,20)}... challenge=${codeChallenge.slice(0,20)}...`);

  res.writeHead(302, { Location: `${AS_BASE}/authorize?${params}` });
  res.end();
}

// GET /callback — exchanges code for tokens
async function handleCallback(req, res, parsedUrl) {
  const { code, state, error, error_description } = parsedUrl.query;

  if (error) {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(htmlPage('Error', `<div class="card"><b style="color:#ff4444">${error}</b><p>${error_description || ''}</p></div>`));
  }

  const pending = pendingStates.get(state);
  if (!pending) {
    res.writeHead(400, { 'Content-Type': 'text/html' });
    return res.end(htmlPage('Error', `<div class="card"><b style="color:#ff4444">Invalid state — possible CSRF</b></div>`));
  }
  pendingStates.delete(state);

  // Exchange code for tokens
  const tokenBody = qs.stringify({
    grant_type:    'authorization_code',
    code,
    redirect_uri:  REDIRECT_URI,
    client_id:     CLIENT_ID,
    code_verifier: pending.codeVerifier,
  });

  try {
    const tokenRes = await makeRequest({
      hostname: 'localhost', port: 3001, path: '/token', method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(tokenBody) },
    }, tokenBody);

    const tokens = tokenRes.json();
    if (tokens.error) throw new Error(`${tokens.error}: ${tokens.error_description}`);

    // Validate nonce in ID Token
    if (tokens.id_token) {
      const { payload } = decodeJWT(tokens.id_token);
      if (payload.nonce !== pending.nonce) throw new Error('Nonce mismatch — replay attack?');
      console.log(`[Client] ✓ Nonce validated. sub=${payload.sub}`);
    }

    // Store session
    const sid = randomHex(24);
    sessions.set(sid, { ...tokens, createdAt: now() });
    setTimeout(() => sessions.delete(sid), 8 * 3600 * 1000);

    res.writeHead(302, {
      Location:   '/',
      'Set-Cookie': `client_session=${sid}; HttpOnly; Path=/; Max-Age=28800`,
    });
    res.end();
  } catch (e) {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(htmlPage('Token Exchange Error', `<div class="card"><b style="color:#ff4444">${e.message}</b></div>`));
  }
}

// GET /call-api — calls resource server
async function handleCallApi(req, res, parsedUrl) {
  const sid = (req.headers.cookie || '').match(/client_session=([^;]+)/)?.[1];
  const session = sid ? sessions.get(sid) : null;
  if (!session) { res.writeHead(302, { Location: '/' }); return res.end(); }

  const endpoint = parsedUrl.query.endpoint || 'profile';
  const apiMap = { profile: '/api/profile', admin: '/api/admin', me: '/api/me' };
  const path = apiMap[endpoint] || '/api/profile';

  const apiRes = await makeRequest({
    hostname: 'localhost', port: 3002, path, method: 'GET',
    headers: { Authorization: `Bearer ${session.access_token}` },
  });

  const body = `
    <a class="btn btn-ghost" href="/" style="margin-bottom:20px">← Back</a>
    <div class="card">
      <div class="label">Request</div>
      <pre>GET ${RS_BASE}${path}\nAuthorization: Bearer ${session.access_token.slice(0,60)}...</pre>
    </div>
    <div class="card">
      <div class="label">Response (HTTP ${apiRes.status})</div>
      <pre>${JSON.stringify(JSON.parse(apiRes.raw), null, 2)}</pre>
    </div>`;

  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(htmlPage(`API: ${endpoint}`, body));
}

// GET /refresh — rotates refresh token
async function handleRefresh(req, res) {
  const sid = (req.headers.cookie || '').match(/client_session=([^;]+)/)?.[1];
  const session = sid ? sessions.get(sid) : null;
  if (!session?.refresh_token) { res.writeHead(302, { Location: '/' }); return res.end(); }

  const refreshBody = qs.stringify({
    grant_type:    'refresh_token',
    refresh_token: session.refresh_token,
    client_id:     CLIENT_ID,
  });

  const tokenRes = await makeRequest({
    hostname: 'localhost', port: 3001, path: '/token', method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(refreshBody) },
  }, refreshBody);

  const tokens = tokenRes.json();
  if (!tokens.error && sid) {
    sessions.set(sid, { ...session, ...tokens });
    console.log('[Client] Refresh token rotated successfully');
  }

  const body = `
    <a class="btn btn-ghost" href="/" style="margin-bottom:20px">← Back</a>
    <div class="card">
      <div class="label">Refresh Token Rotation Result (HTTP ${tokenRes.status})</div>
      <pre>${JSON.stringify(tokens, null, 2)}</pre>
    </div>`;

  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(htmlPage('Refresh', body));
}

// GET /logout
function handleLogout(req, res) {
  const sid = (req.headers.cookie || '').match(/client_session=([^;]+)/)?.[1];
  if (sid) sessions.delete(sid);
  res.writeHead(302, {
    Location:   '/',
    'Set-Cookie': 'client_session=; HttpOnly; Path=/; Max-Age=0',
  });
  res.end();
}

// ─── HTTP Server ─────────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  const parsed = url.parse(req.url, true);
  const { pathname } = parsed;

  try {
    if (pathname === '/')            return handleHome(req, res);
    if (pathname === '/start-auth')  return handleStartAuth(req, res, parsed);
    if (pathname === '/callback')    return await handleCallback(req, res, parsed);
    if (pathname === '/call-api')    return await handleCallApi(req, res, parsed);
    if (pathname === '/refresh')     return await handleRefresh(req, res);
    if (pathname === '/logout')      return handleLogout(req, res);

    res.writeHead(404).end('Not found');
  } catch (err) {
    console.error('[Client] Error:', err);
    res.writeHead(500, { 'Content-Type': 'text/html' });
    res.end(htmlPage('Error', `<div class="card"><pre style="color:#ff4444">${err.stack}</pre></div>`));
  }
});

server.listen(PORT, () => {
  console.log(`\n[Client] Relying Party running at http://localhost:${PORT}`);
  console.log(`[Client] Open http://localhost:${PORT} in your browser\n`);
});
