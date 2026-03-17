'use strict';
/**
 * crypto-utils.js — Shared JWT / PKCE / token utilities
 * Pure Node.js built-ins only: no external dependencies.
 */
const crypto = require('crypto');

// ─── Base64URL ──────────────────────────────────────────────────────────────
// JWT uses base64url (no padding, + → -, / → _)
function base64urlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(JSON.stringify(input));
  return buf.toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64urlDecode(str) {
  const padded = str + '=='.slice((str.length + 2) % 4 || 4);
  return Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

// ─── RSA Key Pair ────────────────────────────────────────────────────────────
// Generate once at module level; each server imports what it needs.
// RS256 = RSA + SHA-256 (asymmetric: private key signs, public key verifies)
function generateKeyPair() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding:  { type: 'spki',  format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

// ─── JWT ─────────────────────────────────────────────────────────────────────
/**
 * Sign a JWT using RS256.
 * @param {object} payload  - JWT claims
 * @param {string} privateKeyPem
 * @param {string} kid      - Key ID for JWKS lookup
 */
function signJWT(payload, privateKeyPem, kid = 'key-1') {
  const header = { alg: 'RS256', typ: 'JWT', kid };
  const data = `${base64urlEncode(header)}.${base64urlEncode(payload)}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(data);
  const sig = signer.sign(privateKeyPem);
  return `${data}.${base64urlEncode(sig)}`;
}

/**
 * Verify and decode a JWT using RS256.
 * Returns decoded payload or throws on failure.
 */
function verifyJWT(token, publicKeyPem) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT structure');

  const [headerB64, payloadB64, sigB64] = parts;
  const data = `${headerB64}.${payloadB64}`;

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(data);
  const valid = verifier.verify(publicKeyPem, base64urlDecode(sigB64));
  if (!valid) throw new Error('JWT signature invalid');

  const payload = JSON.parse(base64urlDecode(payloadB64).toString());
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp < now) throw new Error('JWT expired');
  if (payload.nbf && payload.nbf > now) throw new Error('JWT not yet valid');

  return payload;
}

/**
 * Decode JWT without verifying — for debugging / inspecting headers.
 */
function decodeJWT(token) {
  const [headerB64, payloadB64] = token.split('.');
  return {
    header:  JSON.parse(base64urlDecode(headerB64).toString()),
    payload: JSON.parse(base64urlDecode(payloadB64).toString()),
  };
}

// ─── PKCE ────────────────────────────────────────────────────────────────────
// RFC 7636 — Proof Key for Code Exchange
// code_verifier:  43–128 random URL-safe chars
// code_challenge: BASE64URL(SHA256(ASCII(code_verifier)))  [S256 method]

function generateCodeVerifier() {
  return base64urlEncode(crypto.randomBytes(32));
}

function generateCodeChallenge(verifier) {
  return base64urlEncode(crypto.createHash('sha256').update(verifier).digest());
}

function verifyPKCE(verifier, challenge, method = 'S256') {
  if (method === 'S256') return generateCodeChallenge(verifier) === challenge;
  if (method === 'plain') return verifier === challenge;
  throw new Error(`Unknown PKCE method: ${method}`);
}

// ─── at_hash ─────────────────────────────────────────────────────────────────
// OIDC Core §3.3.2.11 — Access Token hash in ID Token
// at_hash = BASE64URL(left half of SHA256(access_token_ascii))
function computeAtHash(accessToken) {
  const hash = crypto.createHash('sha256').update(accessToken, 'ascii').digest();
  return base64urlEncode(hash.slice(0, 16));
}

// ─── Token / State generation ────────────────────────────────────────────────
function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function randomId() {
  return crypto.randomUUID();
}

// ─── JWK export ──────────────────────────────────────────────────────────────
// Export RSA public key in JWK format for JWKS endpoint
function publicKeyToJWK(publicKeyPem, kid = 'key-1') {
  const key = crypto.createPublicKey(publicKeyPem);
  const jwk = key.export({ format: 'jwk' });
  return { ...jwk, use: 'sig', alg: 'RS256', kid };
}

module.exports = {
  base64urlEncode, base64urlDecode,
  generateKeyPair,
  signJWT, verifyJWT, decodeJWT,
  generateCodeVerifier, generateCodeChallenge, verifyPKCE,
  computeAtHash,
  randomToken, randomId,
  publicKeyToJWK,
};
