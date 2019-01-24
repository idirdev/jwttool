/**
 * @file index.js
 * @description JWT encode, decode, and verify utilities using Node.js crypto.
 * @module jwttool
 * @author idirdev
 */

'use strict';

const crypto = require('crypto');

/**
 * Supported HMAC algorithms.
 * @type {Object.<string, string>}
 */
const ALGORITHMS = {
  HS256: 'sha256',
  HS384: 'sha384',
  HS512: 'sha512',
};

/**
 * Encodes a value to a Base64URL string.
 * @param {string|Buffer} data - The data to encode.
 * @returns {string} Base64URL-encoded string.
 */
function base64UrlEncode(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
  return buf.toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

/**
 * Decodes a Base64URL-encoded string to a UTF-8 string.
 * @param {string} str - The Base64URL string to decode.
 * @returns {string} Decoded UTF-8 string.
 */
function base64UrlDecode(str) {
  const padded = str + '='.repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

/**
 * Parses a duration string like "1h", "30m", "7d", "60s" into seconds.
 * @param {string} str - Duration string.
 * @returns {number} Number of seconds.
 * @throws {Error} If the format is invalid.
 */
function parseDuration(str) {
  if (typeof str === 'number') return str;
  const match = /^(\d+)(s|m|h|d|w)$/.exec(str);
  if (!match) throw new Error(`Invalid duration: ${str}`);
  const n = parseInt(match[1], 10);
  const units = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  return n * units[match[2]];
}

/**
 * Signs a JWT header+payload string with an HMAC algorithm.
 * @param {string} data - The "header.payload" string.
 * @param {string} secret - The signing secret.
 * @param {string} algorithm - HMAC digest algorithm (e.g. "sha256").
 * @returns {string} Base64URL-encoded HMAC signature.
 */
function sign(data, secret, algorithm) {
  return crypto.createHmac(algorithm, secret)
    .update(data)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

/**
 * Encodes a payload into a signed JWT string.
 * @param {Object} payload - The JWT payload claims.
 * @param {string} secret - The signing secret.
 * @param {Object} [opts={}] - Options.
 * @param {string} [opts.algorithm='HS256'] - Signing algorithm (HS256, HS384, HS512).
 * @param {string|number} [opts.expiresIn] - Expiration (e.g. "1h", 3600).
 * @param {string|number} [opts.notBefore] - Not-before (e.g. "5m", 300).
 * @param {string} [opts.issuer] - Issuer claim (iss).
 * @param {string} [opts.subject] - Subject claim (sub).
 * @param {string|string[]} [opts.audience] - Audience claim (aud).
 * @returns {string} Signed JWT token.
 * @throws {Error} If the algorithm is unsupported.
 */
function encode(payload, secret, opts = {}) {
  const alg = (opts.algorithm || 'HS256').toUpperCase();
  if (!ALGORITHMS[alg]) throw new Error(`Unsupported algorithm: ${alg}`);

  const header = { alg, typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);

  const claims = Object.assign({}, payload);
  if (!Object.prototype.hasOwnProperty.call(claims, 'iat')) {
    claims.iat = now;
  }
  if (opts.expiresIn !== undefined) claims.exp = now + parseDuration(opts.expiresIn);
  if (opts.notBefore !== undefined) claims.nbf = now + parseDuration(opts.notBefore);
  if (opts.issuer !== undefined) claims.iss = opts.issuer;
  if (opts.subject !== undefined) claims.sub = opts.subject;
  if (opts.audience !== undefined) claims.aud = opts.audience;

  const headerB64 = base64UrlEncode(JSON.stringify(header));
  const payloadB64 = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = sign(signingInput, secret, ALGORITHMS[alg]);

  return `${signingInput}.${signature}`;
}

/**
 * Decodes a JWT token without verifying the signature.
 * @param {string} token - The JWT token string.
 * @returns {{ header: Object, payload: Object }} Decoded header and payload.
 * @throws {Error} If the token format is invalid or JSON parsing fails.
 */
function decode(token) {
  if (typeof token !== 'string') throw new Error('Token must be a string');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT format: expected 3 parts');

  let header, payload;
  try {
    header = JSON.parse(base64UrlDecode(parts[0]));
  } catch {
    throw new Error('Invalid JWT: malformed header');
  }
  try {
    payload = JSON.parse(base64UrlDecode(parts[1]));
  } catch {
    throw new Error('Invalid JWT: malformed payload');
  }

  return { header, payload };
}

/**
 * Verifies a JWT token's signature and standard claims.
 * @param {string} token - The JWT token string.
 * @param {string} secret - The signing secret.
 * @param {Object} [opts={}] - Verification options.
 * @param {boolean} [opts.ignoreExpiration=false] - Skip expiration check.
 * @param {string} [opts.issuer] - Expected issuer (iss).
 * @param {string} [opts.subject] - Expected subject (sub).
 * @param {string|string[]} [opts.audience] - Expected audience (aud).
 * @returns {{ header: Object, payload: Object }} Verified decoded token.
 * @throws {Error} If signature is invalid or any claim check fails.
 */
function verify(token, secret, opts = {}) {
  const { header, payload } = decode(token);

  const alg = header.alg;
  if (!ALGORITHMS[alg]) throw new Error(`Unsupported algorithm: ${alg}`);

  const parts = token.split('.');
  const signingInput = `${parts[0]}.${parts[1]}`;
  const expectedSig = sign(signingInput, secret, ALGORITHMS[alg]);

  if (expectedSig !== parts[2]) throw new Error('Invalid signature');

  const now = Math.floor(Date.now() / 1000);

  if (!opts.ignoreExpiration && payload.exp !== undefined) {
    if (now >= payload.exp) throw new Error('Token has expired');
  }
  if (payload.nbf !== undefined && now < payload.nbf) {
    throw new Error('Token not yet valid (nbf)');
  }
  if (opts.issuer !== undefined && payload.iss !== opts.issuer) {
    throw new Error(`Invalid issuer: expected ${opts.issuer}, got ${payload.iss}`);
  }
  if (opts.subject !== undefined && payload.sub !== opts.subject) {
    throw new Error(`Invalid subject: expected ${opts.subject}, got ${payload.sub}`);
  }
  if (opts.audience !== undefined) {
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    const expected = Array.isArray(opts.audience) ? opts.audience : [opts.audience];
    if (!expected.some(a => aud.includes(a))) {
      throw new Error('Invalid audience');
    }
  }

  return { header, payload };
}

/**
 * Checks if a JWT token is expired (no signature verification).
 * @param {string} token - The JWT token string.
 * @returns {boolean} True if expired or has no exp claim.
 */
function isExpired(token) {
  try {
    const { payload } = decode(token);
    if (payload.exp === undefined) return false;
    return Math.floor(Date.now() / 1000) >= payload.exp;
  } catch {
    return true;
  }
}

/**
 * Returns the number of seconds remaining before the token expires.
 * @param {string} token - The JWT token string.
 * @returns {number} Remaining seconds, or 0 if expired, or Infinity if no exp.
 */
function getExpiresIn(token) {
  try {
    const { payload } = decode(token);
    if (payload.exp === undefined) return Infinity;
    const remaining = payload.exp - Math.floor(Date.now() / 1000);
    return remaining > 0 ? remaining : 0;
  } catch {
    return 0;
  }
}

module.exports = {
  ALGORITHMS,
  encode,
  decode,
  verify,
  isExpired,
  getExpiresIn,
  base64UrlEncode,
  base64UrlDecode,
};
