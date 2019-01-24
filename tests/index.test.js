/**
 * @file test.js
 * @description Tests for jwttool — encode, decode, verify, expiry utilities.
 * @author idirdev
 */

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { encode, decode, verify, isExpired, getExpiresIn, base64UrlEncode, base64UrlDecode, ALGORITHMS } = require('../src/index.js');

describe('base64Url helpers', () => {
  it('encodes and decodes a round-trip', () => {
    const input = 'hello world!';
    assert.equal(base64UrlDecode(base64UrlEncode(input)), input);
  });

  it('produces URL-safe characters (no +, /, =)', () => {
    const encoded = base64UrlEncode('any arbitrary string 12345 !@#');
    assert.doesNotMatch(encoded, /[+/=]/);
  });
});

describe('encode', () => {
  it('returns a three-part dot-separated string', () => {
    const token = encode({ sub: '1' }, 'secret');
    assert.equal(token.split('.').length, 3);
  });

  it('injects iat claim automatically', () => {
    const token = encode({ sub: '1' }, 'secret');
    const { payload } = decode(token);
    assert.ok(typeof payload.iat === 'number');
  });

  it('sets exp from expiresIn option', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: '1h' });
    const { payload } = decode(token);
    assert.ok(payload.exp > payload.iat);
    assert.ok(payload.exp - payload.iat <= 3600);
  });

  it('throws on unsupported algorithm', () => {
    assert.throws(() => encode({}, 'secret', { algorithm: 'RS256' }), /Unsupported algorithm/);
  });
});

describe('decode', () => {
  it('decodes without verification', () => {
    const token = encode({ sub: 'abc', role: 'admin' }, 'anySecret');
    const { header, payload } = decode(token);
    assert.equal(header.typ, 'JWT');
    assert.equal(payload.sub, 'abc');
    assert.equal(payload.role, 'admin');
  });

  it('throws on invalid token format', () => {
    assert.throws(() => decode('not.a.valid'), /malformed/);
    assert.throws(() => decode('only.two'), /3 parts/);
  });
});

describe('verify', () => {
  it('verifies correct secret successfully', () => {
    const token = encode({ sub: '42' }, 'mySecret');
    const { payload } = verify(token, 'mySecret');
    assert.equal(payload.sub, '42');
  });

  it('throws on wrong secret', () => {
    const token = encode({ sub: '42' }, 'correctSecret');
    assert.throws(() => verify(token, 'wrongSecret'), /Invalid signature/);
  });

  it('throws on expired token', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: -1 });
    assert.throws(() => verify(token, 'secret'), /expired/);
  });

  it('ignoreExpiration bypasses exp check', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: -1 });
    const { payload } = verify(token, 'secret', { ignoreExpiration: true });
    assert.equal(payload.sub, '1');
  });

  it('verifies issuer claim', () => {
    const token = encode({}, 'secret', { issuer: 'myapp' });
    assert.throws(() => verify(token, 'secret', { issuer: 'other' }), /issuer/);
    assert.doesNotThrow(() => verify(token, 'secret', { issuer: 'myapp' }));
  });
});

describe('algorithms', () => {
  for (const alg of ['HS256', 'HS384', 'HS512']) {
    it(`encodes and verifies with ${alg}`, () => {
      const token = encode({ user: 'test' }, 'sharedSecret', { algorithm: alg });
      const { header, payload } = verify(token, 'sharedSecret');
      assert.equal(header.alg, alg);
      assert.equal(payload.user, 'test');
    });
  }

  it('ALGORITHMS map contains HS256, HS384, HS512', () => {
    assert.ok('HS256' in ALGORITHMS);
    assert.ok('HS384' in ALGORITHMS);
    assert.ok('HS512' in ALGORITHMS);
  });
});

describe('isExpired / getExpiresIn', () => {
  it('isExpired returns false for valid token', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: '1h' });
    assert.equal(isExpired(token), false);
  });

  it('isExpired returns true for expired token', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: -1 });
    assert.equal(isExpired(token), true);
  });

  it('isExpired returns false for token without exp', () => {
    const token = encode({ sub: '1' }, 'secret');
    assert.equal(isExpired(token), false);
  });

  it('getExpiresIn returns Infinity for token without exp', () => {
    const token = encode({ sub: '1' }, 'secret');
    assert.equal(getExpiresIn(token), Infinity);
  });

  it('getExpiresIn returns 0 for expired token', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: -1 });
    assert.equal(getExpiresIn(token), 0);
  });

  it('getExpiresIn returns positive number for valid token', () => {
    const token = encode({ sub: '1' }, 'secret', { expiresIn: '1h' });
    const remaining = getExpiresIn(token);
    assert.ok(remaining > 0 && remaining <= 3600);
  });
});
