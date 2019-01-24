# jwttool

> **[EN]** Lightweight JWT utility to sign, decode, and verify HS256 tokens from the CLI or programmatically — no external dependencies, no bloat.
> **[FR]** Utilitaire JWT léger pour signer, décoder et vérifier des tokens HS256 depuis la CLI ou par programmation — aucune dépendance externe, aucun gonflement.

---

## Features / Fonctionnalités

**[EN]**
- Sign JWT tokens with any JSON payload and a shared secret
- Configurable expiry via `--exp` (in seconds) with automatic `exp` and `iat` claims
- Decode any JWT and display header + payload without verification
- Verify signature integrity and check expiration in one step
- `isExpired` helper for quick expiry checks without full verification
- Pure Node.js crypto — no jsonwebtoken, no jose, no dependencies
- HS256 algorithm (HMAC-SHA256)

**[FR]**
- Signer des tokens JWT avec n'importe quel payload JSON et un secret partagé
- Expiration configurable via `--exp` (en secondes) avec les claims `exp` et `iat` automatiques
- Décoder tout JWT et afficher header + payload sans vérification
- Vérifier l'intégrité de la signature et l'expiration en une seule étape
- Helper `isExpired` pour des vérifications d'expiration rapides sans vérification complète
- Crypto Node.js pur — aucune dépendance
- Algorithme HS256 (HMAC-SHA256)

---

## Installation

```bash
npm install -g @idirdev/jwttool
```

---

## CLI Usage / Utilisation CLI

```bash
# Sign a payload with a secret (expires in 1 hour by default)
# Signer un payload avec un secret (expire dans 1 heure par défaut)
jwttool sign '{"userId":42,"role":"admin"}' --secret mysecret

# Sign with custom expiry (15 minutes = 900 seconds)
# Signer avec expiration personnalisée (15 minutes = 900 secondes)
jwttool sign '{"userId":42}' --secret mysecret --exp 900

# Decode a token (no verification)
# Décoder un token (sans vérification)
jwttool decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...

# Verify a token signature and expiry
# Vérifier la signature et l'expiration d'un token
jwttool verify eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9... --secret mysecret
```

### Example Output / Exemple de sortie

```
$ jwttool sign '{"userId":42,"role":"admin"}' --secret mysecret
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjQyLCJyb2xlIjoiYWRtaW4iLCJleHAiOjE3MTA1MjgwMDAsImlhdCI6MTcxMDUyNDQwMH0.Xk3dQ9...

$ jwttool decode eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
Header: {
  "alg": "HS256",
  "typ": "JWT"
}
Payload: {
  "userId": 42,
  "role": "admin",
  "exp": 1710528000,
  "iat": 1710524400
}

$ jwttool verify eyJhbGci... --secret mysecret
Valid
{ "userId": 42, "role": "admin", "exp": 1710528000, "iat": 1710524400 }
```

---

## API (Programmatic) / API (Programmation)

```js
const { sign, decode, verify, isExpired, base64url, base64urlDecode } = require('@idirdev/jwttool');

// Sign a token — adds iat automatically, exp is optional
// Signer un token — ajoute iat automatiquement, exp est optionnel
const token = sign({ userId: 42, role: 'admin' }, 'mysecret', { exp: 3600 });
// => 'eyJhbGc...'

// Decode without verification (useful for inspection)
// Décoder sans vérification (utile pour l'inspection)
const { header, payload, signature } = decode(token);
// => { header: { alg: 'HS256', typ: 'JWT' }, payload: { userId: 42, ... }, signature: '...' }

// Verify signature + expiry
// Vérifier signature + expiration
const result = verify(token, 'mysecret');
// => { valid: true, payload: { userId: 42, role: 'admin', exp: ..., iat: ... } }

const badResult = verify(token, 'wrongsecret');
// => { valid: false, error: 'Invalid signature' }

// Quick expiry check
// Vérification rapide de l'expiration
isExpired(token); // => false (token still valid)

// Low-level base64url encoding/decoding
// Encodage/décodage base64url bas niveau
base64url('{"alg":"HS256"}');         // => 'eyJhbGciOiJIUzI1NiJ9'
base64urlDecode('eyJhbGciOiJIUzI1NiJ9'); // => '{"alg":"HS256"}'
```

---

## License

MIT © idirdev
