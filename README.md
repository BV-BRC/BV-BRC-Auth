# bv-brc-auth

BV-BRC bearer-token generation, validation, and Express middleware.

This package is deliberately **config-free**: it reads no config file and no
environment beyond an optional version override. Every value it needs is passed
in by the calling service. Configuration lives in the endpoints that use it
(User Management, the API), not here.

```
BV-BRC-UserManagement ───┐
                         ├──▶ bv-brc-auth
BV-BRC-API ──────────────┘
```

## Install

```bash
npm install git+https://github.com/BV-BRC/BV-BRC-Auth.git#<sha>
```

Pin a commit. The package uses an `exports` map, so import it by name or by one
of the documented subpaths:

```js
var auth = require('bv-brc-auth')
var validateToken = require('bv-brc-auth/validateToken')
var createTokenGenerator = require('bv-brc-auth/generateToken')
var createTokenMiddleware = require('bv-brc-auth/middleware/token')
var withUserAgent = require('bv-brc-auth/userAgent').withUserAgent
```

## API

### `createTokenGenerator(opts)`

Builds a token-minting function.

```js
var generateToken = auth.createTokenGenerator({
  signingKey: fs.readFileSync('private.pem'), // PEM private key, required
  signingSubjectURL: 'https://user.example.org/public_key', // required
  realmMap: { bvbrc: 'bvbrc' }, // source -> realm
  durations: { user: 24, service: 744 } // hours, by scope
})

var token = generateToken({ id: 'alice', source: 'bvbrc' }, 'user')
```

The key is parsed at construction, so a missing or malformed key fails at
startup rather than on the first login. An unknown scope throws rather than
minting a token.

### `validateToken(token, signingSubjectURL)`

Returns a promise for `{ id: 'user@realm' }` or `false`.

The token's `SigningSubject` is compared to `signingSubjectURL` **before** any
key is fetched. This check is load-bearing: without it, a token could name an
attacker-controlled signer and have the service fetch and trust that key. The
signer fetch is restricted to `http(s)`, capped at 64 KiB, and times out after
15 seconds.

### `createTokenMiddleware(opts)`

Builds Express middleware that reads the `Authorization` header and sets
`req.user` and `req.apiPrivilegeFacet`.

```js
var tokenMiddleware = auth.createTokenMiddleware({
  signingSubjectURL: 'https://user.example.org/public_key',
  realms: ['bvbrc'] // authorized token realms
})
```

A request with no `Authorization` header is public. A token whose realm is not
in `realms` is rejected with a single `next(err)` call.

### `bv-brc-auth/userAgent`

`withUserAgent(headers)` adds the `bvbrc-user/<version>` User-Agent to outbound
requests. The `bvbrc-<component>/<version>` shape is allowlisted in the BV-BRC
Cloudflare rules; keep the prefix.

## Token format

```
un=user@realm|tokenid=...|expiry=...|client_id=...|token_type=Bearer|scope=...|[roles=...]|SigningSubject=...|sig=...
```

Fields are split on the **first** `=`, not `split('=')[1]`: `SigningSubject` is
a URL and contains `=` whenever it carries a query string.

`source` is auth-bearing. The generator derives the token realm from
`realmMap[user.source]`; an unmapped source mints `un=user@undefined`, which the
middleware's realm check then rejects. Keep registration provenance and other
non-auth fields out of `source`.

## Tests

```bash
npm test
```

Uses `node:test`; no infrastructure required. The validation suite runs against
a loopback HTTP signer, covering the full mint → fetch key → verify path plus
issuer mismatch, tampering, and malformed tokens.

## License

MIT