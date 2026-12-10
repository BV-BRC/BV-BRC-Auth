# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`bv-brc-auth` is the BV-BRC bearer-token library: RSA-SHA1 token minting,
validation against a fetched signing key, and an Express middleware. It is
the single implementation of the token format for the BV-BRC services.

It is deliberately **configuration-free**. It reads no config file and no
environment (apart from the version string in `userAgent.js`). Every value an
operation needs is passed in by the caller:

- `p3_user` (repo `BV-BRC-UserManagement`) loads its nconf config and wires
  it in `auth.js`, then uses the library to mint and validate tokens.
- `BV-BRC-API` passes its `signingSubjectURL` to `validateToken`.

Do not add a config file, an nconf dependency, or a `require()` of a host's
config to this module. If a new value is needed, add it to the options of the
relevant factory and have the endpoints supply it.

## Commands

```bash
npm test          # node --test test/unit/*.test.js; no network, no mongo
npm audit         # expected 0 advisories
```

There is no build step and no linter configured. Node's built-in test runner
is used, so the test suite adds no dependencies.

## API

```js
var auth = require('bv-brc-auth')

// Verification: the only configuration is the authorized issuer.
auth.validateToken(token, signingSubjectURL)   // -> promise<false | {id, roles?}>

// Minting: the endpoint supplies key material and all token parameters.
var generateToken = auth.createTokenGenerator({
  signingKey,          // PEM string/Buffer, loaded by the endpoint
  signingSubjectURL,   // SigningSubject claim
  realmMap,            // user.source -> token realm
  durations            // { user: 24, service: 744 } hours
})
generateToken(user, scope)

// Middleware: the endpoint supplies the issuer and accepted realms.
var tokenMiddleware = auth.createTokenMiddleware({
  signingSubjectURL,
  realms               // e.g. Object.values(realm_map)
})
```

`createTokenGenerator` parses the key at construction, so a missing or
malformed key fails where the endpoint can report it at startup. It also
throws on a scope with no configured duration rather than minting a token
with `expiry=NaN`.

## Token format and invariants

Token payload is `|`-separated `key=value` pairs, signed RSA-SHA1 over the
joined payload, with `sig` appended last:

```
un=user@realm|tokenid=...|expiry=...|client_id=user@realm|token_type=Bearer|scope=user[|roles=...]|SigningSubject=...|sig=...
```

Three rules are load-bearing. Each has a test; do not weaken them.

1. **Parse each pair on its first `=`.** `SigningSubject` is a URL and
   contains `=` whenever it carries a query string. `split('=')[1]`
   truncates it, silently breaking both the subject match and signature
   verification (`validateToken.js`, `token-realm.test.js`).

2. **`SigningSubject` must equal the configured issuer, and a mismatch must
   reject before any key fetch.** `validateToken()` resolves `false` when
   `parsedToken.SigningSubject !== signingSubject` and returns without
   calling `getSigner`. This is what stops a token from naming an
   attacker-controlled signer: without the check, the service would fetch
   the attacker's public key and verify the forged token against it.
   `validate-token.test.js` asserts the refusal happens with no HTTP request.

   `getSigner` additionally rejects non-`http(s)` protocols, caps the
   response at 64 KiB, times out at 15s, and rejects non-JSON or
   `pubkey`-less responses.

3. **`source` is auth-bearing.** `realmMap[user.source]` becomes the realm in
   `un=user@realm`. A source with no `realmMap` entry mints
   `un=alice@undefined`, which then fails the middleware's realm check.
   Provenance (which frontend a user registered from) must stay out of
   `source` and out of this library.

### Middleware realm check

`createTokenMiddleware({realms})` rejects a token whose realm is not in
`realms`. The rejection `return`s after `next(err)`: falling through would
call `next()` a second time and continue routing a request that failed
authentication.

## Outbound User-Agent

`validateToken.js` fetches the signing key over Node's built-in
`http`/`https` (not the deprecated `request` package — do not add it back).
Every request sends `User-Agent: bvbrc-user/<version>` via `userAgent.js`;
Cloudflare fronts the BV-BRC hosts and challenges clients it does not
recognize. The `bvbrc-<component>/<version>` shape is allowlisted, so keep
the prefix. The component is hardcoded; only the version comes from
`package.json` (or `BVBRC_USER_VERSION`).

## Relationship to p3_user

This module was extracted from `p3_user`, which previously held the only
copy. p3_user now consumes it:

- `p3_user/auth.js` loads `signing_PEM` (resolved against p3_user's root,
  not `node_modules`), builds the generator and middleware from nconf
  values, and exports them.
- p3_user's `routes/register.js`, `routes/authenticate.js`, and `app.js`
  use `require('./auth')` / `require('../auth')`.
- Token-logic changes are made **here**, then consumed by bumping the
  pinned `bv-brc-auth` SHA in p3_user and BV-BRC-API.

## Dependencies

Three runtime dependencies, zero native addons, zero database drivers:

- `promised-io` — `Defer`/`when` in the validation and middleware paths.
  Replacing it with native Promises is a possible follow-up.
- `uuid` — `tokenid` in generated tokens.
- `debug` — construction tracing in the token generator.

`moment` was replaced with `Date` during extraction; `nconf` is absent by
design; `request` must never be added.
