/*
 * The `source` field is auth-bearing, not provenance.
 *
 * It is tempting to reuse `source` to record which frontend a user registered
 * on -- it is already there, already per-user, and the name fits. It must not
 * be reused, because it feeds the token realm:
 *
 *   generateToken.js    realm = realmMap[user.source]
 *   middleware/token.js a token whose realm is not in the accepted list is
 *                       rejected
 *
 * A source value with no realm_map entry yields realm `undefined`, minting a
 * token reading `un=alice@undefined` which then fails its own realm check.
 * These tests pin that coupling so the temptation fails loudly.
 *
 * They also pin the library's configuration boundary: everything the
 * generator needs -- key, issuer, realm map, durations -- is injected, so the
 * tests need no config file and no nconf.
 */

var test = require('node:test')
var assert = require('node:assert')
var fs = require('fs')
var os = require('os')
var path = require('path')
var crypto = require('crypto')

var createTokenGenerator = require('../../generateToken')

/*
 * Generated here rather than checked in -- *.pem is gitignored, and a
 * committed private key is a bad habit even for tests.
 */
var keydir = fs.mkdtempSync(path.join(os.tmpdir(), 'bvbrcauth-test-keys-'))
var pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
})

var realmMap = {
  'patricbrc.org': 'patricbrc.org',
  viprbrc: 'bvbrc',
  bvbrc: 'bvbrc'
}
var durations = { user: 24, service: 744 }
var issuer = 'http://user.test.local:3002/public_key'

var generateToken = createTokenGenerator({
  signingKey: pair.privateKey,
  signingSubjectURL: issuer,
  realmMap: realmMap,
  durations: durations
})

function fieldOf (token, name) {
  var hit = token.split('|').filter(function (p) { return p.indexOf(name + '=') === 0 })[0]
  // Split on the FIRST '=' only. SigningSubject is a URL and may contain '='
  // in a query string; split('=')[1] truncates it.
  return hit ? hit.slice(name.length + 1) : undefined
}

test('a known source maps to a valid realm', function () {
  var token = generateToken({ id: 'alice', source: 'bvbrc', roles: [] }, 'user')
  assert.strictEqual(fieldOf(token, 'un'), 'alice@bvbrc')
})

test('an unmapped source produces un=<user>@undefined', function () {
  /*
   * The exact failure that reusing `source` for site provenance would cause.
   * It is not a thrown error -- it is a structurally valid token carrying a
   * garbage realm, which then fails validation in the middleware and presents
   * to the user as an unexplained login failure.
   */
  var token = generateToken({ id: 'alice', source: 'maage', roles: [] }, 'user')
  assert.strictEqual(fieldOf(token, 'un'), 'alice@undefined',
    'an unmapped source silently yields realm "undefined"')
})

test('the realm from an unmapped source is rejected by the middleware realm list', function () {
  var realms = Object.keys(realmMap).map(function (k) { return realmMap[k] })

  var good = generateToken({ id: 'alice', source: 'bvbrc', roles: [] }, 'user')
  var bad = generateToken({ id: 'alice', source: 'maage', roles: [] }, 'user')

  assert.ok(realms.indexOf(fieldOf(good, 'un').split('@')[1]) >= 0,
    'a mapped source passes the realm check')
  assert.ok(realms.indexOf(fieldOf(bad, 'un').split('@')[1]) < 0,
    'an unmapped source fails the realm check -- the account cannot log in')
})

test('token signature verifies against the public key', function () {
  // Guards the payload assembly: the signature covers the joined payload,
  // and sig is appended after.
  var token = generateToken({ id: 'alice', source: 'bvbrc', roles: ['admin'] }, 'user')
  var sig = fieldOf(token, 'sig')
  var payload = token.slice(0, token.length - ('|sig=' + sig).length)

  var verify = crypto.createVerify('RSA-SHA1')
  verify.update(payload)
  assert.ok(verify.verify(pair.publicKey, sig, 'hex'), 'signature must verify')
})

test('SigningSubject survives a value containing = (first-split parsing)', function () {
  /*
   * SigningSubject is a URL, and if it carries a query string,
   * split('=')[1] truncates it, breaking both the subject match and signature
   * verification.
   */
  var queryIssuer = 'http://user.test.local:3002/public_key?v=2'
  var gen = createTokenGenerator({
    signingKey: pair.privateKey,
    signingSubjectURL: queryIssuer,
    realmMap: realmMap,
    durations: durations
  })

  var token = gen({ id: 'alice', source: 'bvbrc', roles: [] }, 'user')
  assert.strictEqual(fieldOf(token, 'SigningSubject'), queryIssuer,
    'the full URL including its query string must round-trip')

  var naive = token.split('|').filter(function (p) {
    return p.indexOf('SigningSubject=') === 0
  })[0].split('=')[1]
  assert.notStrictEqual(naive, queryIssuer,
    'demonstrates why split("=")[1] is wrong -- it truncates at the query string')
})

test('expiry uses the injected duration for the requested scope', function () {
  var before = Math.floor(Date.now() / 1000)
  var userToken = generateToken({ id: 'alice', source: 'bvbrc', roles: [] }, 'user')
  var serviceToken = generateToken({ id: 'alice', source: 'bvbrc', roles: [] }, 'service')
  var after = Math.floor(Date.now() / 1000)

  var userExp = Number(fieldOf(userToken, 'expiry'))
  var serviceExp = Number(fieldOf(serviceToken, 'expiry'))

  assert.ok(userExp >= before + 24 * 3600 && userExp <= after + 24 * 3600,
    'user token expires 24h out')
  assert.ok(serviceExp >= before + 744 * 3600 && serviceExp <= after + 744 * 3600,
    'service token expires 744h out')
})

test('an unknown scope throws rather than minting a token', function () {
  assert.throws(function () {
    generateToken({ id: 'alice', source: 'bvbrc', roles: [] }, 'bogus')
  }, /No Token Duration defined for this scope: bogus/)
})

test('the generator fails at construction on a missing or malformed key', function () {
  assert.throws(function () {
    createTokenGenerator({ signingSubjectURL: issuer, realmMap: realmMap, durations: durations })
  }, /requires a signingKey/)

  assert.throws(function () {
    createTokenGenerator({
      signingKey: 'not a PEM key',
      signingSubjectURL: issuer,
      realmMap: realmMap,
      durations: durations
    })
  }, /could not parse signingKey/)
})

test.after(function () {
  fs.rmSync(keydir, { recursive: true, force: true })
})