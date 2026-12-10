/*
 * End-to-end validation against a local signer endpoint.
 *
 * p3_user's suite deliberately stopped short of validateToken.js because it
 * makes a real HTTP fetch; the manual harness in p3_user's CLAUDE.md was the
 * only thing that exercised it. Here the signer is a loopback HTTP server, so
 * the library can pin the whole path: mint -> fetch key -> verify signature,
 * plus the two refusals that matter.
 */

var test = require('node:test')
var assert = require('node:assert')
var http = require('http')
var crypto = require('crypto')
var when = require('promised-io/promise').when

var validateToken = require('../../validateToken')
var createTokenGenerator = require('../../generateToken')

var pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
})

var realmMap = { bvbrc: 'bvbrc' }
var durations = { user: 24, service: 744 }
var requests = []
var server
var issuer

function validate (token, signingSubject) {
  return new Promise(function (resolve, reject) {
    when(validateToken(token, signingSubject), resolve, reject)
  })
}

function mint (subject) {
  return createTokenGenerator({
    signingKey: pair.privateKey,
    signingSubjectURL: subject,
    realmMap: realmMap,
    durations: durations
  })({ id: 'alice', source: 'bvbrc', roles: ['admin'] }, 'user')
}

test.before(async function () {
  await new Promise(function (resolve) {
    server = http.createServer(function (req, res) {
      requests.push(req.url)
      res.setHeader('Content-Type', 'application/json')
      res.end(JSON.stringify({ pubkey: pair.publicKey }))
    })
    server.listen(0, '127.0.0.1', resolve)
  })
  issuer = 'http://127.0.0.1:' + server.address().port + '/public_key'
})

test.after(async function () {
  await new Promise(function (resolve) { server.close(resolve) })
})

test('a freshly minted token validates against the signer key', async function () {
  var user = await validate(mint(issuer), issuer)
  assert.deepStrictEqual(user, { id: 'alice@bvbrc' })
})

test('a token naming a different issuer is refused without fetching its key', async function () {
  /*
   * The SigningSubject check is load-bearing: without it, a token could name
   * an attacker-controlled signer and have this service fetch and trust that
   * key. The refusal must happen before any network request.
   */
  var before = requests.length
  var token = mint('http://attacker.invalid/public_key')
  var result = await validate(token, issuer)
  assert.strictEqual(result, false)
  assert.strictEqual(requests.length, before, 'no signer fetch for a mismatched issuer')
})

test('a tampered payload fails signature verification', async function () {
  var token = mint(issuer)
  var tampered = token.replace('un=alice@bvbrc', 'un=admin@bvbrc')
  assert.notStrictEqual(tampered, token, 'the substitution must change the token')
  var result = await validate(tampered, issuer)
  assert.strictEqual(result, false)
})

test('a malformed token is refused', async function () {
  var result = await validate('not-a-token', issuer)
  assert.strictEqual(result, false)
})