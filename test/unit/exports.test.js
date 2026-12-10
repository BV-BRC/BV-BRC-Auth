/*
 * The package's public surface. These are cheap guards against a factory
 * being defined but not exported -- a mistake the behavioral tests cannot
 * catch if they only exercise the other entry points.
 */

var test = require('node:test')
var assert = require('node:assert')

// Self-reference through package.json's exports map, the same path consumers
// use. A relative require('../../index') would bypass the map entirely.
var auth = require('bv-brc-auth')

test('index exports all three entry points as functions', function () {
  assert.strictEqual(typeof auth.validateToken, 'function')
  assert.strictEqual(typeof auth.createTokenGenerator, 'function')
  assert.strictEqual(typeof auth.createTokenMiddleware, 'function')
})

test('documented subpath exports resolve to their entry points', function () {
  assert.strictEqual(typeof require('bv-brc-auth/validateToken'), 'function')
  assert.strictEqual(typeof require('bv-brc-auth/generateToken'), 'function')
  assert.strictEqual(typeof require('bv-brc-auth/middleware/token'), 'function')
})

test('createTokenMiddleware requires a signingSubjectURL', function () {
  assert.throws(function () {
    auth.createTokenMiddleware({ realms: [] })
  }, /requires a signingSubjectURL/)
})

test('createTokenMiddleware returns a middleware function', function () {
  var mw = auth.createTokenMiddleware({
    signingSubjectURL: 'http://user.test.local/public_key',
    realms: ['bvbrc']
  })
  assert.strictEqual(typeof mw, 'function')
})

test('a request with no Authorization header is public', function (t, done) {
  var mw = auth.createTokenMiddleware({
    signingSubjectURL: 'http://user.test.local/public_key',
    realms: ['bvbrc']
  })
  var req = { headers: {} }
  mw(req, {}, function (err) {
    assert.ifError(err)
    assert.strictEqual(req.apiPrivilegeFacet, 'public')
    done()
  })
})