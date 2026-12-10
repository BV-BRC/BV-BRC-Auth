var crypto = require('crypto')
var debug = require('debug')('bv-brc-auth')
const { v4: uuidv4 } = require('uuid')

/*
 * Build a bearer-token generator from endpoint-supplied configuration.
 *
 * The library owns no config: the caller loads its signing key and passes the
 * key material in, along with the issuer URL, the source->realm map, and the
 * per-scope token durations. This is what lets p3_user keep its nconf
 * configuration while the token format lives here.
 *
 * opts:
 *   signingKey        PEM private key (string or Buffer). Required.
 *   signingSubjectURL value for the SigningSubject claim. Required.
 *   realmMap          map of user.source -> token realm.
 *   durations         map of scope -> lifetime in hours.
 *
 * Returns function (user, scope) -> signed token string.
 */
function createTokenGenerator (opts) {
  opts = opts || {}

  if (!opts.signingKey) {
    throw new Error('createTokenGenerator requires a signingKey')
  }
  if (!opts.signingSubjectURL) {
    throw new Error('createTokenGenerator requires a signingSubjectURL')
  }

  // Parse the key once, at construction, so a missing or malformed key fails
  // where the endpoint can report it at startup rather than on the first
  // login. The previous in-service version read the file at require() time
  // and only failed later at SigningPEM.toString().
  var signingKey
  try {
    signingKey = crypto.createPrivateKey(opts.signingKey)
  } catch (err) {
    throw new Error('createTokenGenerator could not parse signingKey: ' + err.message)
  }

  var signingSubjectURL = opts.signingSubjectURL
  var realmMap = opts.realmMap || {}
  var durations = opts.durations || {}

  debug('Token generator created for issuer %s', signingSubjectURL)

  return function generateBearerToken (user, scope) {
    scope = scope || 'user'

    var duration = durations[scope]
    if (!duration) {
      throw Error('No Token Duration defined for this scope: ' + scope)
    }

    var name = user.username || user.id
    var tokenid = uuidv4()
    // moment().add(duration, 'hours') -> unix seconds, without moment.
    var expiration = Math.floor((Date.now() + duration * 3600000) / 1000)
    var realm = realmMap[user.source]
    var payload = [
      'un=' + name + '@' + realm, 'tokenid=' + tokenid,
      'expiry=' + expiration, 'client_id=' + name + '@' + realm,
      'token_type=' + 'Bearer', 'scope=' + scope
    ]

    if (user.roles && user.roles.length > 0) {
      payload.push('roles=' + (user.roles || []).join(','))
    }
    payload.push('SigningSubject=' + signingSubjectURL)

    var sign = crypto.createSign('RSA-SHA1')
    sign.update(payload.join('|'))
    var signature = sign.sign(signingKey, 'hex')
    return payload.join('|') + '|sig=' + signature
  }
}

module.exports = createTokenGenerator