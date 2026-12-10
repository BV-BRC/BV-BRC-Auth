var when = require('promised-io/promise').when
var validateToken = require('../validateToken')

/*
 * Build the bearer-token middleware from endpoint-supplied configuration.
 *
 * opts:
 *   signingSubjectURL  the only issuer whose tokens this endpoint accepts.
 *   realms             array of realm strings accepted in a token's user id.
 *
 * Returns function (req, res, next).
 */
function createTokenMiddleware (opts) {
  opts = opts || {}

  if (!opts.signingSubjectURL) {
    throw new Error('createTokenMiddleware requires a signingSubjectURL')
  }

  var signingSubjectURL = opts.signingSubjectURL
  var realms = opts.realms || []

  return function (req, res, next) {
    if (req.headers && req.headers['authorization']) {
      when(validateToken(req.headers['authorization'], signingSubjectURL), function (valid) {
        // valid: either false or {id: 'username@patricbrc.org'}
        if (valid) {
          req.user = valid
          if (req.user.id) {
            var parts = req.user.id.split('@')
            if (realms.indexOf(parts[1]) < 0) {
              // Return: next(err) hands off to the error path, and falling
              // through would call next() a second time and continue routing
              // an unauthenticated request.
              return next(new Error('Token Failed Validation: Invalid Realm'))
            }
            req.user.id = req.user.id.replace('@' + parts[1], '')
          }
          if (req.user && req.user.roles && (req.user.roles.indexOf('admin') >= 0)) {
            req.apiPrivilegeFacet = 'admin'
          } else {
            req.apiPrivilegeFacet = 'user'
          }
          next()
        } else {
          next(new Error('Token Failed Validation'))
        }
      }, function (err) {
        next(err)
      })
    } else {
      req.apiPrivilegeFacet = 'public'
      next()
    }
  }
}

module.exports = createTokenMiddleware