/*
 * BV-BRC bearer-token operations.
 *
 * This module deliberately has no configuration of its own: it reads no config
 * file and no environment beyond what userAgent.js needs for its version
 * string. Callers pass in everything an operation needs, so the same code
 * serves the user service (which mints and validates) and the API (which only
 * validates) without either host's config leaking into the library.
 */

var validateToken = require('./validateToken')
var createTokenGenerator = require('./generateToken')
var createTokenMiddleware = require('./middleware/token')

module.exports = {
  validateToken: validateToken,
  createTokenGenerator: createTokenGenerator,
  createTokenMiddleware: createTokenMiddleware
}