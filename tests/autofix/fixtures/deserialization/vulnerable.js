const serialize = require('node-serialize');

export function readSession(body) {
  return serialize.unserialize(body.session);
}
