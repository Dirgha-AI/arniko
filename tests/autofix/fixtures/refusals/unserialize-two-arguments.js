const serialize = require('node-serialize');

export function read(raw) {
  return serialize.unserialize(raw, () => 1);
}
