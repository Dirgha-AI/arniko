export function read(body) {
  return require('node-serialize').unserialize(body.session);
}
