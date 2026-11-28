const client = require('some-cache-client');

export function read(db, blob) {
  client.touch(db);
  return db.unserialize(blob);
}
