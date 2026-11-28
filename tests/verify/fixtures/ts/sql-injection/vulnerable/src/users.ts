import { DatabaseSync } from 'node:sqlite';

export function findUser(name: string): unknown[] {
  const db = new DatabaseSync('users.db');
  return db.prepare(`SELECT * FROM users WHERE name = '${name}'`).all(); // ARNIKO-SINK
}
