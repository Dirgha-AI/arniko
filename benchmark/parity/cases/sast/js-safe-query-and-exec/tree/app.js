import { execFile } from 'node:child_process';
import { db } from './db.js';

export function lookup(req, res) {
  const id = req.query.id;
  db.query('SELECT id, name FROM users WHERE id = $1', [id]);
  execFile('ping', ['-c', '1', '127.0.0.1'], (error, stdout) => {
    res.type('text/plain').send(stdout);
  });
}
