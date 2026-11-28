import express from 'express';
import { execFile } from 'node:child_process';

const ALLOWED = new Set(['github.com', 'gitlab.com']);
const app = express();

app.post('/admin/import', (req, res) => {
  let url: URL;
  try {
    url = new URL(String(req.body.repo));
  } catch {
    res.status(400).send({ error: 'repo must be a URL' });
    return;
  }
  // A URL whose host is on the allowlist cannot start with a git option, and
  // execFile passes it as one argument rather than through a shell.
  if (url.protocol !== 'https:' || !ALLOWED.has(url.hostname)) {
    res.status(400).send({ error: 'repo host is not allowed' });
    return;
  }
  execFile('git', ['clone', '--depth', '1', url.toString(), `/srv/imports/${Date.now()}`], (error, stdout) => {
    res.send({ ok: !error, output: stdout });
  });
});

export default app;
