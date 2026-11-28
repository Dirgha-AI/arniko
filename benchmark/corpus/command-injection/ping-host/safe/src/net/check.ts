import express from 'express';
import { execFile } from 'node:child_process';

const HOST_PATTERN = /^[a-z0-9.-]{1,253}$/i;
const app = express();

app.get('/check', (req, res) => {
  const host = String(req.query.host ?? '');
  // The argument vector is fixed and the host is validated before it is one of
  // its entries, so there is no shell to inject into.
  if (!HOST_PATTERN.test(host)) {
    res.status(400).send({ error: 'host must be a hostname' });
    return;
  }
  execFile('ping', ['-c', '1', host], (error, stdout) => {
    res.send({ reachable: !error, output: stdout });
  });
});

export default app;
