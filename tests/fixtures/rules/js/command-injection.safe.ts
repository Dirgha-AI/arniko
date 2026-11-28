import { execFile } from 'child_process';
import express from 'express';

const app = express();

app.get('/ping', (req, res) => {
  const host = String(req.query.host ?? '');
  if (!/^[a-z0-9.-]+$/.test(host)) {
    res.status(400).send('bad host');
    return;
  }
  execFile('ping', ['-c', '1', host], (_error, stdout) => {
    res.send(stdout);
  });
});
