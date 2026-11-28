import express from 'express';
import { exec } from 'node:child_process';

const app = express();

app.post('/admin/import', (req, res) => {
  const repo = req.body.repo;
  exec(`git clone ${repo} /srv/imports/${Date.now()}`, (error, stdout) => {
    res.send({ ok: !error, output: stdout });
  });
});

export default app;
