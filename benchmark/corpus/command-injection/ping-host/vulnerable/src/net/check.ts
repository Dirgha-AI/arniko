import express from 'express';
import { exec } from 'node:child_process';

const app = express();

app.get('/check', (req, res) => {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (error, stdout) => {
    res.send({ reachable: !error, output: stdout });
  });
});

export default app;
