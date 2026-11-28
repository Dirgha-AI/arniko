import { exec } from 'child_process';
import express from 'express';

const app = express();

app.get('/ping', (req, res) => {
  const host = req.query.host as string;
  exec(`ping -c 1 ${host}`, (_error, stdout) => {
    res.send(stdout);
  });
});
