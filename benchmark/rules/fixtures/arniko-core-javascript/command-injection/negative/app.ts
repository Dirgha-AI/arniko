
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

app.get('/version', (req, res) => {
  console.log('version asked for by', req.query.by);
  exec('/usr/bin/convert --version', (error, stdout) => res.send(stdout));
});
