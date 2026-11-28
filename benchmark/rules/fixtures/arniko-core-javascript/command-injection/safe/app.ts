
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

const ALLOWED = new Set(['identify', 'thumbnail']);

app.get('/convert', (req, res) => {
  const name = String(req.query.name);
  if (!ALLOWED.has(name)) return res.status(400).send('unknown tool');
  execFile('convert', [name === 'identify' ? 'identify' : 'thumbnail'], (error, stdout) => res.send(stdout));
});
