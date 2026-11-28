
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

app.get('/convert', (req, res) => {
  exec(`convert ${req.query.name}`, (error, stdout) => res.send(stdout));
});
