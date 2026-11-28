
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

app.get('/summary', (req, res) => {
  console.log('summary asked for by', req.query.by);
  res.send(fs.readFileSync('/srv/reports/summary.txt'));
});
