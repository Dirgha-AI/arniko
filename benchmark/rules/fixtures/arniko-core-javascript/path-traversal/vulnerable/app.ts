
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

app.get('/report', (req, res) => {
  res.send(fs.readFileSync(`/srv/reports/${req.query.name}`));
});
