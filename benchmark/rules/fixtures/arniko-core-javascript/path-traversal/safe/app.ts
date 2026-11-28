
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

import path from 'node:path';

app.get('/report', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/reports', path.basename(String(req.query.name)))));
});
