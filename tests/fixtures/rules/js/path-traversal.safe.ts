import { readFileSync } from 'fs';
import { basename, join } from 'path';
import express from 'express';

const app = express();

app.get('/report', (req, res) => {
  const name = basename(req.query.file as string);
  res.send(readFileSync(join('/srv/reports', name), 'utf8'));
});
