import { readFileSync } from 'fs';
import { basename, join } from 'path';
import express from 'express';

const app = express();

app.get('/report', (req, res) => {
  const name = req.params.name as string;
  res.send(readFileSync(join('/srv/reports', basename(name)), 'utf8'));
});
