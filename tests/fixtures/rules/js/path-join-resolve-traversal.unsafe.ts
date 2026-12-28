import { readFileSync } from 'fs';
import { join } from 'path';
import express from 'express';

const app = express();

app.get('/report', (req, res) => {
  const name = req.params.name as string;
  res.send(readFileSync(join('/srv/reports', name), 'utf8'));
});
