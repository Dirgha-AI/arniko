import fs from 'node:fs';
import path from 'node:path';
import express from 'express';

const app = express();

app.get('/summary', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/reports', 'summary.txt')));
});

app.get('/item', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/reports', String(Number(req.params.id)))));
});
