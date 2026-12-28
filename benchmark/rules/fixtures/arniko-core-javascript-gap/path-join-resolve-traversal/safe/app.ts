import fs from 'node:fs';
import path from 'node:path';
import express from 'express';

const app = express();

app.get('/report', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/reports', path.basename(req.params.name))));
});
