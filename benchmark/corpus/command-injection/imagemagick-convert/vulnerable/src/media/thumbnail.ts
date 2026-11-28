import express from 'express';
import { exec } from 'node:child_process';

const app = express();

app.post('/thumbnail', (req, res) => {
  const name = req.body.filename;
  const output = `/tmp/thumbs/${Date.now()}.png`;
  exec(`convert ${name} -resize 100x100 ${output}`, (error) => {
    if (error) res.status(500).send('conversion failed');
    else res.send({ output });
  });
});

export default app;
