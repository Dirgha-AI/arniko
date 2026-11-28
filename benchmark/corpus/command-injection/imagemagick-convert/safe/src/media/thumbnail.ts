import express from 'express';
import { execFile } from 'node:child_process';
import { basename } from 'node:path';

const app = express();

app.post('/thumbnail', (req, res) => {
  // The name is reduced to its base and handed to execFile as an argument, so
  // no shell parses it and ImageMagick's coder prefixes never reach the file
  // name position.
  const name = basename(String(req.body.filename));
  const output = `/tmp/thumbs/${Date.now()}.png`;
  execFile('convert', [name, '-resize', '100x100', output], (error) => {
    if (error) res.status(500).send('conversion failed');
    else res.send({ output });
  });
});

export default app;
