import { unserialize } from 'node-serialize';
import express from 'express';

const app = express();

app.post('/session', (req, res) => {
  const state = unserialize(req.body.state as string);
  res.json(state);
});
