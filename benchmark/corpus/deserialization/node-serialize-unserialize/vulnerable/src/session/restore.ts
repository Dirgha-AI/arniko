import express from 'express';
import serialize from 'node-serialize';

const app = express();

app.post('/session/restore', (req, res) => {
  const state = unserialize(req.body.state);
  res.send({ restored: state?.user ?? null });
});

function unserialize(payload: string): any {
  return serialize.unserialize(payload);
}

export default app;
