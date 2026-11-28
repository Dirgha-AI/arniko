import express from 'express';

const app = express();

app.post('/session/restore', (req, res) => {
  // JSON.parse cannot construct a function, and the shape is checked before
  // anything reads it, so a payload is data whatever it claims to be.
  let state: unknown;
  try {
    state = JSON.parse(String(req.body.state ?? '{}'));
  } catch {
    res.status(400).send({ error: 'state must be JSON' });
    return;
  }
  const user = typeof state === 'object' && state !== null && 'user' in state ? (state as { user: unknown }).user : null;
  res.send({ restored: typeof user === 'string' ? user : null });
});

export default app;
