import express from 'express';

const app = express();

app.post('/session', (req, res) => {
  const state = JSON.parse(req.body.state as string);
  res.json(state);
});
