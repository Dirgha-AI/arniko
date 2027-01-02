import express from 'express';

const app = express();

// Safe: the body is parsed as data and validated against a schema.
app.post('/v1/calc', (req, res) => {
  const payload = JSON.parse(req.body.payload as string);
  res.json({ value: schema.parse(payload) });
});
