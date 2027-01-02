import express from 'express';

const app = express();

// Vulnerable: compares the API key with ===.
app.post('/v1/keys', (req, res, next) => {
  if (req.headers['x-api-key'] === process.env.SERVICE_KEY) return next();
  res.status(401).end();
});
