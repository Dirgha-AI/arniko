import jwt from 'jsonwebtoken';
import express from 'express';

const app = express();

// Safe: the algorithm allow-list is pinned.
app.get('/me', (req, res) => {
  const claims = jwt.verify(req.headers.authorization as string, publicKey, { algorithms: ['RS256'] });
  res.json(claims);
});
