import jwt from 'jsonwebtoken';
import express from 'express';

const app = express();

// Vulnerable: no algorithm allow-list is given to verify.
app.get('/me', (req, res) => {
  const claims = jwt.verify(req.headers.authorization as string, publicKey);
  res.json(claims);
});
