import jwt from 'jsonwebtoken';
import express from 'express';

const app = express();

// Vulnerable: expiry checking is turned off.
app.get('/session', (req, res) => {
  const claims = jwt.verify(req.headers.authorization as string, publicKey, { ignoreExpiration: true });
  res.json(claims);
});
