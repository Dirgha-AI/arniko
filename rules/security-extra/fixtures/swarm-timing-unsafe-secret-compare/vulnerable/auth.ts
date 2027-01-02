import express from 'express';

const app = express();

// Vulnerable: early-exit comparison leaks the key prefix through timing.
app.use('/admin', (req, res, next) => {
  if (req.headers.authorization === config.adminToken) return next();
  res.status(403).end();
});
