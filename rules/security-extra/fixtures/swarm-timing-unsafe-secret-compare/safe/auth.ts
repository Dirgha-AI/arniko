import crypto from 'node:crypto';
import express from 'express';

const app = express();

function same(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

// Safe: fixed-length buffers compared in constant time.
app.use('/admin', (req, res, next) => {
  const presented = req.headers.authorization ?? '';
  if (same(presented, config.adminToken)) return next();
  res.status(403).end();
});
