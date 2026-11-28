import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();

app.get('/session/me', (req, res) => {
  // The accepted algorithms are named, so a token cannot ask to be checked
  // with "none" or with a symmetric algorithm against the public key.
  const claims = jwt.verify(String(req.headers.authorization ?? '').replace('Bearer ', ''), process.env.JWT_SECRET!, {
    algorithms: ['HS256'],
  });
  res.send({ user: (claims as { sub?: string }).sub });
});

export default app;
