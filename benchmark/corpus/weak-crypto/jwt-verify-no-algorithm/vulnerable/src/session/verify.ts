import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();

app.get('/session/me', (req, res) => {
  const claims = jwt.verify(String(req.headers.authorization ?? '').replace('Bearer ', ''), process.env.JWT_SECRET!);
  res.send({ user: (claims as { sub?: string }).sub });
});

export default app;
