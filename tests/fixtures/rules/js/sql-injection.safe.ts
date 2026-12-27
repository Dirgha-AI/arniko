import express from 'express';

const app = express();
const rateLimitMap = new Map<string, number>();

app.get('/user', async (req, res) => {
  const name = req.query.name as string;
  const rows = await pool.query('SELECT * FROM users WHERE name = $1', [name]);
  res.json(rows);
});

app.get('/rate', async (req, res) => {
  const ip = req.query.ip as string;
  const entry = rateLimitMap.get(ip);
  const all = await Promise.all([req.query.a, req.query.b]);
  res.json({ entry, all });
});
