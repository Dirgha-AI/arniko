import express from 'express';
import https from 'node:https';
const app = express();
app.get('/user', async (req, res) => {
  const rows = await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]);
  res.json(rows);
});
export const client = new https.Agent({ rejectUnauthorized: true });
