import express from 'express';
const app = express();
app.get('/user', async (req, res) => {
  const rows = await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]);
  res.json(rows);
});
