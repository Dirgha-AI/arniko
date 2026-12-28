import express from 'express';

const app = express();

app.get('/user', async (req, res) => {
  const id = req.query.id as string;
  const rows = await pool.query('SELECT * FROM users WHERE id = ?', [id]);
  res.json(rows);
});
