import express from 'express';

const app = express();

app.get('/user', async (req, res) => {
  const name = req.query.name as string;
  const rows = await pool.query(`SELECT * FROM users WHERE name = '${name}'`);
  res.json(rows);
});
