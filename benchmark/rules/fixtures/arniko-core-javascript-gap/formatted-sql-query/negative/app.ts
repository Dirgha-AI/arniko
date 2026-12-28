import express from 'express';

const app = express();

app.get('/count', async (req, res) => {
  console.log(`count asked for by ${req.query.by}`);
  const rows = await db.query('SELECT count(*) FROM sessions');
  res.json(rows);
});
