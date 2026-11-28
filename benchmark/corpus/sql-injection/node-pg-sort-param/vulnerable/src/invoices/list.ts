import express from 'express';
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

app.get('/invoices', async (req, res) => {
  const sort = req.query.sort;
  const direction = req.query.direction === 'asc' ? 'asc' : 'desc';
  const query = `SELECT id, total, issued_at FROM invoices ORDER BY ${sort} ${direction} LIMIT 100`;
  const result = await pool.query(query);
  res.send(result.rows);
});

export default app;
