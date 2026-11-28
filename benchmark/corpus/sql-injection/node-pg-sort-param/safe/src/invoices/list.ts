import express from 'express';
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

// The only columns a caller can sort by, named rather than interpolated.
const SORTABLE = new Map<string, string>([
  ['total', 'total'],
  ['issued_at', 'issued_at'],
  ['id', 'id'],
]);

app.get('/invoices', async (req, res) => {
  const column = SORTABLE.get(String(req.query.sort ?? 'issued_at')) ?? 'issued_at';
  const direction = req.query.direction === 'asc' ? 'ASC' : 'DESC';
  const result = await pool.query(`SELECT id, total, issued_at FROM invoices ORDER BY ${column} ${direction} LIMIT 100`);
  res.send(result.rows);
});

export default app;
