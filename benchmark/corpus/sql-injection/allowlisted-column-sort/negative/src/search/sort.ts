import express from 'express';
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

const COLUMNS = new Map<string, string>([
  ['name', 'name'],
  ['created', 'created_at'],
]);

app.get('/search', async (req, res) => {
  const column = COLUMNS.get(String(req.query.sort ?? 'name')) ?? 'name';
  const statement = `SELECT id, name FROM customers WHERE name ILIKE $1 ORDER BY ${column}`;
  const result = await pool.query(statement, [`%${req.query.q ?? ''}%`]);
  res.send(result.rows);
});

export default app;
