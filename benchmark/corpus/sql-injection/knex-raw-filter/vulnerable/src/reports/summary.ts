import express from 'express';
import knex from 'knex';

const db = knex({ client: 'pg', connection: process.env.DATABASE_URL });
const app = express();

app.get('/reports/summary', async (req, res) => {
  const status = req.query.status;
  const rows = await db.raw(`SELECT status, count(*) FROM orders WHERE status = '${status}' GROUP BY status`);
  res.send(rows.rows);
});

export default app;
