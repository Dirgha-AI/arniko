import express from 'express';
import knex from 'knex';

const db = knex({ client: 'pg', connection: process.env.DATABASE_URL });
const app = express();

app.get('/reports/summary', async (req, res) => {
  // A knex builder binds the value, so the filter cannot become syntax.
  const rows = await db('orders').select('status').count('* as count').where('status', req.query.status).groupBy('status');
  res.send(rows);
});

export default app;
