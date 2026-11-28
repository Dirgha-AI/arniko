
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

app.get('/count', async (req, res) => {
  console.log('count asked for by', req.query.by);
  const rows = await db.query('SELECT count(*) FROM sessions');
  res.json(rows);
});
