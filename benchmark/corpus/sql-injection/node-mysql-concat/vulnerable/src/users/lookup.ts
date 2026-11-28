import express from 'express';
import mysql from 'mysql2/promise';

const app = express();

app.post('/users/lookup', async (req, res) => {
  const connection = await mysql.createConnection(process.env.DATABASE_URL!);
  const email = req.body.email;
  const [rows] = await connection.query(`SELECT id, email, role FROM users WHERE email = '${email}'`);
  await connection.end();
  res.send(rows);
});

export default app;
