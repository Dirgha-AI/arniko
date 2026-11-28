import express from 'express';
import mysql from 'mysql2/promise';

const app = express();

app.post('/users/lookup', async (req, res) => {
  const connection = await mysql.createConnection(process.env.DATABASE_URL!);
  // The statement is fixed and the value travels as a bound parameter, so a
  // quote in the email is data rather than syntax.
  const [rows] = await connection.execute('SELECT id, email, role FROM users WHERE email = ?', [req.body.email]);
  await connection.end();
  res.send(rows);
});

export default app;
