import express from 'express';

const app = express();

// Vulnerable: request body is executed as JavaScript.
app.post('/v1/calc', (req, res) => {
  const expression = req.body.expression as string;
  res.json({ value: eval(expression) });
});
