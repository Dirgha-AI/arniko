import express from 'express';

const app = express();

// Vulnerable: a caller rotates x-dirgha-tenant to reset the daily budget.
app.post('/v1/budget', (req, res) => {
  const key = req.headers['x-dirgha-tenant'] as string;
  res.json(budgetStore.charge(key, 1));
});
