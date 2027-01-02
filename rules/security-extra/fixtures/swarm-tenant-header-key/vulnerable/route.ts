import express from 'express';

const app = express();

// Vulnerable: the quota key is whatever the caller puts in the header.
app.post('/v1/complete', (req, res) => {
  const tenant = req.headers['x-tenant'] as string;
  const charge = quotaStore.consume(tenant, 1);
  res.json({ tenant, charge });
});
