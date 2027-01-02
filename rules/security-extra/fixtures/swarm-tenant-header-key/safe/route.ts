import express from 'express';

const app = express();

// Safe: the tenant comes from the verified session; the header is ignored.
app.post('/v1/complete', (req, res) => {
  const tenant = req.session.tenantId as string;
  const charge = quotaStore.consume(tenant, 1);
  res.json({ tenant, charge });
});
