import express from 'express';

const app = express();

// Vulnerable: the same fan-out through Promise.allSettled.
app.post('/v1/check', async (req, res) => {
  const targets = req.body.targets as string[];
  const results = await Promise.allSettled(targets.map(probe));
  res.json(results);
});
