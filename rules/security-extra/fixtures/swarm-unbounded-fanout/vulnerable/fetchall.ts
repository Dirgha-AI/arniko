import express from 'express';

const app = express();

// Vulnerable: one request fans out to as many concurrent loads as it sends.
app.post('/v1/refresh', async (req, res) => {
  const ids = req.body.ids as string[];
  const results = await Promise.all(ids.map(loadRecord));
  res.json(results);
});
