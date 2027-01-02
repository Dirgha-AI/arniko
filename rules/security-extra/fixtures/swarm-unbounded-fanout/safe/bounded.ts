import express from 'express';

const app = express();

// Safe: the array is bounded before the fan-out.
app.post('/v1/refresh', async (req, res) => {
  const ids: string[] = req.body.ids;
  const bounded = ids.slice(0, 20);
  const results = await Promise.all(bounded.map(loadRecord));
  res.json(results);
});
