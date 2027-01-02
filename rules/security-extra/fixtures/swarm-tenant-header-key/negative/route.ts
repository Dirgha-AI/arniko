import express from 'express';

const app = express();

// Negative: headers are listed for a log line; no tenant or quota uses them.
app.post('/v1/echo', (req, res) => {
  logger.debug({ headerNames: Object.keys(req.headers) });
  res.status(204).end();
});
