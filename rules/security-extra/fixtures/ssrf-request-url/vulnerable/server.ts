import express from 'express';
import fetch from 'node-fetch';

const app = express();
app.get('/proxy', async (req, res) => {
  const target = req.query.url;
  const response = await fetch(target);
  res.send(await response.text());
});
