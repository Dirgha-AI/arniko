import express from 'express';
import fetch from 'node-fetch';

const app = express();
app.get('/status', async (req, res) => {
  const target = 'https://api.example.com/status';
  console.log('status asked for by', req.query.by);
  const response = await fetch(target);
  res.send(await response.text());
});
