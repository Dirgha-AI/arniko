import express from 'express';
import fetch from 'node-fetch';

const app = express();
const URLS: Record<string, string> = {
  status: 'https://api.example.com/status',
  health: 'https://api.example.com/health',
};
app.get('/proxy', async (req, res) => {
  const key = req.query.name;
  const target = key === 'health' ? URLS.health : URLS.status;
  const response = await fetch(target);
  res.send(await response.text());
});
