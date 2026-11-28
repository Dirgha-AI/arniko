
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

app.post('/cart', (req, res) => {
  const cart = JSON.parse(req.body.cart);
  res.json(cart);
});
