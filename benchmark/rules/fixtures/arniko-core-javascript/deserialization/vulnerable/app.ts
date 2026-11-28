
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

import unserialize from 'node-serialize';

app.post('/cart', (req, res) => {
  const cart = unserialize.unserialize(req.body.cart);
  res.json(cart);
});
