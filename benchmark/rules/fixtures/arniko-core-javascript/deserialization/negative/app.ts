
import express from 'express';
import { exec } from 'node:child_process';
import fs from 'node:fs';
const app = express();

// node-serialize was removed: the cart is parsed as JSON, so no constructor runs.
app.get('/defaults', (req, res) => {
  console.log('defaults asked for by', req.query.by);
  res.json(JSON.parse(fs.readFileSync('/srv/defaults/cart.json', 'utf8')));
});
