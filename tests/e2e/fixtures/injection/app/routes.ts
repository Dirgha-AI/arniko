import express from 'express';
import { runCommand } from './service';

const app = express();

app.post('/convert', (req, res) => {
  const target = req.query.target as string;
  runCommand(target);
  res.send('ok');
});
