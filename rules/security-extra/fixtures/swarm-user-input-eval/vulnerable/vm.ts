import express from 'express';
import vm from 'node:vm';

const app = express();

// Vulnerable: the uploaded script runs in a new context.
app.post('/v1/run', (req, res) => {
  const script = req.body.script as string;
  res.json({ value: vm.runInNewContext(script, {}) });
});
