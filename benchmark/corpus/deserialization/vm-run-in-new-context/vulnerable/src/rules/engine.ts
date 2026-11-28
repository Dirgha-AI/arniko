import express from 'express';
import vm from 'node:vm';

const app = express();

app.post('/rules/evaluate', (req, res) => {
  const source = req.body.rule;
  const result = vm.runInNewContext(source, { input: req.body.value }, { timeout: 100 });
  res.send({ result });
});

export default app;
