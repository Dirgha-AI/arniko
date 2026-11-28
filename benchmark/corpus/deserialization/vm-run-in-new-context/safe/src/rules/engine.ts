import express from 'express';

const app = express();

const COMPARATORS: Record<string, (left: unknown, right: unknown) => boolean> = {
  equals: (left, right) => left === right,
  contains: (left, right) => Array.isArray(left) && left.includes(right),
  above: (left, right) => typeof left === 'number' && typeof right === 'number' && left > right,
};

app.post('/rules/evaluate', (req, res) => {
  // The rule is a comparator name and an operand, not source: there is nothing
  // to interpret, so nothing to escape.
  const comparator = COMPARATORS[String(req.body.rule)];
  if (!comparator) {
    res.status(400).send({ error: 'unknown rule' });
    return;
  }
  res.send({ result: comparator(req.body.value, req.body.operand) });
});

export default app;
