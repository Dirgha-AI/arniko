const express = require('express');
const app = express();
const db = { query: (sql) => sql };
const STATEMENTS = { open: 'SELECT * FROM orders WHERE state = 1', closed: 'SELECT * FROM orders WHERE state = 0' };

function fetchOrders(req, res) {
  const kind = req.query.state;
  return db.query(STATEMENTS[kind]);
}

app.get('/orders', (req, res) => {
  res.json(fetchOrders(req, res));
});
