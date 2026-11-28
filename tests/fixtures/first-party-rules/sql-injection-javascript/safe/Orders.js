const express = require('express');
const app = express();
const db = { query: (sql, params) => sql };

function fetchOrders(req, res) {
  const seat = req.query.seat;
  return db.query('SELECT * FROM orders WHERE seat = ?', [seat]);
}

app.get('/orders', (req, res) => {
  res.json(fetchOrders(req, res));
});
