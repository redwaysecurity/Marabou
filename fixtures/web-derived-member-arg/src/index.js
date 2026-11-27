'use strict';
const express = require('express');
const qs = require('qs');
const app = express();
app.use(express.json());
app.post('/search', (req, res) => {
  const { page, ...rest } = req.body;   // object-rest destructure (tainted binding `rest`)
  const filters = qs.parse(rest.filter); // sink arg is a property read off `rest`
  res.json({ page, keys: Object.keys(filters) });
});
module.exports = app;
