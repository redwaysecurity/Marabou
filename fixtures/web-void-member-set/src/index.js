'use strict';
const express = require('express');
const _ = require('lodash');
const app = express();
app.use(express.text({ type: '*/*' }));
const store = {};
app.post('/patch', (req, res) => {
  const patch = JSON.parse(req.body);      // tainted object (JSON.parse bridge)
  _.set(store, patch.path, patch.value);   // VOID sink + member-expression arg
  res.json({ ok: true });
});
module.exports = app;
