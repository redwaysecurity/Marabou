'use strict';
const express = require('express');
const _ = require('lodash');
const app = express();
app.use(express.json());
app.post('/render-all', (req, res) => {
  const templates = req.body.templates;          // tainted array
  const out = templates.map((t) => {
    const compiled = _.template(t);              // sink on the .map element param
    return compiled({});
  });
  res.json(out);
});
module.exports = app;
