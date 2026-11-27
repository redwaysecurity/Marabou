'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.json());
app.post('/render', (req, res) => {
  const tpl = req.body.tpl;
  res.json({ out: _.template(tpl)({}) });   // curried invoke on a request binding
});
module.exports = app;
