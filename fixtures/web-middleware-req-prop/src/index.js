'use strict';
const express = require('express');
const { parse } = require('shell-quote');
const app = express();
app.use(express.text({ type: '*/*' }));
app.use((req, _res, next) => { req.command = req.body; next(); }); // middleware enriches req
app.post('/exec', (req, res) => {
  const command = req.command;      // reads the middleware-set property
  const tokens = parse(command);    // sink
  res.json(tokens);
});
module.exports = app;
