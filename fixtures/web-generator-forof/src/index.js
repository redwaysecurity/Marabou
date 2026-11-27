'use strict';
const express = require('express');
const decodeUriComponent = require('decode-uri-component');
const app = express(); app.use(express.json());
function* eachToken(list) { for (const t of list) yield t; }  // generator passthrough
app.post('/decode', (req, res) => {
  const out = [];
  for (const tok of eachToken(req.body.tokens)) out.push(decodeUriComponent(tok)); // for-of over gen(userArr)
  res.json({ out });
});
module.exports = app;
