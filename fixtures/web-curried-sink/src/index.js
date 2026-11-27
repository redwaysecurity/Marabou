'use strict';
const express = require('express');
const decodeUriComponent = require('decode-uri-component');
const app = express();
app.use(express.text({ type: '*/*' }));
// Curried sink: the request value is passed INLINE into a factory that returns a
// closure which uses it in the vulnerable call, invoked later.
const dec = (encoded) => () => decodeUriComponent(encoded);
app.post('/decode', (req, res) => {
  const run = dec(req.body); // inline request arg -> captured -> used in run()
  res.json({ out: run() });
});
module.exports = app;
