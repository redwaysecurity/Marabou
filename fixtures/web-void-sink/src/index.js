'use strict';
const express = require('express');
const { applySetting } = require('./services/settingsService');
const app = express();
app.use(express.json());
// Route → service; the sink `_.set` is a VOID call (result discarded) in the service.
app.post('/settings', (req, res) => {
  const { path, value } = req.body;   // user input
  applySetting(path, value);          // -> service -> _.set (void)
  res.json({ ok: true });
});
module.exports = app;
