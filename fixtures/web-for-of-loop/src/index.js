'use strict';
const express = require('express'); const axios = require('axios');
const api = axios.create({ baseURL: 'https://api.internal/' });
const app = express(); app.use(express.json());
app.post('/crawl', async (req, res) => {
  for (const u of req.body.urls) { await api.get(u); }   // for-of element -> sink
  res.json({ ok: true });
});
module.exports = app;
