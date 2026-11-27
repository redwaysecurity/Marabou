const express = require('express');
const _ = require('lodash');
const axios = require('axios');
const yaml = require('js-yaml');
const app = express();

// 1. Template injection: req.body.tpl -> lodash.template (should REACH)
app.post('/render', (req, res) => {
  const tpl = req.body.tpl;
  const compiled = _.template(tpl);
  res.send(compiled({}));
});

// 2. SSRF: req.query.url -> axios.get (should REACH)
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  const r = await axios.get(url);
  res.json(r.data);
});

// 3. YAML deserialization: req.body.data -> yaml.load (should REACH)
app.post('/load', (req, res) => {
  const data = req.body.data;
  res.json(yaml.load(data));
});

// 4. GUARDED SSRF: allowlist check (NO sanitizer model -> both over-report REACH)
app.get('/fetch-guarded', async (req, res) => {
  const url = req.query.target;
  if (/^https:\/\/api\.internal\//.test(url)) {
    const r = await axios.get(url);
    res.json(r.data);
  }
});
module.exports = app;
