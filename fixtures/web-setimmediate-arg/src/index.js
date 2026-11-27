'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.json());
// setImmediate(cb, ...args) hands args to cb from index 1 — the request value
// reaches render's first parameter, then the vulnerable _.template.
function render(t) { return _.template(t)({}); }
app.post('/a', (req, res) => { const tpl = req.body.tpl; setImmediate(render, tpl); res.end(); });
module.exports = app;
