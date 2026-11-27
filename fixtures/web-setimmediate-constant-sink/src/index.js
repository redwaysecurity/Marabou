'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.json());
function render(t, s) { return _.template(s)({}); }
app.post('/c', (req, res) => { const tpl = req.body.tpl; setImmediate(render, tpl, 'safe'); res.end(); });
module.exports = app;
