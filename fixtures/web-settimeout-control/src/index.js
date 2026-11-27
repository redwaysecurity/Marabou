'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.json());
function render(t) { return _.template(t)({}); }
app.post('/e', (req, res) => { const tpl = req.body.tpl; setTimeout(render, 0, tpl); res.end(); });
module.exports = app;
