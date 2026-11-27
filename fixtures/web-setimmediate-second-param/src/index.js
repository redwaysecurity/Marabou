'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.json());
// The second extra argument binds to the SECOND parameter, which is the sink's.
function render(a, t) { return _.template(t)({}); }
app.post('/b', (req, res) => { const tpl = req.body.tpl; setImmediate(render, 'x', tpl); res.end(); });
module.exports = app;
