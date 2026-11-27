'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.json());
// DECOY: render's only parameter receives the constant 'safe'; the request value
// is an extra argument render never reads. It must NOT be confirmed.
function render(t) { return _.template(t)({}); }
app.post('/d', (req, res) => { const tpl = req.body.tpl; setImmediate(render, 'safe', tpl); res.end(); });
module.exports = app;
