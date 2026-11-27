'use strict';
const express = require('express'); const _ = require('underscore');
const app = express(); app.use(express.json());
app.post('/flatten', (req, res) => { const arr = Array.from(req.body.items); res.json(_.flatten(arr)); });
module.exports = app;
