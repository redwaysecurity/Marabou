'use strict';
const express = require('express'); const _ = require('lodash');
const app = express(); app.use(express.text({ type: '*/*' }));
app.post('/expand', (req, res) => { res.send(req.body.replace(/\{\{(.+?)\}\}/g, (m) => _.template(m)({}))); });
module.exports = app;
