'use strict';
const express = require('express');
const yaml = require('js-yaml');
const app = express();
app.post('/config', async (req, res) => {
  for await (const chunk of req) {          // async-iterable request stream
    res.json(yaml.load(chunk));             // <-- sink on the chunk
    return;
  }
  res.json({});
});
module.exports = app;
