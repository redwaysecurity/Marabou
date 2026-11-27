const express = require('express');
const wrapper = require('wrapper-lib');
const app = express();
// User input (req.body.tpl) flows INTO a dependency, which internally calls the
// vulnerable lodash.template. The vulnerable SINK lives in DEP code, not here.
app.post('/render', (req, res) => {
  const tpl = req.body.tpl;         // web-server:request source
  res.send(wrapper.render(tpl));    // input passes into the transitive dependency
});
module.exports = app;
