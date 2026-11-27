'use strict';
const _ = require('lodash');
const store = {};
function applySetting(path, value) {
  _.set(store, path, value);   // <-- VOID sink: result discarded (canonical PP shape)
}
module.exports = { applySetting };
