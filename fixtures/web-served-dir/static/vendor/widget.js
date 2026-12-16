// Served by the backend straight from this directory: never part of the bundle,
// never copied by the build. Only a declared served directory makes the scan see it.
var _ = require('lodash');
window.renderWidget = function (tpl, data) {
  return _.template(tpl)(data);
};
