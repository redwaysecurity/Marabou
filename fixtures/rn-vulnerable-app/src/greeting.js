const _ = require('lodash');

// Reachable vulnerable API: lodash.template (CVE-2021-23337-style template injection).
function renderGreeting(tpl, data) {
  const compiled = _.template(tpl);
  return compiled(data);
}

module.exports = { renderGreeting };
