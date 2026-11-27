const _ = require('lodash');

// Vulnerable API (lodash.merge prototype pollution) used ONLY here. This function
// is exported but never invoked from the entry, so it should be not-reachable.
function unusedDangerous(target, source) {
  return _.merge(target, source);
}

module.exports = { unusedDangerous };
