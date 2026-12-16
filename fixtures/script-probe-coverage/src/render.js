// The app calls the vulnerable API. A probe that never looked for `template`
// has no entry for it, which must not read as "nothing spells it".
const _ = require('lodash');
module.exports = (name) => _.template('hello <%= name %>')({ name });
