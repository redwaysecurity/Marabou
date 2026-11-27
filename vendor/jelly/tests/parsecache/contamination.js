const mid = require('midpkg');
function makeSource() { return {tainted: 1}; }
function sink(v) { return v; }
function appFn(x) { sink(x); }

const wrapped = mid.identity(appFn);
const a = makeSource();
wrapped(a);
