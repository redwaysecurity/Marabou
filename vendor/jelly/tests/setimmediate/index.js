// setImmediate(cb, ...args) passes args from index 1; setTimeout(cb, delay, ...args) from index 2.
const first = { hit() { return "first"; } };
const second = { hit() { return "second"; } };

function viaImmediate(a, b) { a.hit(); }
setImmediate(viaImmediate, first, second);

function viaTimeout(a) { a.hit(); }
setTimeout(viaTimeout, 0, first);
