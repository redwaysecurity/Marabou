// Object property write then read.
function makeSource() { return {tainted: 1}; }
function sink(v) { return v; }

const obj = {};
obj.value = makeSource();

sink(obj.value);
